//! PostgreSQL Backend protokolü: mesaj çerçeveleme + DataRow maskeleme
//! (Go `internal/pgproto` portu).
//!
//! Backend mesaj formatı: | tip(1) | uzunluk(4, big-endian, kendisi dahil) | gövde |
//!
//! M1: `ExtState` verilirse genişletilmiş sorgu protokolü istemci tarafından
//! izlenir; DataRow'ların kolon adları ve format kodları BAYAT RowDescription
//! yerine izlenen durumdan çözülür (bkz. `extended.rs`).

use crate::engine::Engine;
use crate::extended::{ExtState, RowCtx};
use std::sync::{Arc, Mutex};

const MSG_ROW_DESCRIPTION: u8 = b'T';
const MSG_DATA_ROW: u8 = b'D';
const MSG_COMMAND_COMPLETE: u8 = b'C';
const MSG_NO_DATA: u8 = b'n';
const MSG_PORTAL_SUSPENDED: u8 = b's';
const MSG_EMPTY_QUERY: u8 = b'I';
const MSG_READY_FOR_QUERY: u8 = b'Z';
const MSG_ERROR_RESPONSE: u8 = b'E'; // alanlarında gömülü PII olabilir (H8/M2)
const MSG_NOTICE_RESPONSE: u8 = b'N';

/// Bir bağlantının DB->client yönünü işler: çerçeveler, DataRow'ları maskeler ve
/// iletilecek (değiştirilmiş) byte'ları döndürür. Anlamadığı mesaja dokunmaz
/// (fail-open); parse edemezse veri aynen geçer.
pub struct Processor<'a> {
    buf: Vec<u8>,
    last_cols: Vec<String>,
    col_types: Vec<u32>,    // H11: kolon tip OID'leri (tip-farkında maske için)
    last_formats: Vec<i16>, // C4: kolon BAZINDA format kodları
    engine: &'a Engine,
    ext: Option<Arc<Mutex<ExtState>>>, // M1
    /// M1: kolon bağlamı çözülemeyen satır sayısı (yalnız değer taraması yapıldı).
    pub degraded: u64,
    /// C4: metin gibi maskelenemeyen (binary, metin-dışı tip) PII hücresi sayısı.
    pub fail_open: u64,
    /// B-2 (Go `Strict`/VK_STRICT paritesi): true ise maskelenemeyen (fail-open) bir
    /// hücre görülünce o mesaj İLETİLMEDEN bağlantı kapatılır (sızıntı yerine kesme).
    pub strict: bool,
}

/// H11: PostgreSQL sayısal tip OID'leri (Go `numericOIDs` paritesi). Bu tiplerde
/// maske '0' ile yapılır ki maskeli değer geçerli bir sayı kalsın.
fn is_numeric_oid(oid: u32) -> bool {
    matches!(oid, 20 | 21 | 23 | 26 | 700 | 701 | 790 | 1700)
}

/// BINARY formatta kodlaması metin gösteriminin AYNISI olan tipler (Go
/// `textLikeOIDs` paritesi). Bu kolonlar binary sonuç setinde de güvenle, aynı
/// byte uzunluğunda maskelenebilir.
///
/// Bilerek DIŞARIDA: jsonb (1 byte sürüm öneki), uuid (16 ham byte),
/// numeric/int/float/tarih (ikili gösterim metin değildir).
fn is_text_like_oid(oid: u32) -> bool {
    matches!(oid, 25 | 1043 | 1042 | 18 | 19 | 114 | 142)
}

/// BINARY formatta tümü-sıfır byte dizisinin GEÇERLİ bir değer (0 / 0.0) ürettiği
/// tipler (Go `zeroableBinaryOIDs` paritesi). numeric (1700) hariç: ikili düzeni
/// karmaşık olduğundan sıfırlamak güvenli değil.
fn is_zeroable_binary_oid(oid: u32) -> bool {
    matches!(oid, 21 | 23 | 20 | 26 | 700 | 701 | 790)
}

/// i. kolonun format kodu. Kod sayısı 0 -> hepsi text; 1 -> tek kod TÜM kolonlara
/// uygulanır; N -> kolon başına (PostgreSQL protokol kuralı).
fn format_at(formats: &[i16], i: usize) -> i16 {
    match formats.len() {
        0 => 0,
        1 => formats[0],
        _ => *formats.get(i).unwrap_or(&0),
    }
}

/// i. hücre metin gibi (yerinde, aynı uzunlukta) maskelenebilir mi?
/// Text formatta her tip maskelenebilir. Binary formatta yalnız kodlaması metin
/// byte'larının aynısı olan tipler; tip bilinmiyorsa güvenli tarafta kalınır.
fn maskable_as_text(formats: &[i16], types: &[u32], i: usize) -> bool {
    if format_at(formats, i) != 1 {
        return true; // text format
    }
    match types.get(i) {
        Some(&oid) => is_text_like_oid(oid),
        None => false, // binary ama tip bilinmiyor -> dokunma
    }
}

/// Kolon, KOLON-ADI kuralıyla PII mi?
///
/// Motora BOŞ değerle sorulur: değer-taraması "" için None döndüğünden yalnız
/// kolon-adı kuralı etkili olur (Go `sensitiveCol` / myproto `maskNumericCell`
/// ile aynı idiom).
fn sensitive_col(engine: &Engine, col: &str) -> bool {
    !col.is_empty() && engine.mask(col, "").is_some()
}

/// Satırdaki değerleri gezip hassas olanları YERİNDE maskeler.
/// Gövde: kolonSayısı(2) + her değer için: uzunluk(4, -1=NULL) + değerByte'ları.
///
/// Dönüş: metin gibi maskelenemeyen (binary, metin-dışı tipte) PII hücresi sayısı.
fn mask_row(
    body: &mut [u8],
    cols: &[String],
    types: &[u32],
    formats: &[i16],
    engine: &Engine,
    unknown_cols: bool,
) -> u64 {
    if body.len() < 2 {
        return 0;
    }
    let n = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut off = 2usize;
    let mut skipped = 0u64;

    for i in 0..n {
        if off + 4 > body.len() {
            return skipped;
        }
        let l = i32::from_be_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
        off += 4;
        if l == -1 {
            continue; // NULL
        }
        // Negatif (NULL olmayan) veya taşan uzunluk -> güvenli çık.
        if l < 0 || off + l as usize > body.len() {
            return skipped;
        }
        let l = l as usize;
        let col = cols.get(i).map(String::as_str).unwrap_or("");

        // C4: binary kodlamalı, METİN-DIŞI tipteki hücre metin gibi maskelenemez.
        // Binary ama METİN tipli kolonlar aşağıda normal maskelenir — onların
        // binary kodlaması zaten string byte'larının kendisidir.
        if !maskable_as_text(formats, types, i) {
            if sensitive_col(engine, col) {
                if types.get(i).map(|&o| is_zeroable_binary_oid(o)) == Some(true) {
                    // PII + sıfırlanabilir tip -> aynı byte genişliğinde sıfırla
                    // (geçerli sayı, sızıntı yok).
                    body[off..off + l].fill(0);
                } else {
                    // PII ama güvenle maskelenemez (numeric/uuid/jsonb...) -> sinyal.
                    skipped += 1;
                }
            } else if unknown_cols {
                // Y2: kolon adı bilinmiyor (degraded) + binary. İçerik string PII
                // OLABİLİR (varchar/text binary); değer-taraması dene. Maskeleyemezsek
                // EMİN DEĞİLİZ -> sessiz geçme yerine sinyal (gözlemlenebilir).
                let mut masked_ok = false;
                if let Ok(v) = std::str::from_utf8(&body[off..off + l]) {
                    let val = v.to_string();
                    if let Some(m) = engine.mask(col, &val) {
                        if m.len() == l {
                            body[off..off + l].copy_from_slice(m.as_bytes());
                            masked_ok = true;
                        }
                    }
                }
                if !masked_ok {
                    skipped += 1;
                }
            }
            // Kolon biliniyor ve PII değil: maskelenecek yok -> dokunma, sinyal verme.
            off += l;
            continue;
        }

        // H11: kolon sayısal tipse maske '0' ile yapılır (type-cast çökmesi önlenir).
        let numeric = types.get(i).map(|&o| is_numeric_oid(o)).unwrap_or(false);
        if let Ok(v) = std::str::from_utf8(&body[off..off + l]) {
            let val = v.to_string();
            if let Some(masked) = engine.mask_styled(col, &val, numeric) {
                if masked.len() == l {
                    body[off..off + l].copy_from_slice(masked.as_bytes());
                }
            }
        }
        off += l;
    }
    skipped
}

/// RowDescription gövdesini çözümler (saf fonksiyon).
/// Gövde: kolonSayısı(2) + her kolon için: ad(null-terminated) + sabit 18 byte alan:
///   tabloOID(4)+kolonNo(2)+typeOID(4)+tipBoyut(2)+tipDeğiştirici(4)+FORMATKODU(2)
fn parse_row_desc(body: &[u8]) -> Option<(Vec<String>, Vec<u32>, Vec<i16>)> {
    if body.len() < 2 {
        return None;
    }
    let n = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut off = 2usize;
    let mut cols = Vec::with_capacity(n);
    let mut types = Vec::with_capacity(n);
    let mut formats = Vec::with_capacity(n);
    for _ in 0..n {
        let z = body[off..].iter().position(|&b| b == 0)?;
        cols.push(String::from_utf8_lossy(&body[off..off + z]).into_owned());
        let field_start = off + z + 1; // sabit 18 byte alan başı

        // typeOID = tabloOID(4)+kolonNo(2) sonrası (offset +6), 4 byte.
        let mut oid = 0u32;
        if field_start + 10 <= body.len() {
            oid = u32::from_be_bytes([
                body[field_start + 6],
                body[field_start + 7],
                body[field_start + 8],
                body[field_start + 9],
            ]);
        }
        // C4: format kodu = sabit alanın son 2 byte'ı.
        let mut fmt = 0i16;
        if field_start + 18 <= body.len() {
            fmt = i16::from_be_bytes([body[field_start + 16], body[field_start + 17]]);
        }
        types.push(oid);
        formats.push(fmt);
        off = field_start + 18;
        if off > body.len() {
            return None;
        }
    }
    Some((cols, types, formats))
}

impl<'a> Processor<'a> {
    pub fn new(engine: &'a Engine) -> Self {
        Processor {
            buf: Vec::new(),
            last_cols: Vec::new(),
            col_types: Vec::new(),
            last_formats: Vec::new(),
            engine,
            ext: None,
            degraded: 0,
            fail_open: 0,
            strict: false,
        }
    }

    /// M1: genişletilmiş sorgu izleme durumunu bağlar (client->server izleyicisiyle
    /// paylaşılır).
    pub fn with_ext(mut self, ext: Arc<Mutex<ExtState>>) -> Self {
        self.ext = Some(ext);
        self
    }

    /// B-2: strict (fail-closed) modu (VK_STRICT).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Yeni byte'ları işler; iletilecek (gerekiyorsa maskelenmiş) byte'ları döndürür.
    /// Kısmi mesaj bir sonraki `feed`'e kadar tamponda bekletilir.
    pub fn feed(&mut self, chunk: &[u8]) -> std::io::Result<Vec<u8>> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(chunk.len());
        let mut consumed = 0usize;

        loop {
            let rem = &self.buf[consumed..];
            if rem.len() < 5 {
                break;
            }
            let length = u32::from_be_bytes([rem[1], rem[2], rem[3], rem[4]]);
            // Anlamsız kısa uzunluk -> fail-open: kalanı aynen ilet, parse etmeyi bırak.
            if length < 4 {
                out.extend_from_slice(rem);
                consumed = self.buf.len();
                break;
            }
            // L6: aşırı büyük mesaj -> fail-closed (Go maxMsgLen=16MB paritesi).
            if length > (16 << 20) {
                self.buf.drain(..consumed);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "pgproto: mesaj boyutu sınırı aşıldı",
                ));
            }
            let total = 1 + length as usize;
            if rem.len() < total {
                break; // kısmi mesaj
            }
            let mut msg = rem[..total].to_vec();
            let before = self.fail_open;
            self.process(&mut msg);
            // B-2: strict modda bir hücre maskelenemedi (fail_open arttı) -> bu mesajı
            // İLETME (out'a ekleme) ve bağlantıyı kapat (Go strict paritesi).
            if self.strict && self.fail_open > before {
                self.buf.drain(..consumed);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "pgproto: strict — maskelenemeyen hücre, bağlantı kapatıldı",
                ));
            }
            out.extend_from_slice(&msg);
            consumed += total;
        }

        self.buf.drain(..consumed);
        Ok(out)
    }

    /// Tamponda kalan (varsa kısmi) byte'ları döndürür. Bağlantı kapanırken çağrılır.
    pub fn flush(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    fn process(&mut self, msg: &mut [u8]) {
        match msg[0] {
            MSG_ROW_DESCRIPTION => self.parse_row_desc(&msg[5..]),
            MSG_DATA_ROW => self.handle_data_row(&mut msg[5..]),
            // H8/M2 (C-HB paritesi): ErrorResponse/NoticeResponse alanlarındaki gömülü PII.
            MSG_ERROR_RESPONSE | MSG_NOTICE_RESPONSE => self.mask_error_fields(&mut msg[5..]),
            // M1: izleme kancaları — akış sınırlarında kuyruğu ilerlet/sıfırla.
            MSG_COMMAND_COMPLETE | MSG_PORTAL_SUSPENDED | MSG_EMPTY_QUERY => {
                self.with_ext_lock(|e| e.note_execute_done())
            }
            MSG_NO_DATA => self.with_ext_lock(|e| e.note_no_data()),
            MSG_READY_FOR_QUERY => self.with_ext_lock(|e| e.note_ready_for_query()),
            _ => {}
        }
    }

    fn with_ext_lock<F: FnOnce(&mut ExtState)>(&self, f: F) {
        if let Some(ext) = &self.ext {
            if let Ok(mut e) = ext.lock() {
                f(&mut e);
            }
        }
    }

    /// H8/M2 (C-HB paritesi): ErrorResponse/NoticeResponse alanlarını gezer ve her
    /// alan değerindeki (cstring) gömülü PII'yi YERİNDE, aynı uzunlukta maskeler.
    /// Gövde: [alanTipi(1)][değer\0]...[00]. Go `maskErrorFields` paritesi.
    fn mask_error_fields(&self, body: &mut [u8]) {
        let mut off = 0;
        while off < body.len() {
            let ft = body[off];
            off += 1;
            if ft == 0 {
                return; // alanlar sonlandırıcısı
            }
            let Some(z) = body[off..].iter().position(|&b| b == 0) else {
                return;
            };
            if let Ok(val) = std::str::from_utf8(&body[off..off + z]) {
                if let Some(masked) = self.engine.scan_text(val) {
                    if masked.len() == z {
                        body[off..off + z].copy_from_slice(masked.as_bytes());
                    }
                }
            }
            off += z + 1;
        }
    }

    fn parse_row_desc(&mut self, body: &[u8]) {
        let Some((cols, types, formats)) = parse_row_desc(body) else {
            return; // bozuk RowDescription: kolonları güncelleme (fail-open)
        };
        self.last_formats = formats;

        // M1: Describe('S') yanıtındaki format kodları YANILTICIDIR — gerçek format
        // Bind'da belirlenir. Bu durumda format kararını RowDescription'a
        // dayandırmayız; Execute anında Bind'ın kodlarından alınır.
        if let Some(ext) = &self.ext {
            if let Ok(mut e) = ext.lock() {
                if !e.note_row_description(&cols, &types) {
                    self.last_formats = Vec::new();
                }
            }
        }
        self.last_cols = cols;
        self.col_types = types;
    }

    fn handle_data_row(&mut self, body: &mut [u8]) {
        // Ext DURUMU üç ayrı olabilir; karıştırmak sızıntı üretir (Bulgu 1):
        //   - ext yok            -> son RowDescription yetkili (last_cols doğru)
        //   - ext var + lock OK  -> RowContext'e göre çöz
        //   - ext var + POISON   -> bayat last_cols'a ASLA düşme (M1 sızıntısı geri gelir);
        //                           güvenli degraded (boş kolon + değer taraması)
        // None = ext yok · Some(None) = poison · Some(Some) = çözülen bağlam.
        let ctx: Option<Option<RowCtx>> = self
            .ext
            .as_ref()
            .map(|e| e.lock().ok().map(|g| g.row_context()));

        let skipped = match ctx {
            // Ext yok: son RowDescription yetkili.
            None => mask_row(
                body,
                &self.last_cols,
                &self.col_types,
                &self.last_formats,
                self.engine,
                false,
            ),
            // Poison: bayat veri KULLANMA -> güvenli degraded.
            Some(None) => {
                self.degraded += 1;
                mask_row(body, &[], &[], &[], self.engine, true)
            }
            Some(Some(c)) if c.use_last => mask_row(
                body,
                &self.last_cols,
                &self.col_types,
                &self.last_formats,
                self.engine,
                false,
            ),
            Some(Some(c)) => {
                // M1: kolonlar ve format, Execute edilen portalın Bind/Describe
                // zincirinden gelir — bir önceki sorgunun bayat bilgisinden DEĞİL.
                let empty: [i16; 0] = [];
                let formats: &[i16] = match &c.portal {
                    Some(p) => &p.formats,
                    None => &empty,
                };
                match &c.stmt {
                    Some(si) => mask_row(body, &si.cols, &si.types, formats, self.engine, false),
                    None => {
                        // Kolon bağlamı bilinmiyor: bayat kolon adına düşmek yanlış
                        // kolonu maskeleyebilir. Kolon adı BOŞ geçilir; kolon-adı
                        // kuralları atlanır. Binary hücrelerde de değer-taraması denenir,
                        // maskelenemezse sinyal verilir (Y2). Degraded.
                        self.degraded += 1;
                        mask_row(body, &[], &[], formats, self.engine, true)
                    }
                }
            }
        };
        self.fail_open += skipped;
    }
}
