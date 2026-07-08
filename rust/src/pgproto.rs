//! PostgreSQL Backend protokolü: mesaj çerçeveleme + DataRow maskeleme
//! (Go `internal/pgproto` portu).
//!
//! Backend mesaj formatı: | tip(1) | uzunluk(4, big-endian, kendisi dahil) | gövde |

use crate::engine::Engine;

const MSG_ROW_DESCRIPTION: u8 = b'T';
const MSG_DATA_ROW: u8 = b'D';

/// Bir bağlantının DB->client yönünü işler: çerçeveler, DataRow'ları maskeler ve
/// iletilecek (değiştirilmiş) byte'ları döndürür. Anlamadığı mesaja dokunmaz
/// (fail-open); parse edemezse veri aynen geçer.
pub struct Processor<'a> {
    buf: Vec<u8>,
    last_cols: Vec<String>,
    col_types: Vec<u32>, // H11: kolon tip OID'leri (tip-farkında maske için)
    engine: &'a Engine,
}

/// H11: PostgreSQL sayısal tip OID'leri (Go numericOIDs paritesi). Bu tiplerde
/// maske '0' ile yapılır ki maskeli değer geçerli bir sayı kalsın.
fn is_numeric_oid(oid: u32) -> bool {
    matches!(oid, 20 | 21 | 23 | 26 | 700 | 701 | 790 | 1700)
}

impl<'a> Processor<'a> {
    pub fn new(engine: &'a Engine) -> Self {
        Processor {
            buf: Vec::new(),
            last_cols: Vec::new(),
            col_types: Vec::new(),
            engine,
        }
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
            // Bağlantıyı kapat (aksi halde 16-64MB arası maskesiz sızabiliyordu).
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
            self.process(&mut msg);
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
            MSG_DATA_ROW => self.mask_data_row(&mut msg[5..]),
            _ => {}
        }
    }

    fn parse_row_desc(&mut self, body: &[u8]) {
        if body.len() < 2 {
            return;
        }
        let n = u16::from_be_bytes([body[0], body[1]]) as usize;
        let mut off = 2usize;
        let mut cols = Vec::with_capacity(n);
        let mut types = Vec::with_capacity(n);
        for _ in 0..n {
            let z = match body[off..].iter().position(|&b| b == 0) {
                Some(z) => z,
                None => return,
            };
            cols.push(String::from_utf8_lossy(&body[off..off + z]).into_owned());
            let field_start = off + z + 1; // sabit 18 byte alan başı
                                           // H11: typeOID = tabloOID(4)+kolonNo(2) sonrası (offset +6), 4 byte.
            let mut oid = 0u32;
            if field_start + 10 <= body.len() {
                oid = u32::from_be_bytes([
                    body[field_start + 6],
                    body[field_start + 7],
                    body[field_start + 8],
                    body[field_start + 9],
                ]);
            }
            types.push(oid);
            off = field_start + 18; // ad + null + (tabloOID..format = 18 byte)
            if off > body.len() {
                return;
            }
        }
        self.last_cols = cols;
        self.col_types = types;
    }

    fn mask_data_row(&self, body: &mut [u8]) {
        if body.len() < 2 {
            return;
        }
        let n = u16::from_be_bytes([body[0], body[1]]) as usize;
        let mut off = 2usize;
        for i in 0..n {
            if off + 4 > body.len() {
                return;
            }
            let l = i32::from_be_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
            off += 4;
            if l == -1 {
                continue; // NULL
            }
            let l = l as usize;
            if off + l > body.len() {
                return;
            }
            let col = self.last_cols.get(i).map(String::as_str).unwrap_or("");
            // H11: kolon sayısal tipse maske '0' ile yapılır (type-cast çökmesi önlenir).
            let numeric = self
                .col_types
                .get(i)
                .map(|&o| is_numeric_oid(o))
                .unwrap_or(false);
            // Değeri sahiplenerek al ki body'yi sonra mutable ödünç alabilelim.
            if let Ok(v) = std::str::from_utf8(&body[off..off + l]) {
                let val = v.to_string();
                if let Some(masked) = self.engine.mask_styled(col, &val, numeric) {
                    if masked.len() == l {
                        body[off..off + l].copy_from_slice(masked.as_bytes());
                    }
                }
            }
            off += l;
        }
    }
}
