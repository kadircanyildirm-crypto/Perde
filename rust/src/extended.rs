//! PostgreSQL GENİŞLETİLMİŞ SORGU protokolünde (Parse/Bind/Describe/Execute)
//! istemci tarafını izleyen durum makinesi — Go `internal/pgproto/extended.go` portu.
//!
//! # Neden gerekli (M1)
//!
//! Genişletilmiş protokolde sunucu RowDescription'ı YALNIZ bir Describe isteğine
//! yanıt olarak gönderir. Sürücüler prepared statement'ı bir kere Parse+Describe
//! edip önbelleğe alır; sonraki çalıştırmalar sadece Bind+Execute'tur. Yani
//! DataRow'lar RowDescription OLMADAN gelir. Processor tek başına "en son gördüğü"
//! RowDescription'a dayandığından, o bilgi bir ÖNCEKİ sorgudan kalma (bayat)
//! olabilir: yanlış kolona maske uygulanır ya da PII kaçar.
//!
//! # İkinci sorun: format kodları
//!
//! Describe('S') (statement) yanıtındaki RowDescription'da format kodları HER ZAMAN
//! 0'dır (text) — gerçek format Bind'da belirlenir ve Describe anında henüz
//! bilinmez. Yetkili kaynak Bind mesajının sonuç format kodlarıdır.
//!
//! # Çözüm
//!
//! ```text
//!   Parse(stmt)           -> stmt önbelleği geçersizleşir
//!   Describe('S', stmt)   -> yanıt RowDescription => kolonlar stmt adına önbelleklenir
//!   Bind(portal, stmt)    -> portal->stmt eşlemesi + SONUÇ FORMAT KODLARI (yetkili)
//!   Execute(portal)       -> DataRow'lar bu portala aittir => kolonlar portal->stmt
//!                            zincirinden çözülür (bayat veri KULLANILMAZ)
//! ```
//!
//! Çözülemezse bayat kolonlara düşmek yerine kolon adları BOŞ geçilir: kolon-adı
//! kuralları atlanır ama checksum'lı PII (TC/kart/IBAN/e-posta) değer taramasıyla
//! yine maskelenir (degraded mod).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Statement/portal önbelleği üst sınırı (bellek DoS önleme). Aşılırsa yeni girdi
/// önbelleklenmez -> çözüm başarısız olur -> degraded (güvenli taraf).
const MAX_CACHE_ENTRIES: usize = 1024;

/// Yanıt bekleyen istek kuyruğu üst sınırı. Aşılırsa izleme sıfırlanır.
const MAX_PENDING: usize = 4096;

/// Go `maxMsgLen` paritesi.
const MAX_MSG_LEN: u32 = 16 << 20;

/// İstemci isteğinin, sunucudan beklenen yanıtla eşleştirilmesi için.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpKind {
    /// 'Q' basit sorgu: sunucu her sonuç seti için RowDescription yollar.
    Query,
    /// 'D'+'S' — yanıt RowDescription; FORMAT kodları yanıltıcı (hep text).
    DescribeStmt,
    /// 'D'+'P' — yanıt RowDescription; format kodları gerçek.
    DescribePortal,
    /// 'E' — yanıt DataRow*.
    Execute,
    /// 'S' — Sync sınırı: bir ReadyForQuery TÜKETİR (pipeline, Y1).
    Sync,
}

impl OpKind {
    /// Bu op bir ReadyForQuery ('Z') üreten sınır mı? Query ('Q') ve Sync ('S')
    /// her biri KENDİ RFQ'sini üretir; pipeline'da bir RFQ yalnız kendi sınırına
    /// kadarki op'ları temizlemeli — tüm kuyruğu DEĞİL (Y1).
    fn is_boundary(self) -> bool {
        matches!(self, OpKind::Query | OpKind::Sync)
    }
}

struct PendingOp {
    kind: OpKind,
    name: String,
    /// opExecute/opDescribePortal için, isteğin GÖNDERİLDİĞİ ANDAKİ portal anlık
    /// görüntüsü. İsimle sonradan çözmek YANLIŞTIR: unnamed portal ("") pipelining
    /// ile yeniden Bind edilirse map güncellenir ve bu istek YANLIŞ portalı görür
    /// (desync). Arc immutable olduğundan snapshot güvenlidir.
    portal: Option<Arc<PortalInfo>>,
}

/// Bir statement'ın sonuç şekli (Describe yanıtından önbelleklenir).
pub struct StmtInfo {
    pub cols: Vec<String>,
    pub types: Vec<u32>,
}

/// Bir portalın bağlandığı statement + Bind'daki sonuç format kodları.
pub struct PortalInfo {
    pub stmt: String,
    /// Binary kararının YETKİLİ kaynağı.
    pub formats: Vec<i16>,
}

/// Bir DataRow için çözülen bağlam.
///
/// `Arc` kullanılır: satır başına derin kopya yerine yalnız referans sayacı artar
/// (hot path'te tahsis yok — karşılaştırmanın adilliği için önemli).
pub struct RowCtx {
    /// Basit sorgu: Processor'ın son RowDescription'ı yetkilidir.
    pub use_last: bool,
    /// None -> kolonlar bilinmiyor (degraded): bayat veri KULLANILMAZ.
    pub stmt: Option<Arc<StmtInfo>>,
    /// None -> format bilinmiyor: text varsayılır.
    pub portal: Option<Arc<PortalInfo>>,
}

impl RowCtx {
    fn degraded() -> Self {
        RowCtx {
            use_last: false,
            stmt: None,
            portal: None,
        }
    }
}

/// client->server yönünü izleyen paylaşımlı durum. İki görev (izleyici yazar,
/// Processor okur) eriştiğinden Mutex ile korunur.
pub struct ExtState {
    stmts: HashMap<String, Arc<StmtInfo>>,
    portals: HashMap<String, Arc<PortalInfo>>,
    pending: VecDeque<PendingOp>,
    /// İlk istemci mesajı **StartupMessage**'dır: `| uzunluk(4) | protokol(4) | ... |`
    /// — TİP BYTE'I YOKTUR. Sonraki tüm mesajlar tiplidir. Bu mesaj atlanmazsa
    /// çerçeveleme kalıcı olarak kayar ve izleme hep degraded'a düşer.
    /// (Go tarafında bu adımı `ReadStartupUser` üstlenir; Rust proxy'sinde
    /// startup'ı ayrıca okuyan bir aşama olmadığından burada ele alınır.)
    startup_done: bool,
}

impl Default for ExtState {
    fn default() -> Self {
        Self::new()
    }
}

/// Null-sonlandırmalı string okur; (değer, tüketilen byte) döndürür.
fn cstr(b: &[u8]) -> Option<(String, usize)> {
    let z = b.iter().position(|&c| c == 0)?;
    Some((String::from_utf8_lossy(&b[..z]).into_owned(), z + 1))
}

impl ExtState {
    pub fn new() -> Self {
        ExtState {
            stmts: HashMap::new(),
            portals: HashMap::new(),
            pending: VecDeque::new(),
            startup_done: false,
        }
    }

    /// Tamamlanan istemci mesajlarını işler; TÜKETİLEN byte sayısını döndürür.
    /// Anlamsız veri görülürse izleme sıfırlanır ve tampon atılır (degraded'a düşer,
    /// şeffaf iletim etkilenmez).
    ///
    /// Frontend mesaj formatı backend ile aynı: | tip(1) | uzunluk(4, kendisi dahil) | gövde |
    pub fn scan_frontend(&mut self, buf: &[u8]) -> usize {
        let mut off = 0usize;
        loop {
            let rem = &buf[off..];

            // Startup fazı: tip byte'ı YOK, mesaj yalnız uzunlukla çerçevelenir.
            if !self.startup_done {
                if rem.len() < 8 {
                    return off;
                }
                let length = u32::from_be_bytes([rem[0], rem[1], rem[2], rem[3]]) as usize;
                if length < 8 || length > MAX_MSG_LEN as usize {
                    // B-4: anlamsız startup uzunluğu (ör. istemci-TLS ClientHello'nun
                    // ilk baytları). İzlemeyi bırak AMA startup_done'ı işaretle:
                    // aksi halde startup fazında kalıcı takılıp her satırda gereksiz
                    // degraded'a düşerdik. Tümüyle bırakınca değer-taraması yine korur.
                    self.pending.clear();
                    self.startup_done = true;
                    return buf.len();
                }
                if rem.len() < length {
                    return off;
                }
                // SSLRequest / GSSENCRequest sonrası GERÇEK StartupMessage gelir;
                // startup fazı bir mesaj daha sürer.
                let code = u32::from_be_bytes([rem[4], rem[5], rem[6], rem[7]]);
                if code != 80877103 && code != 80877104 {
                    self.startup_done = true;
                }
                off += length;
                continue;
            }

            if rem.len() < 5 {
                return off;
            }
            let length = u32::from_be_bytes([rem[1], rem[2], rem[3], rem[4]]);
            if !(4..=MAX_MSG_LEN).contains(&length) {
                self.pending.clear(); // anlamsız -> izlemeyi bırak
                return buf.len();
            }
            let total = 1 + length as usize;
            if rem.len() < total {
                return off;
            }
            self.on_frontend(rem[0], &rem[5..total]);
            off += total;
        }
    }

    fn on_frontend(&mut self, typ: u8, body: &[u8]) {
        match typ {
            // Basit sorgu: sunucu RowDescription gönderir (yetkili).
            b'Q' => self.push(OpKind::Query, String::new(), None),
            // Sync: pipeline'da bir sonraki ReadyForQuery'nin sınırı (Y1).
            b'S' => self.push(OpKind::Sync, String::new(), None),
            // Parse: stmtAdı\0 sorgu\0 ... -> aynı adın eski kolonları geçersiz.
            b'P' => {
                if let Some((name, _)) = cstr(body) {
                    self.stmts.remove(&name);
                }
            }
            b'B' => self.on_bind(body),
            // Describe: ('S'|'P') ad\0
            b'D' => {
                if body.is_empty() {
                    return;
                }
                if let Some((name, _)) = cstr(&body[1..]) {
                    if body[0] == b'S' {
                        self.push(OpKind::DescribeStmt, name, None);
                    } else {
                        // Portal snapshot'ı ŞİMDİ yakalanır (reuse'a karşı).
                        let snap = self.portals.get(&name).cloned();
                        self.push(OpKind::DescribePortal, name, snap);
                    }
                }
            }
            // Execute: portalAdı\0 maxRows(4)
            b'E' => {
                if let Some((name, _)) = cstr(body) {
                    // Portal snapshot'ı ŞİMDİ yakalanır: unnamed portal ("")
                    // yeniden Bind edilirse bu Execute yine DOĞRU portalı görür.
                    let snap = self.portals.get(&name).cloned();
                    self.push(OpKind::Execute, name, snap);
                }
            }
            // Close: ('S'|'P') ad\0
            b'C' => {
                if body.is_empty() {
                    return;
                }
                if let Some((name, _)) = cstr(&body[1..]) {
                    if body[0] == b'S' {
                        self.stmts.remove(&name);
                    } else {
                        self.portals.remove(&name);
                    }
                }
            }
            _ => {}
        }
    }

    fn push(&mut self, kind: OpKind, name: String, portal: Option<Arc<PortalInfo>>) {
        if self.pending.len() >= MAX_PENDING {
            // B-6: kapasiteyi de bırak (yeni VecDeque) — clear() kapasiteyi korurdu,
            // bir tepeden sonra bağlantı ömrü boyunca ~4096 girdilik tampon tutulurdu
            // (Go `= nil` paritesi).
            self.pending = VecDeque::new(); // anlamsız birikme -> izlemeyi sıfırla
            return;
        }
        self.pending.push_back(PendingOp { kind, name, portal });
    }

    /// Bind gövdesi:
    ///   portal\0 stmt\0 nParamFmt(2) [fmt(2)]... nParam(2) [uzunluk(4) veri]...
    ///   nResultFmt(2) [fmt(2)]...
    ///
    /// Parse edilemezse portal KAYDEDİLMEZ -> Execute çözülemez -> degraded (güvenli).
    fn on_bind(&mut self, body: &[u8]) {
        let Some((portal, mut off)) = cstr(body) else {
            return;
        };
        let Some((stmt, n)) = cstr(&body[off..]) else {
            return;
        };
        off += n;

        // Parametre format kodlarını atla.
        if off + 2 > body.len() {
            return;
        }
        let npf = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2 + npf * 2;

        // Parametre değerlerini atla.
        if off + 2 > body.len() {
            return;
        }
        let np = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        for _ in 0..np {
            if off + 4 > body.len() {
                return;
            }
            let l = i32::from_be_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
            off += 4;
            if l == -1 {
                continue; // NULL
            }
            if l < 0 || off + l as usize > body.len() {
                return;
            }
            off += l as usize;
        }

        // Sonuç format kodları (yetkili kaynak).
        if off + 2 > body.len() {
            return;
        }
        let nrf = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        let mut formats = Vec::with_capacity(nrf);
        for _ in 0..nrf {
            if off + 2 > body.len() {
                return;
            }
            formats.push(i16::from_be_bytes([body[off], body[off + 1]]));
            off += 2;
        }

        if !self.portals.contains_key(&portal) && self.portals.len() >= MAX_CACHE_ENTRIES {
            return; // sınır: kaydetme -> degraded (bellek büyümez)
        }
        self.portals
            .insert(portal, Arc::new(PortalInfo { stmt, formats }));
    }

    /// Sunucudan RowDescription geldi. Sıradaki describe isteğiyle eşleştirip
    /// kolonları statement önbelleğine yazar.
    ///
    /// Dönüş `false` ise RowDescription'ın FORMAT kodlarına GÜVENİLMEMELİDİR:
    /// Describe('S') yanıtında formatlar Bind'dan önce bilinmediği için sunucu hep
    /// 0 (text) raporlar. Binary kararı Execute anında Bind'dan alınır.
    pub fn note_row_description(&mut self, cols: &[String], types: &[u32]) -> bool {
        let Some(op) = self.pending.front() else {
            return true;
        };
        match op.kind {
            // Basit sorgu: kuyrukta kalır ('Z' temizler), RowDescription yetkili.
            OpKind::Query => true,
            OpKind::DescribeStmt => {
                let name = op.name.clone();
                self.pending.pop_front();
                self.cache(name, cols, types);
                false // format kodları yanıltıcı
            }
            OpKind::DescribePortal => {
                // Describe anındaki snapshot (reuse'a karşı) — güncel map DEĞİL.
                let stmt = op.portal.as_ref().map(|po| po.stmt.clone());
                self.pending.pop_front();
                if let Some(stmt) = stmt {
                    self.cache(stmt, cols, types);
                }
                true // portal bind edilmiş: formatlar gerçek
            }
            // Beklenmeyen sıra (Execute/Sync): kuyruğu bozma, yetkili say.
            OpKind::Execute | OpKind::Sync => true,
        }
    }

    fn cache(&mut self, stmt: String, cols: &[String], types: &[u32]) {
        if !self.stmts.contains_key(&stmt) && self.stmts.len() >= MAX_CACHE_ENTRIES {
            return; // sınır: önbellekleme -> degraded
        }
        self.stmts.insert(
            stmt,
            Arc::new(StmtInfo {
                cols: cols.to_vec(),
                types: types.to_vec(),
            }),
        );
    }

    /// 'n' (NoData): describe isteği sonuç seti üretmiyor -> isteği tüket.
    pub fn note_no_data(&mut self) {
        if let Some(op) = self.pending.front() {
            if matches!(op.kind, OpKind::DescribeStmt | OpKind::DescribePortal) {
                self.pending.pop_front();
            }
        }
    }

    /// 'C'/'s'/'I': Execute yanıtı bitti. Basit sorgu ('Q') çok sonuç seti
    /// üretebildiğinden kuyrukta bırakılır; onu 'Z' temizler.
    pub fn note_execute_done(&mut self) {
        if let Some(op) = self.pending.front() {
            if op.kind == OpKind::Execute {
                self.pending.pop_front();
            }
        }
    }

    /// 'Z' (ReadyForQuery) — bir yanıt bloğunun sonu. Kuyruğun BAŞINDAN itibaren
    /// İLK sınıra (Query veya Sync) KADAR ve o sınır DAHİL temizler (Y1).
    ///
    /// Neden tüm kuyruğu değil: pipeline modunda birden çok batch tek seferde
    /// kuyruğa girer; ilk batch'in RFQ'si tüm kuyruğu silerse sonraki batch'lerin
    /// op'ları kaybolur -> onların DataRow'ları degraded olur (binary'de sızabilir).
    /// Sınır bulunamazsa (desync) tüm kuyruk temizlenir (güvenli fallback).
    pub fn note_ready_for_query(&mut self) {
        if let Some(i) = self.pending.iter().position(|op| op.kind.is_boundary()) {
            self.pending.drain(..=i);
        } else {
            self.pending.clear();
        }
    }

    /// O an gelen DataRow'un bağlamını çözer.
    pub fn row_context(&self) -> RowCtx {
        let Some(op) = self.pending.front() else {
            return RowCtx::degraded(); // senkron kaybı
        };
        match op.kind {
            OpKind::Query => RowCtx {
                use_last: true,
                stmt: None,
                portal: None,
            },
            OpKind::Execute => {
                // Execute anındaki snapshot (isimle ÇÖZMEZ — reuse'a karşı).
                let Some(po) = op.portal.clone() else {
                    return RowCtx::degraded(); // portal bilinmiyor (Bind kaçtı)
                };
                RowCtx {
                    use_last: false,
                    // None -> Describe hiç yapılmamış: yalnız değer taraması.
                    stmt: self.stmts.get(&po.stmt).cloned(),
                    portal: Some(po),
                }
            }
            _ => RowCtx::degraded(),
        }
    }
}
