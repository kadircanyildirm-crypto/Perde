//! M1 testleri — Go `internal/pgproto/extended_test.go` paritesi.
//!
//! Genişletilmiş sorgu protokolünde (Parse/Bind/Describe/Execute) kolon bağlamının
//! bayat RowDescription yerine izlenen durumdan çözüldüğünü doğrular.

use crate::engine::Engine;
use crate::extended::ExtState;
use crate::pgproto::Processor;
use std::sync::{Arc, Mutex};

// --- sentetik mesaj yardımcıları ---

fn frame(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![typ];
    m.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
    m.extend_from_slice(body);
    m
}

/// StartupMessage: `| uzunluk(4) | protokol(4) | key\0val\0 | \0 |` — TİP BYTE'I YOK.
fn fe_startup() -> Vec<u8> {
    let mut body = 196608u32.to_be_bytes().to_vec(); // protokol 3.0
    body.extend_from_slice(b"user\0demo\0\0");
    let mut m = ((4 + body.len()) as u32).to_be_bytes().to_vec();
    m.extend_from_slice(&body);
    m
}

/// SSLRequest: `| uzunluk(4)=8 | kod(4)=80877103 |`
fn fe_ssl_request() -> Vec<u8> {
    let mut m = 8u32.to_be_bytes().to_vec();
    m.extend_from_slice(&80877103u32.to_be_bytes());
    m
}

fn fe_parse(stmt: &str, q: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(stmt.as_bytes());
    b.push(0);
    b.extend_from_slice(q.as_bytes());
    b.push(0);
    b.extend_from_slice(&0u16.to_be_bytes());
    frame(b'P', &b)
}

fn fe_describe(kind: u8, name: &str) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(name.as_bytes());
    b.push(0);
    frame(b'D', &b)
}

fn fe_bind(portal: &str, stmt: &str, formats: &[i16]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(portal.as_bytes());
    b.push(0);
    b.extend_from_slice(stmt.as_bytes());
    b.push(0);
    b.extend_from_slice(&0u16.to_be_bytes()); // param format kodu sayısı
    b.extend_from_slice(&0u16.to_be_bytes()); // param sayısı
    b.extend_from_slice(&(formats.len() as u16).to_be_bytes());
    for f in formats {
        b.extend_from_slice(&f.to_be_bytes());
    }
    frame(b'B', &b)
}

fn fe_execute(portal: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(portal.as_bytes());
    b.push(0);
    b.extend_from_slice(&0u32.to_be_bytes());
    frame(b'E', &b)
}

fn fe_query(q: &str) -> Vec<u8> {
    let mut b = q.as_bytes().to_vec();
    b.push(0);
    frame(b'Q', &b)
}

fn fe_sync() -> Vec<u8> {
    frame(b'S', &[])
}

fn be_row_desc(cols: &[&str], oids: &[u32], fmt: i16) -> Vec<u8> {
    let mut b = (cols.len() as u16).to_be_bytes().to_vec();
    for (i, c) in cols.iter().enumerate() {
        b.extend_from_slice(c.as_bytes());
        b.push(0);
        let mut field = [0u8; 18];
        field[6..10].copy_from_slice(&oids[i].to_be_bytes());
        field[16..18].copy_from_slice(&fmt.to_be_bytes());
        b.extend_from_slice(&field);
    }
    frame(b'T', &b)
}

fn be_data_row(vals: &[&[u8]]) -> Vec<u8> {
    let mut b = (vals.len() as u16).to_be_bytes().to_vec();
    for v in vals {
        b.extend_from_slice(&(v.len() as u32).to_be_bytes());
        b.extend_from_slice(v);
    }
    frame(b'D', &b)
}

fn be_cmd_complete() -> Vec<u8> {
    frame(b'C', b"SELECT 1\0")
}

fn be_ready() -> Vec<u8> {
    frame(b'Z', b"I")
}

const OID_TEXT: u32 = 25;
const OID_BPCHAR: u32 = 1042; // CHAR(n) — seed şemasında tc_kimlik bu tiptedir
const OID_INT4: u32 = 23;

/// İstemci mesajlarını izleyiciye besler; hepsinin tüketildiğini doğrular.
fn feed_fe(ext: &Mutex<ExtState>, msgs: &[Vec<u8>]) {
    let all: Vec<u8> = msgs.concat();
    let mut e = ext.lock().unwrap();
    let consumed = e.scan_frontend(&all);
    assert_eq!(consumed, all.len(), "tüm istemci mesajları tüketilmeliydi");
}

fn feed_be(p: &mut Processor, msgs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in msgs {
        out.extend_from_slice(&p.feed(m).unwrap());
    }
    out
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

// --- testler ---

/// StartupMessage'ın TİP BYTE'I YOKTUR. Atlanmazsa çerçeveleme kalıcı olarak kayar
/// ve izleme hep degraded'a düşer — uçtan uca yakalanan gerçek bir hataydı.
#[test]
fn m1_startup_message_is_skipped() {
    let ext = Mutex::new(ExtState::new());
    feed_fe(&ext, &[fe_startup(), fe_query("select 1")]);
    assert!(
        ext.lock().unwrap().row_context().use_last,
        "startup atlanmadı: çerçeveleme kaydı"
    );
}

/// SSLRequest sonrası GERÇEK StartupMessage gelir; startup fazı bir mesaj daha sürer.
#[test]
fn m1_ssl_request_then_startup_is_skipped() {
    let ext = Mutex::new(ExtState::new());
    feed_fe(
        &ext,
        &[fe_ssl_request(), fe_startup(), fe_query("select 1")],
    );
    assert!(
        ext.lock().unwrap().row_context().use_last,
        "SSLRequest+startup atlanmadı"
    );
}

/// M1 ÇEKİRDEK: önbellekli prepared statement yeniden Execute edildiğinde sunucu
/// RowDescription GÖNDERMEZ. Bayat kolon adı kullanılırsa YANLIŞ kolon maskelenir.
#[test]
fn m1_cached_prepare_ignores_stale_columns() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    // 1) "s_name" hazırlanır (kolon: full_name) ve sürücüde önbelleklenir.
    feed_fe(
        &ext,
        &[
            fe_parse("s_name", "select full_name from t"),
            fe_describe(b'S', "s_name"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[be_row_desc(&["full_name"], &[OID_TEXT], 0), be_ready()],
    );

    // 2) Araya PII kolonlu sorgu girer -> son RowDescription [tc_kimlik] olur.
    feed_fe(
        &ext,
        &[
            fe_parse("s_tc", "select tc_kimlik from t"),
            fe_describe(b'S', "s_tc"),
            fe_bind("", "s_tc", &[]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    let out = feed_be(
        &mut p,
        &[
            be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0),
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        !contains(&out, b"29292929292"),
        "ön koşul: tc_kimlik maskelenmeliydi"
    );

    // 3) Önbellekli "s_name": yalnız Bind+Execute -> RowDescription YOK.
    //    Bayat [tc_kimlik] kuralı uygulanırsa PII OLMAYAN ad bozulur.
    feed_fe(
        &ext,
        &[fe_bind("", "s_name", &[]), fe_execute(""), fe_sync()],
    );
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"Mehmet Kaya"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        contains(&out, b"Mehmet Kaya"),
        "M1: bayat tc_kimlik kuralı PII OLMAYAN full_name'i bozdu"
    );
}

/// M1 ters yön: önbellekli statement'ın PII kolonu, araya giren PII'siz sorgu
/// yüzünden maskesiz kalmamalı.
#[test]
fn m1_cached_prepare_still_masks_its_own_pii() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s_tc", "select tc_kimlik from t"),
            fe_describe(b'S', "s_tc"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0), be_ready()],
    );

    // Araya PII'siz sorgu -> son RowDescription [full_name].
    feed_fe(
        &ext,
        &[
            fe_parse("s_name", "select full_name from t"),
            fe_describe(b'S', "s_name"),
            fe_bind("", "s_name", &[]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[
            be_row_desc(&["full_name"], &[OID_TEXT], 0),
            be_data_row(&[b"Mehmet Kaya"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );

    // Önbellekli PII sorgusu yeniden çalışır — RowDescription yok.
    feed_fe(&ext, &[fe_bind("", "s_tc", &[]), fe_execute(""), fe_sync()]);
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        !contains(&out, b"29292929292"),
        "M1 SIZINTI: önbellekli statement'ın PII kolonu maskelenmedi"
    );
}

/// M1: `Describe('S')` format kodları HER ZAMAN 0'dır; yetkili kaynak `Bind`'dır.
/// BINARY bind edilmiş METİN tipli kolon (gerçek sürücü davranışı) maskelenmeli.
#[test]
fn m1_binary_bound_text_column_is_masked() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select tc_kimlik from t"),
            fe_describe(b'S', "s1"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0), be_ready()],
    );

    // Bind BINARY sonuç ister -> bpchar'ın binary kodlaması string byte'larıdır.
    feed_fe(&ext, &[fe_bind("", "s1", &[1]), fe_execute(""), fe_sync()]);
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        !contains(&out, b"29292929292"),
        "binary formatta METİN tipli PII kolonu maskelenmeliydi"
    );
    assert_eq!(
        p.fail_open, 0,
        "metin tipli binary kolonda fail-open olmamalı"
    );
}

/// M1 + H2/M4: binary + sayısal + PII -> sıfırlanır (aynı genişlik, değer 0).
/// PII OLMAYAN binary sayısal kolon dokunulmadan ve SİNYALSİZ geçer.
#[test]
fn m1_binary_numeric_pii_zeroed_nonpii_untouched() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select tc_kimlik, id from t"),
            fe_describe(b'S', "s1"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[
            be_row_desc(&["tc_kimlik", "id"], &[OID_INT4, OID_INT4], 0),
            be_ready(),
        ],
    );

    feed_fe(
        &ext,
        &[fe_bind("", "s1", &[1, 1]), fe_execute(""), fe_sync()],
    );
    let out = feed_be(&mut p, &[be_data_row(&[&[0, 0, 0, 42], &[0, 0, 0, 7]])]);

    let want = be_data_row(&[&[0, 0, 0, 0], &[0, 0, 0, 7]]);
    assert_eq!(
        out, want,
        "binary sayısal PII sıfırlanmalı; PII olmayan id aynen kalmalı"
    );
    assert_eq!(
        p.fail_open, 0,
        "PII OLMAYAN binary sayısal kolon fail-open tetiklememeli (strict'i kırardı)"
    );
}

/// M1: Describe hiç yapılmazsa kolonlar bilinmez -> bayat KULLANILMAZ, degraded artar.
#[test]
fn m1_no_describe_degrades_instead_of_stale() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    // Önce bayat kaynak oluşsun.
    feed_fe(&ext, &[fe_query("select tc_kimlik from t")]);
    feed_be(
        &mut p,
        &[be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0), be_ready()],
    );

    // Describe YOK -> kolon bilinemez.
    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select full_name from t"),
            fe_bind("", "s1", &[]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"Mehmet Kaya"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );

    assert!(
        p.degraded > 0,
        "kolon çözülemediğinde degraded sayılmalıydı"
    );
    assert!(
        contains(&out, b"Mehmet Kaya"),
        "bayat tc_kimlik kuralı uygulanmamalıydı"
    );
}

/// M1: Ext etkinken BASİT sorgu davranışı değişmemeli (regresyon).
#[test]
fn m1_simple_query_unaffected() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup(), fe_query("select tc_kimlik from t")]);

    let out = feed_be(
        &mut p,
        &[
            be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0),
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        !contains(&out, b"29292929292"),
        "basit sorgu maskelemesi bozuldu"
    );
    assert_eq!(p.degraded, 0, "basit sorguda degraded olmamalı");
}

/// M1: hata sonrası 'Z' kuyruğu temizleyip durum makinesini onarmalı.
#[test]
fn m1_resync_after_error() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select tc_kimlik from t"),
            fe_describe(b'S', "s1"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0), be_ready()],
    );

    // Bind+Execute ama sunucu hata döner -> yanıtsız istekler kalır.
    feed_fe(&ext, &[fe_bind("", "s1", &[]), fe_execute(""), fe_sync()]);
    feed_be(&mut p, &[frame(b'E', b"SERROR\0\0"), be_ready()]);

    // 'Z' sonrası izleme temiz: yeni Execute doğru çözülmeli.
    feed_fe(&ext, &[fe_bind("", "s1", &[]), fe_execute(""), fe_sync()]);
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        !contains(&out, b"29292929292"),
        "hata sonrası yeniden senkronizasyon başarısız"
    );
}

/// M1: bozuk/anlamsız istemci akışı izlemeyi bozmamalı (panik yok, tüketilir).
#[test]
fn m1_malformed_frontend_is_safe() {
    let mut e = ExtState::new();
    let junk = [b'B', 0xff, 0xff, 0xff, 0xff, 1, 2, 3];
    let consumed = e.scan_frontend(&junk);
    assert_eq!(
        consumed,
        junk.len(),
        "anlamsız akış tüketilip izleme bırakılmalı"
    );
}

fn fe_close(kind: u8, name: &str) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(name.as_bytes());
    b.push(0);
    frame(b'C', &b)
}

/// DESYNC: unnamed portal ("") pipelining ile yeniden Bind edilirse, ilk Execute
/// portalı İSİMLE çözerse ikinci portalın kolonlarını görür → yanlış maskeleme.
/// Çözüm: Execute op'una Bind anındaki portal snapshot'ı gömülür.
#[test]
fn m1_unnamed_portal_pipeline_desync() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s_name", "select full_name"),
            fe_describe(b'S', "s_name"),
            fe_parse("s_tc", "select tc_kimlik"),
            fe_describe(b'S', "s_tc"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[
            be_row_desc(&["full_name"], &[OID_TEXT], 0),
            be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0),
            be_ready(),
        ],
    );

    // PIPELINING: iki Bind+Execute AYNI unnamed portal, arada Sync YOK.
    feed_fe(
        &ext,
        &[
            fe_bind("", "s_name", &[]),
            fe_execute(""),
            fe_bind("", "s_tc", &[]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"MehmetKaya1"]),
            be_cmd_complete(),
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        contains(&out, b"MehmetKaya1"),
        "DESYNC: ilk Execute'un full_name'i bozuldu (unnamed portal üzerine yazıldı)"
    );
    assert!(
        !contains(&out, b"29292929292"),
        "ikinci Execute'un tc_kimlik'i maskelenmedi"
    );
}

/// Y1: PIPELINE (çok-Sync). İki batch tek chunk'ta kuyruğa girer. İlk batch'in
/// ReadyForQuery'si TÜM kuyruğu silerse ikinci batch'in op'ları kaybolur → sızıntı.
#[test]
fn m1_pipeline_multi_sync_desync() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select tc_kimlik"),
            fe_describe(b'S', "s1"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0), be_ready()],
    );

    // İKİ BATCH tek seferde.
    feed_fe(
        &ext,
        &[
            fe_bind("", "s1", &[]),
            fe_execute(""),
            fe_sync(), // batch1
            fe_bind("", "s1", &[]),
            fe_execute(""),
            fe_sync(), // batch2
        ],
    );

    feed_be(
        &mut p,
        &[
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"38383838383"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );

    // batch2'nin satırı da maskelenMELİ.
    assert!(
        !contains(&out, b"38383838383"),
        "Y1: batch1'in RFQ'si batch2'nin op'larını sildi → batch2 sızdı"
    );
}

/// Y2: DEGRADED + BINARY. Describe edilmeden binary bind edilen METİN tipli PII
/// kolonu, degraded modda değer-taramasıyla YİNE maskelenmeli (sessiz sızmamalı).
#[test]
fn m1_degraded_binary_text_pii_still_masked() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    // Describe YOK -> kolon bilinmiyor. Binary bind. Değer geçerli TC (metin byte'ları).
    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select x"),
            fe_bind("", "s1", &[1]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[b"10000000146"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );

    assert!(
        p.degraded > 0,
        "Y2: describe edilmemiş -> degraded beklenirdi"
    );
    assert!(
        !contains(&out, b"10000000146"),
        "Y2 SIZINTI: degraded+binary metin-PII değer-taramasıyla maskelenmeliydi"
    );
}

/// Y2: DEGRADED + BINARY + maskelenemeyen içerik -> SESSİZ geçmemeli (fail_open sayacı).
#[test]
fn m1_degraded_binary_unmaskable_signals_fail_open() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select x"),
            fe_bind("", "s1", &[1]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    let out = feed_be(
        &mut p,
        &[
            be_data_row(&[&[0u8, 1, 2, 3]]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    let _ = out;
    assert!(
        p.fail_open > 0,
        "Y2: degraded+binary maskelenemeyen hücre fail_open sinyali vermeliydi"
    );
}

/// B-2: strict modda maskelenemeyen (fail-open) hücre -> feed Err (bağlantı kapanır),
/// mesaj İLETİLMEZ (Go strict/VK_STRICT paritesi).
#[test]
fn b2_strict_fail_closed() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine)
        .with_ext(ext.clone())
        .with_strict(true);
    feed_fe(&ext, &[fe_startup()]);

    // Describe yok + binary bind + maskelenemeyen ham içerik.
    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select x"),
            fe_bind("", "s1", &[1]),
            fe_execute(""),
            fe_sync(),
        ],
    );
    let err = p.feed(&be_data_row(&[&[0u8, 1, 2, 3]]));
    assert!(
        err.is_err(),
        "strict: maskelenemeyen hücre feed Err döndürmeliydi"
    );
}

/// Close('S') statement önbelleğini geçersizleştirir; bayat kolon kullanılmamalı.
#[test]
fn m1_close_invalidates_cache() {
    let engine = Engine::new();
    let ext = Arc::new(Mutex::new(ExtState::new()));
    let mut p = Processor::new(&engine).with_ext(ext.clone());
    feed_fe(&ext, &[fe_startup()]);

    feed_fe(
        &ext,
        &[
            fe_parse("s1", "select tc_kimlik"),
            fe_describe(b'S', "s1"),
            fe_sync(),
        ],
    );
    feed_be(
        &mut p,
        &[be_row_desc(&["tc_kimlik"], &[OID_BPCHAR], 0), be_ready()],
    );

    feed_fe(&ext, &[fe_close(b'S', "s1"), fe_sync()]);
    feed_be(&mut p, &[frame(b'3', &[]), be_ready()]); // CloseComplete

    // s1 kapandı: kolonları bilinmemeli -> degraded.
    feed_fe(&ext, &[fe_bind("", "s1", &[]), fe_execute(""), fe_sync()]);
    let before = p.degraded;
    feed_be(
        &mut p,
        &[
            be_data_row(&[b"29292929292"]),
            be_cmd_complete(),
            be_ready(),
        ],
    );
    assert!(
        p.degraded > before,
        "Close('S') sonrası önbellek geçersizleşmeli (bayat kolon kullanılmamalı)"
    );
}
