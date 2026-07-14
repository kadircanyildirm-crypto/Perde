//! VeriKalkanı — Şeffaf L7 Veritabanı Proxy'si (Rust veri düzlemi)
//!
//! FAZ 1: Şeffaf geçiş.
//! FAZ 4: db->client yönünü PostgreSQL protokolüne göre parse edip DataRow
//!        içindeki hassas verileri YERİNDE (aynı byte uzunluğunda) maskeler.
//!        Uygulama açık veri çektiğini sanır ama eline maskeli veri geçer.
//!
//! Bu, Go implementasyonunun birebir eşdeğeridir (karşılaştırma için).
//!
//! Çalıştırma:
//!   cargo run --release
//!   VK_LISTEN=127.0.0.1:6432 VK_UPSTREAM=127.0.0.1:5432 cargo run --release

mod engine;
mod extended;
#[cfg(test)]
mod m1_tests;
mod pgproto;

use engine::Engine;
use extended::ExtState;
use pgproto::Processor;
use std::env;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // H1: Rust veri düzlemi YALNIZ PostgreSQL adaptörünü içerir. MySQL/MongoDB
    // önüne yanlışlıkla konursa paketler tanınmaz ve tüm sonuç seti MASKESİZ
    // sızardı (fail-open). Bu sessiz sızıntıyı önlemek için PG-dışı VK_PROTO'da
    // BAŞLAMAYI REDDET (fail-closed) — Go proxy'sine yönlendir.
    let proto = env::var("VK_PROTO").unwrap_or_else(|_| "postgres".to_string());
    if proto != "postgres" {
        eprintln!("✗ Rust veri düzlemi yalnız PostgreSQL destekler (VK_PROTO={proto}).");
        eprintln!("  MySQL/MongoDB maskelemesi için Go proxy'sini kullanın:");
        eprintln!("  VK_PROTO={proto} ./verikalkani (go/cmd/proxy)");
        std::process::exit(1);
    }

    // C-HB: Rust veri düzlemi harici konfig (özel kolon kuralları) ve rol-tabanlı
    // maskeleme (VK_CONFIG/VK_ROLE) DESTEKLEMEZ — yalnız gömülü varsayılan kurallar.
    // Bunları sessizce yok saymak sızıntı tuzağıdır: kullanıcı "analyst rolü, yalnız
    // TC maskele" veya "musteri_no kolonu da TC'dir" der, Rust uygulamaz. H1 gibi
    // fail-closed reddet — konfig'li maskeleme için Go proxy'si kullanılır.
    if env::var("VK_CONFIG").is_ok() || env::var("VK_ROLE").is_ok() {
        eprintln!(
            "✗ Rust veri düzlemi VK_CONFIG/VK_ROLE (harici kural + rol politikası) desteklemez."
        );
        eprintln!("  Sessiz sızıntı riskini önlemek için başlatma reddedildi.");
        eprintln!("  Konfig/rol-tabanlı maskeleme için Go proxy'sini kullanın (go/cmd/proxy).");
        std::process::exit(1);
    }

    let listen = env::var("VK_LISTEN").unwrap_or_else(|_| "127.0.0.1:6432".to_string());
    let upstream = env::var("VK_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:5432".to_string());

    // PII motoru (salt okunur -> Arc ile tüm bağlantılarda paylaşılır).
    let engine = Arc::new(Engine::new());

    let listener = TcpListener::bind(&listen).await?;
    println!("🛡️  VeriKalkanı (Rust) dinliyor: {listen}  ->  {upstream}");
    println!("    FAZ 4: PII maskeleme AKTİF (TC · kart · telefon · e-posta · IBAN)");

    // Graceful shutdown: Ctrl+C'de yeni bağlantı almayı bırak (Go tarafıyla parite).
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                let upstream = upstream.clone();
                let engine = engine.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(client, &upstream, engine, peer).await {
                        eprintln!("✗ {peer}: {e}");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                println!("🛑 kapatılıyor (Ctrl+C) — yeni bağlantı alınmıyor");
                break;
            }
        }
    }
    Ok(())
}

async fn handle(
    client: TcpStream,
    upstream: &str,
    engine: Arc<Engine>,
    peer: std::net::SocketAddr,
) -> std::io::Result<()> {
    let server = TcpStream::connect(upstream).await?;
    client.set_nodelay(true).ok();
    server.set_nodelay(true).ok();

    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();

    // M1: genişletilmiş sorgu (Parse/Bind/Describe/Execute) izleme durumu.
    // İki görev paylaşır: izleyici yazar, Processor okur.
    let ext = Arc::new(Mutex::new(ExtState::new()));

    // client -> db: şeffaf kopya + genişletilmiş sorgu izleme (ayrı görevde).
    let ext_c2s = ext.clone();
    let c2s = tokio::spawn(async move {
        let r = watch_client(&mut cr, &mut sw, ext_c2s).await;
        let _ = sw.shutdown().await;
        r.unwrap_or(0)
    });

    // db -> client: parse + maskele + ilet.
    let s2c = pipe_mask(&mut sr, &mut cw, &engine, ext).await.unwrap_or(0);
    let c2s = c2s.await.unwrap_or(0);

    println!("↔  {peer} kapandı (client→db: {c2s} B, db→client: {s2c} B)");
    Ok(())
}

/// client->db yönünü ŞEFFAF kopyalar ve bu sırada genişletilmiş protokol
/// mesajlarını izler (M1).
///
/// Sıralama kritik: mesaj önce PARSE EDİLİR, sonra sunucuya iletilir. Tersi olsaydı
/// sunucu yanıtı, isteği kuyruğa yazmamızdan önce db->client görevine ulaşabilirdi
/// (yarış) — kuyruk boş görünür, gereksiz degraded moda düşerdik. Kısmi mesajın
/// byte'ları iletilir ama sunucu tamamlanmadan yanıt üretemez.
async fn watch_client(
    src: &mut tokio::net::tcp::OwnedReadHalf,
    dst: &mut tokio::net::tcp::OwnedWriteHalf,
    ext: Arc<Mutex<ExtState>>,
) -> std::io::Result<u64> {
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        // Önce durumu kaydet...
        pending.extend_from_slice(&buf[..n]);
        if let Ok(mut e) = ext.lock() {
            let consumed = e.scan_frontend(&pending);
            pending.drain(..consumed);
        }
        // ...sonra şeffaf iletim.
        dst.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

/// src'den okur, Processor ile maskeleyip dst'ye yazar. Döner: okunan toplam byte.
async fn pipe_mask(
    src: &mut tokio::net::tcp::OwnedReadHalf,
    dst: &mut tokio::net::tcp::OwnedWriteHalf,
    engine: &Engine,
    ext: Arc<Mutex<ExtState>>,
) -> std::io::Result<u64> {
    let strict = std::env::var("VK_STRICT").is_ok();
    let mut proc = Processor::new(engine).with_ext(ext).with_strict(strict);
    let mut buf = vec![0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            let rest = proc.flush();
            if !rest.is_empty() {
                dst.write_all(&rest).await?;
            }
            break;
        }
        total += n as u64;
        let out = proc.feed(&buf[..n])?; // L6: aşırı büyük mesajda fail-closed
        if !out.is_empty() {
            dst.write_all(&out).await?;
        }
    }
    dst.shutdown().await.ok();
    // B-2/B-3: gözlemlenebilirlik. Go tarafında bunlar Prometheus sayaçlarıdır
    // (verikalkani_fail_open_total / _degraded_rows_total); Rust veri düzleminde
    // metrik sunucusu olmadığından en azından bağlantı kapanışında loglanır ki
    // "maskeleme atlandı mı" sorusu Rust'ta da kör kalmasın.
    if proc.fail_open > 0 || proc.degraded > 0 {
        eprintln!(
            "⚠  maskeleme uyarısı: fail_open={} degraded={} (bu bağlantıda bazı hücreler metin gibi maskelenemedi / kolon bağlamı çözülemedi)",
            proc.fail_open, proc.degraded
        );
    }
    Ok(total)
}
