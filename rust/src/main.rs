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
mod pgproto;

use engine::Engine;
use pgproto::Processor;
use std::env;
use std::sync::Arc;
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

    // client -> db: şeffaf kopya (ayrı görevde).
    let c2s = tokio::spawn(async move {
        let r = tokio::io::copy(&mut cr, &mut sw).await;
        let _ = sw.shutdown().await;
        r.unwrap_or(0)
    });

    // db -> client: parse + maskele + ilet.
    let s2c = pipe_mask(&mut sr, &mut cw, &engine).await.unwrap_or(0);
    let c2s = c2s.await.unwrap_or(0);

    println!("↔  {peer} kapandı (client→db: {c2s} B, db→client: {s2c} B)");
    Ok(())
}

/// src'den okur, Processor ile maskeleyip dst'ye yazar. Döner: okunan toplam byte.
async fn pipe_mask(
    src: &mut tokio::net::tcp::OwnedReadHalf,
    dst: &mut tokio::net::tcp::OwnedWriteHalf,
    engine: &Engine,
) -> std::io::Result<u64> {
    let mut proc = Processor::new(engine);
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
    Ok(total)
}
