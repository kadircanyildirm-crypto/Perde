//! VeriKalkanı — Şeffaf L7 Veritabanı Proxy'si (Rust veri düzlemi)
//!
//! FAZ 1: Şeffaf geçiş. Proxy, client ile veritabanı arasında oturur ve
//! byte'ları iki yönde AYNEN kopyalar. Henüz protokol parse'ı veya maskeleme
//! yoktur — amaç, uygulamanın "fark etmeden" proxy üzerinden çalışabildiğini
//! kanıtlamak.
//!
//! Sonraki fazlar:
//!   FAZ 2: PostgreSQL mesajlarını parse et (RowDescription, DataRow).
//!   FAZ 3: PII motorunu ekle (TC/Luhn/telefon/e-posta/IBAN).
//!   FAZ 4: DataRow içindeki hassas değerleri maskele.
//!
//! Çalıştırma:
//!   cargo run
//!   VK_LISTEN=127.0.0.1:6432 VK_UPSTREAM=127.0.0.1:5432 cargo run

use std::env;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Yapılandırma: ortam değişkenlerinden, makul varsayılanlarla.
    // Proxy 6432'yi dinler, PostgreSQL'in varsayılan portu 5432'ye iletir.
    let listen_addr = env::var("VK_LISTEN").unwrap_or_else(|_| "127.0.0.1:6432".to_string());
    let upstream_addr = env::var("VK_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:5432".to_string());

    let listener = TcpListener::bind(&listen_addr).await?;
    println!("🛡️  VeriKalkanı (şeffaf mod) dinliyor: {listen_addr}  ->  {upstream_addr}");
    println!("    (FAZ 1: maskeleme yok, sadece geçiş)");

    loop {
        // Her yeni client bağlantısını kabul et.
        let (client, peer) = listener.accept().await?;
        let upstream_addr = upstream_addr.clone();

        // Her bağlantıyı ayrı bir görevde (task) yönet — eşzamanlılık.
        tokio::spawn(async move {
            match handle_connection(client, &upstream_addr).await {
                Ok((c2s, s2c)) => {
                    println!("↔  {peer} kapandı  (client→db: {c2s} B, db→client: {s2c} B)");
                }
                Err(e) => {
                    eprintln!("✗  {peer} bağlantı hatası: {e}");
                }
            }
        });
    }
}

/// Tek bir client bağlantısını yönetir: veritabanına bağlanır ve iki yönlü
/// byte akışını şeffaf biçimde kopyalar.
///
/// Döner: (client→db bayt sayısı, db→client bayt sayısı)
async fn handle_connection(
    mut client: TcpStream,
    upstream_addr: &str,
) -> std::io::Result<(u64, u64)> {
    // Gerçek veritabanına bağlan.
    let mut server = TcpStream::connect(upstream_addr).await?;

    // Nagle algoritmasını kapat — proxy'de düşük latency için önemli.
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);

    // Şeffaf geçiş: her iki yönde byte'ları aynen kopyala.
    // FAZ 4'te bu fonksiyon, db→client yönündeki akışı parse edip maskeleyen
    // özel bir kopyalama mantığıyla değiştirilecek.
    copy_bidirectional(&mut client, &mut server).await
}
