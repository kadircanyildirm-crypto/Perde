//! TLS-terminating testi.
//!
//! sslmode=require ile ŞİFRELİ bir bağlantı kurar. Proxy VK_TLS=1 ile
//! çalışıyorsa: SSLRequest'i karşılar, TLS'i sonlandırır, çözülen trafiği
//! maskeler ve yeniden şifreleyerek iletir. İstemci şifreli konuşur ama yine
//! maskeli veri alır.
//!
//! Kendinden imzalı sertifika kullanıldığından doğrulama kapatılır
//! (danger_accept_invalid_certs) — sslmode=require zaten doğrulama yapmaz.
//!
//! Çalıştırma:
//!   VK_TARGET=127.0.0.1:6432 cargo run --example faz_tls

use native_tls::TlsConnector;
use postgres_native_tls::MakeTlsConnector;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::var("VK_TARGET").unwrap_or_else(|_| "127.0.0.1:6432".to_string());
    let (host, port) = target.split_once(':').unwrap_or(("127.0.0.1", "6432"));

    let connector = TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()?;
    let tls = MakeTlsConnector::new(connector);

    let conn_str =
        format!("host={host} port={port} user=demo password=demo dbname=demo sslmode=require");
    let (client, connection) = tokio_postgres::connect(&conn_str, tls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    println!("🔒 {target} üzerinden TLS ile PostgreSQL'e bağlanıldı (sslmode=require).\n");

    let rows = client
        .query(
            "SELECT full_name, tc_kimlik, credit_card, phone, email \
             FROM customers ORDER BY id",
            &[],
        )
        .await?;

    println!(
        "{:<15} {:<12} {:<19} {:<12} {}",
        "AD", "TC KİMLİK", "KREDİ KARTI", "TELEFON", "E-POSTA"
    );
    println!("{}", "-".repeat(78));
    for row in &rows {
        let name: &str = row.get(0);
        let tc: &str = row.get(1);
        let card: &str = row.get(2);
        let phone: &str = row.get(3);
        let email: &str = row.get(4);
        println!("{name:<15} {tc:<12} {card:<19} {phone:<12} {email}");
    }

    println!(
        "\n✔ {} satır ŞİFRELİ bağlantı üzerinden alındı.",
        rows.len()
    );
    println!("ℹ  TLS ile konuşuldu; proxy trafiği çözüp maskeledi, yeniden şifreledi.");
    Ok(())
}
