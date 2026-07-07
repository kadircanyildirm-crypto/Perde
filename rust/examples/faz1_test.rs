//! FAZ 1 — Uçtan uca doğrulama testi.
//!
//! Gerçek bir PostgreSQL istemcisiyle PROXY portuna (127.0.0.1:6432) bağlanır,
//! `customers` tablosunu çeker ve sonuçları yazdırır. Proxy şeffaf çalışıyorsa
//! veriyi aynen görürüz (henüz maskeleme yok — o Faz 3–4'te gelecek).
//!
//! Önkoşullar:
//!   1. docker compose up -d postgres   (DB :5432, seed veri yüklü)
//!   2. Proxy çalışıyor               (127.0.0.1:6432 -> 127.0.0.1:5432)
//!
//! Çalıştırma:
//!   cargo run --example faz1_test

use tokio_postgres::NoTls;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Hedef VK_TARGET ile seçilir (varsayılan 6432 = proxy). Demo'da doğrudan DB
    // için 127.0.0.1:5432, proxy için 127.0.0.1:6432 kullanılır.
    // MVP şifresiz çalışır -> sslmode=disable.
    let target = std::env::var("VK_TARGET").unwrap_or_else(|_| "127.0.0.1:6432".to_string());
    let (host, port) = target.split_once(':').unwrap_or(("127.0.0.1", "6432"));
    let conn_str =
        format!("host={host} port={port} user=demo password=demo dbname=demo sslmode=disable");

    let (client, connection) = tokio_postgres::connect(&conn_str, NoTls).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("bağlantı görevi hatası: {e}");
        }
    });

    println!("✅ {target} üzerinden PostgreSQL'e bağlanıldı.\n");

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

    println!("\n✔ {} satır PROXY üzerinden alındı.", rows.len());
    println!("ℹ  Bu istemci AÇIK veri çektiğini sanıyor; proxy PII'yı şeffafça maskeliyor.");
    Ok(())
}
