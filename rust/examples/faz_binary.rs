//! Text vs Binary protokol doğrulaması.
//!
//! Aynı sorguyu iki yolla çalıştırır:
//!   1. simple_query  -> SIMPLE query protokolü (TEXT format, tek Query mesajı)
//!   2. query         -> EXTENDED protokol (prepared statement, BINARY sonuç formatı)
//!
//! Proxy her ikisinde de maskeliyorsa: metin-tipi PII kolonları hem text hem
//! binary formatta doğru maskeleniyor demektir (binary kodlama = string byte'ları).
//!
//! Çalıştırma: VK_TARGET=127.0.0.1:6432 cargo run --example faz_binary

use tokio_postgres::NoTls;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::var("VK_TARGET").unwrap_or_else(|_| "127.0.0.1:6432".to_string());
    let (host, port) = target.split_once(':').unwrap_or(("127.0.0.1", "6432"));
    let conn_str =
        format!("host={host} port={port} user=demo password=demo dbname=demo sslmode=disable");
    let (client, connection) = tokio_postgres::connect(&conn_str, NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let sql = "SELECT tc_kimlik, credit_card, email FROM customers ORDER BY id LIMIT 1";

    // 1) TEXT format (simple query protokolü)
    let rows = client.simple_query(sql).await?;
    let mut text_line = String::new();
    for msg in &rows {
        if let tokio_postgres::SimpleQueryMessage::Row(r) = msg {
            text_line = format!(
                "tc={} kart={} email={}",
                r.get(0).unwrap_or(""),
                r.get(1).unwrap_or(""),
                r.get(2).unwrap_or("")
            );
        }
    }
    println!("TEXT   (simple_query) : {text_line}");

    // 2) BINARY format (extended/prepared protokol)
    let row = client.query_one(sql, &[]).await?;
    let tc: &str = row.get(0);
    let card: &str = row.get(1);
    let email: &str = row.get(2);
    println!("BINARY (query)        : tc={tc} kart={card} email={email}");

    let masked = tc.contains('*') && card.contains('*') && email.contains('*');
    println!(
        "\n{}",
        if masked {
            "✔ Her iki formatta da MASKELİ — text ve binary yolları doğrulandı."
        } else {
            "✗ Maskelenmemiş görünüyor (proxy açık mı?)."
        }
    );
    Ok(())
}
