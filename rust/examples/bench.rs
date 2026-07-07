//! Basit gecikme/throughput benchmark istemcisi.
//!
//! Tek bağlantı üzerinden N adet SELECT çalıştırır ve süre/qps/ortalama gecikme
//! ölçer. Aynı sorgu; hedef değiştirilerek doğrudan-DB, Go proxy ve Rust proxy
//! kıyaslanır.
//!
//! Kullanım:
//!   VK_TARGET=127.0.0.1:5432 VK_N=3000 cargo run --release --example bench

use std::time::Instant;
use tokio_postgres::NoTls;

const QUERY: &str = "SELECT full_name, tc_kimlik, credit_card, phone, email FROM customers";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::var("VK_TARGET").unwrap_or_else(|_| "127.0.0.1:5432".to_string());
    let n: u32 = std::env::var("VK_N").ok().and_then(|s| s.parse().ok()).unwrap_or(3000);
    let (host, port) = target.split_once(':').unwrap_or(("127.0.0.1", "5432"));
    let conn_str =
        format!("host={host} port={port} user=demo password=demo dbname=demo sslmode=disable");

    let (client, connection) = tokio_postgres::connect(&conn_str, NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    // Isınma (bağlantı/plan cache).
    for _ in 0..100 {
        client.query(QUERY, &[]).await?;
    }

    let start = Instant::now();
    for _ in 0..n {
        client.query(QUERY, &[]).await?;
    }
    let elapsed = start.elapsed();

    let secs = elapsed.as_secs_f64();
    let qps = n as f64 / secs;
    let avg_us = elapsed.as_micros() as f64 / n as f64;
    println!(
        "hedef={target:<16} sorgu={n} süre={secs:.3}s  qps={qps:.0}  ort_gecikme={avg_us:.1}µs",
    );
    Ok(())
}
