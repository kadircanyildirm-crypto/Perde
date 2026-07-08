//! Gecikme/throughput benchmark istemcisi — tek VEYA çok bağlantılı.
//!
//! VK_CONN eşzamanlı bağlantı açar; her biri ısınma sonrası VK_N sorgu çalıştırır.
//! Tüm sorguların gecikmeleri toplanıp qps, p50 ve p99 hesaplanır. Aynı sorgu;
//! hedef değiştirilerek doğrudan-DB, Go proxy ve Rust proxy kıyaslanır.
//!
//! Kullanım:
//!   VK_TARGET=127.0.0.1:5432 VK_CONN=16 VK_N=500 cargo run --release --example bench

use std::time::Instant;
use tokio_postgres::NoTls;

const QUERY: &str = "SELECT full_name, tc_kimlik, credit_card, phone, email FROM customers";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::var("VK_TARGET").unwrap_or_else(|_| "127.0.0.1:5432".to_string());
    let conns: usize = env_num("VK_CONN", 1);
    let per: u32 = env_num("VK_N", 3000);
    let (host, port) = target.split_once(':').unwrap_or(("127.0.0.1", "5432"));
    let conn_str =
        format!("host={host} port={port} user=demo password=demo dbname=demo sslmode=disable");

    let start = Instant::now();
    let mut handles = Vec::with_capacity(conns);
    for _ in 0..conns {
        let cs = conn_str.clone();
        handles.push(tokio::spawn(async move {
            let (client, connection) = tokio_postgres::connect(&cs, NoTls).await.unwrap();
            tokio::spawn(async move {
                let _ = connection.await;
            });
            for _ in 0..20 {
                client.query(QUERY, &[]).await.unwrap(); // ısınma
            }
            let mut lat = Vec::with_capacity(per as usize);
            for _ in 0..per {
                let t = Instant::now();
                client.query(QUERY, &[]).await.unwrap();
                lat.push(t.elapsed().as_micros() as u64);
            }
            lat
        }));
    }

    let mut all: Vec<u64> = Vec::with_capacity(conns * per as usize);
    for h in handles {
        all.extend(h.await.unwrap());
    }
    let wall = start.elapsed();

    all.sort_unstable();
    let total = all.len();
    let pct = |q: f64| all[(((total as f64) * q) as usize).min(total - 1)];
    let qps = total as f64 / wall.as_secs_f64();

    println!(
        "hedef={target:<16} conn={conns:<3} sorgu={total:<6} qps={qps:>6.0}  p50={:>5}µs  p99={:>6}µs",
        pct(0.50),
        pct(0.99),
    );
    Ok(())
}

fn env_num<T: std::str::FromStr>(key: &str, def: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(def)
}
