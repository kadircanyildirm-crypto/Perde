//! Tip-farkında maskeleme testi (type-casting çökmesi önleme).
//!
//! `tc_kimlik::bigint` ile sayısal (int8) bir kolon üretir. Proxy bu kolonu
//! maskelerken '*' yerine RAKAM ('0') kullanmalı; böylece maskeli değer hâlâ
//! GEÇERLİ bir tamsayı olur ve istemci sürücüsü type-casting hatası vermez.
//!
//! simple_query kullanılır (TEXT format) — bu, sayısal kolonun metin olarak
//! döndüğü ve '*' maskesinin çökme yaratacağı senaryodur.
//!
//! Çalıştırma: VK_TARGET=127.0.0.1:6432 cargo run --example faz_numeric

use tokio_postgres::{NoTls, SimpleQueryMessage};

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

    // tc_kimlik::bigint -> sayısal kolon; takma ad "gizli".
    let rows = client
        .simple_query("SELECT tc_kimlik::bigint AS gizli FROM customers ORDER BY id LIMIT 3")
        .await?;

    let mut all_ok = true;
    println!("{:<16} {:<10} {}", "MASKELİ DEĞER", "SAYI MI?", "yorum");
    println!("{}", "-".repeat(46));
    for msg in &rows {
        if let SimpleQueryMessage::Row(r) = msg {
            let v = r.get(0).unwrap_or("");
            let parses = v.parse::<i64>().is_ok();
            if !parses {
                all_ok = false;
            }
            println!(
                "{:<16} {:<10} {}",
                v,
                if parses { "EVET ✔" } else { "HAYIR ✗" },
                if v.contains('*') {
                    "'*' -> ÇÖKME riski"
                } else {
                    "rakam maskesi -> güvenli"
                }
            );
        }
    }

    println!();
    if all_ok {
        println!(
            "✔ Sayısal kolon maskeli ama HÂLÂ geçerli tamsayı — type-casting çökmesi ÖNLENDİ."
        );
    } else {
        println!("✗ Maskeli değer sayı değil — istemci sürücüsü çökerdi!");
    }
    Ok(())
}
