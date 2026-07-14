//! M1 doğrulaması: ÖNBELLEKLİ prepared statement + BAYAT RowDescription.
//!
//! # Senaryo (gerçek sürücü davranışı)
//!
//! Sürücüler (tokio-postgres, pgx, JDBC...) bir statement'ı bir KEZ hazırlar
//! (Parse+Describe -> sunucu RowDescription yollar) ve önbelleğe alır. Sonraki
//! çalıştırmalar yalnızca Bind+Execute'tur: **sunucu RowDescription GÖNDERMEZ.**
//!
//! ```text
//!   1. prepare(full_name)  -> RowDescription [full_name]
//!   2. prepare(tc_kimlik)  -> RowDescription [tc_kimlik]   <- proxy'nin gördüğü SON tanım
//!   3. query(full_name)    -> yalnız Bind+Execute, RowDescription YOK!
//! ```
//!
//! 3. adımda proxy "en son gördüğü" RowDescription'a ([tc_kimlik]) dayanırsa,
//! `full_name` değerine TC kolon kuralını uygular. Kolon kuralları değeri
//! DOĞRULAMADAN maskelediğinden, PII OLMAYAN veri BOZULUR.
//!
//! id=3 satırı özellikle seçildi: full_name='Mehmet Kaya' (11 ASCII byte) ve
//! tc_kimlik='29292929292' (11 byte) aynı uzunlukta -> aynı-uzunluk maskesi
//! devreye girer ve bozulma GÖRÜNÜR olur.
//!
//! Çalıştırma: VK_TARGET=127.0.0.1:6432 cargo run --example faz_m1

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

    // 1+2) İki statement hazırlanır. Sunucu her biri için RowDescription yollar;
    //      proxy'nin gördüğü SON tanım [tc_kimlik] olur (bayat kaynak).
    let stmt_name = client
        .prepare("SELECT full_name FROM customers WHERE id = 3")
        .await?;
    let stmt_tc = client
        .prepare("SELECT tc_kimlik FROM customers WHERE id = 3")
        .await?;

    // 3) ÖNBELLEKLİ sorgular: Bind+Execute, Describe YOK -> RowDescription gelmez.
    let name: String = client.query_one(&stmt_name, &[]).await?.get(0);
    let tc: String = client.query_one(&stmt_tc, &[]).await?.get(0);

    println!("full_name (PII DEĞİL) : {name:?}");
    println!("tc_kimlik (PII)       : {tc:?}");
    println!();

    let mut fail = false;

    // A) BOZULMA testi: bayat [tc_kimlik] kuralı full_name'e uygulanmamalı.
    if name.trim() != "Mehmet Kaya" {
        println!("✗ M1 BOZULMA: PII olmayan full_name, bayat TC kolon kuralıyla maskelendi!");
        fail = true;
    } else {
        println!("✓ full_name bozulmadı — bayat kolon kuralı uygulanmadı");
    }

    // B) SIZINTI testi: tc_kimlik yine maskelenmeli. tokio-postgres sonuçları
    //    BINARY bind eder; CHAR(11)'in binary kodlaması string byte'larının
    //    aynısıdır -> kolon adına göre maskelenebilmeli.
    if tc.contains("29292929292") {
        println!("✗ SIZINTI: tc_kimlik maskelenmedi (binary yolda kolon kuralı çalışmadı)!");
        fail = true;
    } else {
        println!("✓ tc_kimlik maskelendi — binary formatta, kolon adıyla");
    }

    if fail {
        std::process::exit(1);
    }
    println!("\n✅ M1 doğrulandı: önbellekli prepared statement'ta kolon bağlamı doğru çözüldü.");
    Ok(())
}
