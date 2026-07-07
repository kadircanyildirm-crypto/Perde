# VeriKalkanı 🛡️

**Şeffaf L7 Veritabanı PII Maskeleme Proxy'si** — Uygulama ile veritabanı arasına görünmez biçimde oturur; sonuç setlerindeki hassas verileri (TC Kimlik, kredi kartı, telefon, e-posta, IBAN) gerçek zamanlı maskeler.

> Go ve Rust'ta karşılaştırmalı olarak geliştirilmektedir. Detaylı plan: [ROADMAP.md](./ROADMAP.md)

---

## Durum

| Bileşen | Durum |
|---|---|
| Rust — şeffaf TCP proxy (Faz 1) | ✅ Çalışıyor |
| PostgreSQL protokol parse (Faz 2) | ⬜ Sırada |
| PII motoru (Faz 3) | ⬜ |
| Go implementasyonu | ⬜ (Go kurulacak) |

---

## Hızlı Başlangıç

### 1. Test veritabanlarını ayağa kaldır (Docker)
```bash
docker compose up -d
# PostgreSQL :5432  ·  MySQL :3306  ·  demo/demo, veritabanı: demo
```
Seed veri: `customers` tablosu, sahte PII içeren birkaç satır.

### 2. Rust proxy'sini derle ve çalıştır
```bash
cd rust
cargo run
# Varsayılan: 127.0.0.1:6432 dinler -> 127.0.0.1:5432'ye (PostgreSQL) iletir
```
Farklı port/hedef için:
```bash
VK_LISTEN=127.0.0.1:6432 VK_UPSTREAM=127.0.0.1:5432 cargo run
```

### 3. Proxy üzerinden bağlan ve test et
```bash
# Not: MVP şifresiz bağlantıda çalışır -> sslmode=disable
psql "host=127.0.0.1 port=6432 user=demo password=demo dbname=demo sslmode=disable"

demo=> SELECT full_name, tc_kimlik, credit_card, phone FROM customers;
```
Şu an proxy sadece **şeffaf geçiş** yapıyor (Faz 1) — veriyi aynen görürsün. Maskeleme Faz 3–4'te devreye girecek.

---

## Mimari

```
[Uygulama] → [VeriKalkanı Proxy] → [Veritabanı]
                  │
    ┌─────────────┴──────────────┐
    │ Protokol Adaptörleri (PG/MySQL) │  ← DB'ye özgü
    ├────────────────────────────┤
    │ Çekirdek PII Motoru         │  ← DB'den bağımsız
    └────────────────────────────┘
```

Ayrıntı için [ROADMAP.md](./ROADMAP.md).
