# VeriKalkanı — Go vs Rust Benchmark Sonuçları

> Ölçüm tarihi: 2026-07-07 · Ortam: Windows 11, Docker Desktop (PostgreSQL 16 Linux VM'de)

## Amaç
Aynı mimariyi (şeffaf L7 proxy + PII maskeleme) uygulayan **Go** ve **Rust**
sürümlerinin performansını, aynı iş yükü altında karşılaştırmak. Bu, projenin
başlıca akademik katkısıdır: *"Yüksek throughput'lu bir L7 veritabanı proxy'si
için Go vs Rust."*

## Yöntem
- **İstemci:** `rust/examples/bench.rs` — tek PostgreSQL bağlantısı üzerinden, ısınma
  (100 sorgu) sonrası **3000 sıralı `SELECT`** (`customers` tablosu, 5 kolon × 4 satır).
- **3 senaryo:** (1) doğrudan DB, (2) Go proxy üzerinden, (3) Rust proxy üzerinden.
- Her senaryo izole, ardışık **2+ koşu**; sayılar koşular arası tutarlıydı.
- **Adil karşılaştırma için:** Go proxy `VK_QUIET=1` ile çalıştırıldı (satır-başı
  loglama kapalı; Rust zaten satır loglamıyor). İki proxy de **release/optimize**
  derlemeli. Aynı maskeleme işi (TC/kart/telefon/e-posta/IBAN) her ikisinde de aktif.
- **Metrik:** qps (sorgu/sn) ve sorgu başına ortalama gecikme (µs).

## Sonuçlar

| Senaryo | qps (ort.) | ort. gecikme | Proxy ek yükü |
|---|---:|---:|---:|
| **Doğrudan DB** (proxy yok) | ~674 | ~1485 µs | — (taban) |
| **Go proxy** (maskeleme) | ~470 | ~2125 µs | **+~640 µs** |
| **Rust proxy** (maskeleme) | ~580 | ~1724 µs | **+~239 µs** |

Ham koşular:
```
DIRECT  qps=684 / 663      (~1462-1508 µs)
GO      qps=464 / 465 / 474 / 479   (~2086-2156 µs)
RUST    qps=578 / 582      (~1718-1731 µs)
```

## Analiz
- **Rust'ın proxy ek yükü, Go'nunkinin ~%37'si** (≈ +239 µs vs +640 µs) — yani
  Rust, maskeleme için Go'dan **~2.7× daha az gecikme** ekliyor.
- **Throughput'ta Rust, Go'dan ~%23 daha yüksek** (~580 vs ~470 qps).
- Muhtemel nedenler: Rust'ta çöp toplayıcı (GC) yok ve hot path'te daha az tahsis;
  `tokio` async I/O ile düşük ek yük. Go'nun goroutine + GC modeli bu byte-yoğun
  iş için biraz daha fazla ek yük getiriyor. (İki dil de "hızlı"dır; fark ölçek/gecikme
  hassasiyeti yüksek senaryolarda önem kazanır.)

## Sınırlamalar / Dürüstlük Notları
- **Yüksek taban gecikme (~1.5 ms):** Docker Desktop, PostgreSQL'i bir Linux VM'de
  çalıştırdığından "doğrudan" bağlantı bile bu ağ katmanından geçiyor. Gerçek bir
  Linux sunucuda mutlak sayılar çok daha düşük olur; ama **göreli karşılaştırma anlamlıdır.**
- **Tek bağlantı, sıralı sorgu** — gecikme odaklı ölçüm. Eşzamanlı çok-bağlantılı
  throughput ve p99 kuyruk gecikmesi ayrıca ölçülmeli (gelecek çalışma).
- **Run-to-run varyans mevcut:** erken tek bir koşuda fark daha küçük çıkmıştı
  (Rust ~%5); izole tekrarlı koşularda fark istikrarlı biçimde büyüdü. Windows/Docker
  gürültüsü sebebiyle sayılar makine ve ana yüke göre değişir.
- Bellek ve CPU profili henüz alınmadı (rapor için sıradaki iş).

## Tekrar üretmek için
`benchmarks/README.md`'ye bakın.
