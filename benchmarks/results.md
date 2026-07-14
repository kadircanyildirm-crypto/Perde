# VeriKalkanı — Go vs Rust Benchmark Sonuçları

> Ölçüm tarihi: 2026-07-07 · Ortam: Windows 11, Docker Desktop (PostgreSQL 16 Linux VM'de)
>
> ⚠️ **Bu bölüm M1 düzeltmesinden ÖNCEKİ ölçümdür ve o haliyle korunmuştur.**
> Güncel (M1 sonrası, eşit işlevsellikli) ölçüm için bkz. [§ M1 sonrası yeniden
> ölçüm](#m1-sonrası-yeniden-ölçüm-2026-07-14).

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

### Eşzamanlı yük (16 bağlantı, p99 dahil)
16 eşzamanlı bağlantı, her biri 400 sorgu (toplam 6400), 2'şer koşu ortalaması:

| Senaryo | qps (ort.) | p50 gecikme | p99 gecikme |
|---|---:|---:|---:|
| Doğrudan DB | ~3990 | ~3410 µs | ~8180 µs |
| Go proxy | ~2926 | ~4720 µs | ~10220 µs |
| Rust proxy | ~3623 | ~3790 µs | ~8680 µs |

Eşzamanlı senaryoda da bulgu tutarlı ve hatta daha belirgin:
- **Throughput:** Rust ~3623 qps, doğrudan DB'ye (~3990) çok yakın (~%9 ek yük);
  Go ise ~2926 qps'e düşüyor (~%27 ek yük). Rust, Go'dan **~%24 daha yüksek** throughput.
- **p99 kuyruk gecikmesi:** Rust ~8680µs vs Go ~10220µs — Rust **~%15 daha iyi**
  kuyruk gecikmesi. Yük altında Go'nun GC ve zamanlayıcı ek yükü kuyruk gecikmesini
  büyütüyor.

### Bellek ve CPU (16 bağlantılı yük, ~19.200 sorgu)

| Ölçüt | Go proxy | Rust proxy | Fark |
|---|---:|---:|---:|
| Boşta RSS | ~8.1 MB | ~5.1 MB | Rust ~%37 az |
| Yük altında RSS | ~15.7 MB | ~5.8 MB | **Rust ~2.7× az** |
| CPU süresi | ~17.0 s | ~7.6 s | **Rust ~2.2× az** |

Rust'ın belleği yük altında neredeyse sabit kalırken (~+0.7 MB), Go'nun RSS'i GC
yığını nedeniyle ~2× büyür (~+7.6 MB). CPU tarafında da Rust yaklaşık yarı yarıya
daha az işlemci süresi kullanır. Bu, gecikme/throughput bulgularıyla tutarlıdır:
Rust bu byte-yoğun veri düzlemi için belirgin biçimde daha kaynak-verimlidir.
(Ölçüm: Windows Process `WorkingSet64` ve `TotalProcessorTime`; mutlak değil,
**göreli** karşılaştırma anlamlıdır.)

## Analiz
- **Rust'ın proxy ek yükü, Go'nunkinin ~%37'si** (≈ +239 µs vs +640 µs) — yani
  Rust, maskeleme için Go'dan **~2.7× daha az gecikme** ekliyor (tek bağlantı).
- **Eşzamanlı yükte:** Rust throughput'ta ~%24 önde ve p99'da ~%15 daha iyi.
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

---

## M1 sonrası yeniden ölçüm (2026-07-14)

> Ortam: Windows 11, Docker Desktop (PostgreSQL 16). İlgisiz container'lar ölçüm
> süresince durduruldu (öncesinde ~%76 CPU rekabeti vardı ve ölçümü geçersiz
> kılıyordu). Her iki proxy release derlemeli, Go `VK_QUIET=1`.

### Neden yeniden ölçüldü?

Denetim #17/#18'de **M1** (genişletilmiş sorgu protokolünde bayat RowDescription)
düzeltildi. Bu, her iki proxy'ye de **istemci→DB yönünü parse etme** işi ekledi
(Parse/Bind/Describe/Execute izleme). Önceki tablo M1 ÖNCESİ ölçümdür; ayrıca
düzeltme önce yalnız Go'ya girdiğinden bir ara dönemde karşılaştırma **eşit iş
yapmayan** iki uygulamayı ölçüyordu. M1 Rust'a da portlandıktan (#18) sonra
karşılaştırma yeniden simetriktir ve ölçüm tekrarlanmıştır.

**Uygulama simetrisi notu:** İlk yeniden ölçümde Go'nun izleyicisi okuma başına
tampon tahsis ediyordu (`pending` kuyruk dilimine yeniden atanıyor → kapasite
kaybı), Rust'ın `Vec`'i ise kapasiteyi koruyordu. Bu, Go'yu haksız yere
cezalandıran bir **uygulama asimetrisiydi**; Go yerinde sıkıştırmaya (`copy`)
çevrildi ve ölçüm ondan sonra alındı. Aşağıdaki sayılar eşit tampon stratejisiyle.

### Eşzamanlı yük — 16 bağlantı × 400 sorgu (6 koşu, **medyan**)

Birincil sonuç budur: bu senaryo CPU/throughput sınırlıdır, yani proxy'nin yaptığı
iş ölçülebilir.

| Senaryo | qps | p50 | p99 | Proxy ek yükü (p50) |
|---|---:|---:|---:|---:|
| Doğrudan DB | ~4089 | ~3366 µs | ~7152 µs | — (taban) |
| Go proxy | ~2348 | ~6075 µs | ~12730 µs | **+~2709 µs** |
| Rust proxy | ~3004 | ~4580 µs | ~8906 µs | **+~1214 µs** |

- **Throughput:** Rust, Go'dan **~%28 daha yüksek** (~3004 vs ~2348 qps).
- **p99 kuyruk gecikmesi:** Rust **~%30 daha iyi** (~8906 vs ~12730 µs).
- **Gecikme ek yükü:** Rust, Go'nun **~%45'i kadar** ek yük getiriyor (~2.2× az).

M1 öncesine göre iki uygulama da beklendiği gibi yavaşladı (Go ~2926→~2348, ~%20;
Rust ~3623→~3004, ~%17) — eklenen istemci-yönü parse işinin bedeli. Taban
(doğrudan DB) karşılaştırılabilir kaldı (~3990→~4089). **Oranlar korundu:** bulgu
M1 öncesiyle aynı yönde ve büyüklükte, artık *eşit işlevsellikle*.

### Tek bağlantı — 3000 sıralı sorgu (5 koşu, medyan)

| Senaryo | qps | p50 |
|---|---:|---:|
| Doğrudan DB | ~590 | ~1363 µs |
| Go proxy | ~469 | ~1800 µs |
| Rust proxy | ~498 | ~1726 µs |

> **Bu senaryo bu makinede GÜVENİLİR DEĞİLDİR — dürüstçe belirtilmelidir.**
> Koşular arası oynaklık, Go/Rust farkından büyüktür: bazı koşularda proxy,
> doğrudan DB'den "hızlı" çıkmıştır (ör. Go 598 qps vs doğrudan 587) ki bu
> fiziksel olarak imkânsızdır ve ölçüm gürültüsünü kanıtlar. Sebep: tek bağlantılı
> senaryo **gecikme sınırlıdır** ve Docker Desktop'ın VM/ağ katmanı, proxy'nin CPU
> işinin yanında baskın gelir. Bu yüzden tek-bağlantı sayıları Go ile Rust'ı
> ayırmak için kullanılmamalıdır; M1 ÖNCESİ tablodaki tek-bağlantı farkı
> (~%23) da bu ölçüde temkinli okunmalıdır.
>
> Sonuç: **Go vs Rust ayrımı için 16-bağlantılı (CPU-sınırlı) senaryo esas alınır.**
> Orada fark tutarlı ve tekrar üretilebilirdir (6 koşunun 5'inde aynı sıralama).

### Bulgu

Eşit işlevsellikle (her iki tarafta da M1 izleme aktif), bu byte-yoğun veri düzlemi
için Rust'ın avantajı **korunmuştur**: yük altında ~%28 daha yüksek throughput,
~%30 daha iyi p99 ve ~2.2× daha az gecikme ek yükü. M1'in eklediği istemci-yönü
parse işi her iki dili de benzer oranda (~%17-20) yavaşlatmıştır; yani düzeltmenin
bedeli dile özgü değildir.
