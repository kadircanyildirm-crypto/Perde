# VeriKalkanı — Şeffaf L7 Veritabanı PII Maskeleme Proxy'si
### Eksiksiz Proje Yol Haritası · Go + Rust Karşılaştırmalı

> **Tek cümlelik tanım:** Uygulama ile client-server veritabanları arasına şeffaf biçimde oturan; veritabanından dönen sonuç setlerindeki hassas verileri (TC Kimlik, kredi kartı, telefon, e-posta, IBAN) gerçek zamanlı tespit edip maskeleyen; protokolden bağımsız, eklenti (adaptör) mimarili bir L7 proxy — **hem Go hem Rust'ta uygulanıp performansı karşılaştırılır.**

> **Kod adı:** `VeriKalkanı` (geçici)

---

## 0. Vizyon ve Kapsam

### Ne yapıyoruz?
Uygulama, veritabanına doğrudan bağlandığını sanır. Aslında proxy'mize bağlanır. Proxy, sorguyu aynen iletir; **geri dönen sonuç satırlarındaki** hassas verileri maskeler ve uygulamaya maskelenmiş halini verir.

```
┌────────────┐      ┌──────────────────────┐      ┌────────────┐
│ Uygulama   │─────▶│   VeriKalkanı Proxy   │─────▶│ Veritabanı │
│ (Backend)  │◀─────│  (maskeleme burada)   │◀─────│ (PG/MySQL) │
└────────────┘      └──────────────────────┘      └────────────┘
   "555*******"          maskeler                  "5551234567"
```

### İki katmanlı mimari (projenin kalbi)
```
┌───────────────────────────────────────────────────────┐
│  PROTOKOL ADAPTÖRLERİ  (DB'ye özgü — zor kısım)         │
│  [PostgreSQL] [MySQL] [SQL Server (PoC)] ...            │  ← eklenti
└─────────────────────────┬─────────────────────────────┘
                          │ ortak arayüz:
                          │ "işte kolonlar, işte satır değerleri"
┌─────────────────────────▼─────────────────────────────┐
│  ÇEKİRDEK MOTOR  (DB'den bağımsız — bir kere yazılır)   │
│  PII Tespit (TC/Luhn/regex) + Maskeleme + Konfig        │
└───────────────────────────────────────────────────────┘
```
Bu mimari **hem Go hem Rust'ta** uygulanır. Çekirdek motor bir kere (her dilde) yazılır; yeni bir veritabanı = yeni bir adaptör.

### Karşılaştırmalı yaklaşım (Go vs Rust)
Aynı mimari iki dilde uygulanır, kafa kafaya benchmark'lanır. **FFI yok** — iki temiz kod tabanı. Bilimsel katkı: *"Yüksek throughput'lu L7 proxy için Go vs Rust: latency, throughput, bellek ve geliştirme eforu analizi."*

```
   Go sürümü          Rust sürümü
  [proxy+motor]     [proxy+motor]
        \               /
         benchmark karşılaştırması → bilimsel analiz
```

**İş yükünü yönetme:** Go tam ürünü (2 adaptör) uygular. Rust, adil karşılaştırma için **veri düzlemini** (proxy + PostgreSQL parse + maskeleme) uygular — yani performans-kritik hot path. Böylece 2x iş, yönetilebilir bir kapsama iner.

### Kapsam sınırları (dürüstçe)
- ✅ **Kapsam içi:** Ağ üzerinden konuşan (client-server) veritabanları — PostgreSQL, MySQL/MariaDB, (stretch) SQL Server / MongoDB.
- ❌ **Kapsam dışı:** Gömülü (embedded) DB'ler — SQLite. Ağ katmanı yok → proxy'lenemez.
- ⚠️ **TLS:** MVP şifresiz bağlantıda çalışır; TLS-terminating mod stretch hedeftir.

---

## 1. Başarı Kriterleri (Definition of Done)

### 🎯 MVP — Olmazsa Olmaz · ✅ TAMAMLANDI
- [x] Şeffaf TCP proxy: uygulama proxy üzerinden sorunsuz sorgu çalıştırabiliyor (Rust + Go).
- [x] PostgreSQL sonuç setlerini parse edebiliyor (text format).
- [x] Çekirdek motor 5 PII tipini tespit ediyor: TC Kimlik, kredi kartı, telefon, e-posta, IBAN.
- [x] Hassas veriler maskeleniyor, bağlantı bozulmuyor (byte-identik iletim, uçtan uca doğrulandı).
- [x] "Emin değilsen dokunma" (fail-open) çalışıyor.
- [x] Birim testleri geçiyor (10/10).

### 🚀 Tam Sürüm — Hedeflenen
- [x] **Go** implementasyonu tamamlanmış (PostgreSQL + MySQL adaptörleri).
- [x] **Rust** veri düzlemi implementasyonu tamamlanmış (PostgreSQL).
- [x] **Go vs Rust benchmark raporu** (latency, throughput).
- [x] Konfig dosyası (JSON/YAML) + **rol-tabanlı maskeleme** (`VK_CONFIG`, `VK_ROLE`; developer/analyst/admin).
- [x] Demo script'i (`scripts/demo.ps1`) — iki DB için öncesi/sonrası.
- [x] pgproto + myproto + config birim testleri (kısmi-paket tamponlama dahil).

### 🌟 Stretch
- [x] **TLS-terminating mod** — şifreli (sslmode=require) bağlantılar da maskeleniyor (`VK_TLS=1`).
- [x] Eşzamanlı throughput/p99 · Bellek/CPU profili · **Web izleme paneli** (`VK_METRICS`, canlı HTML).
- [x] YAML konfig + rol-tabanlı maskeleme (`VK_ROLE`).
- [x] **3. adaptör PoC: MongoDB** (`internal/mongo`) — NoSQL/BSON, özyinelemeli, aynı motor (birim testli). Artık **3 protokol, 1 motor** (2 tam + 1 PoC — orijinal plan tamamlandı).
- [x] Sunum slaytları (`docs/sunum.html`).
- [x] **Binary/extended protokol (PostgreSQL):** text + binary formatlar uçtan uca doğrulandı (`faz_binary` — metin-tipi PII her iki formatta maskeleniyor).
- [x] **Tam TLS sertifika yönetimi:** dosyadan PEM (`VK_TLS_CERT`/`VK_TLS_KEY`) + üretim aracı (`cmd/gencert`), uçtan uca doğrulandı.
- [x] **Hardening:** panic kurtarma + upstream dial timeout + **graceful shutdown** (SIGINT/SIGTERM) + **/healthz**.
- [x] **MySQL prepared/binary** sorguları bozulmadan çalışır (açık Prepare ile uçtan uca doğrulandı; string PII değer-taramasıyla maskelenir, veri bütünlüğü korunur).
- [x] **Containerization + dağıtım:** `Dockerfile` (distroless/nonroot) + `docker compose up -d proxy` (container'da çalışır, sidecar) + **CI** (`.github/workflows/ci.yml`).
- [x] **Binary yolda kolon-adı garantili maskeleme (PostgreSQL):** istemci tarafı
      genişletilmiş sorgu izleme (`pgproto.ExtState` — Parse/Bind/Describe/Execute).
      Önbellekli prepared statement'ta bayat RowDescription sorunu (M1) kapatıldı;
      format kararı artık kolon bazında + tip-farkında. Uçtan uca doğrulandı
      (`faz_m1`): eski kodda `full_name` "Meh******ya" olarak **bozuluyordu**.
- [x] **M1 Rust veri düzlemine portlandı + benchmark yenilendi** (`rust/src/extended.rs`).
      Parite geri kazanıldı; §7.1 artık eşit işlevsellikte ölçüm: 16 bağlantıda Rust
      ~%28 daha yüksek throughput, ~%30 daha iyi p99. M1 iki dili de benzer oranda
      yavaşlattı (Go ~%20, Rust ~%17) → oranlar korundu.
- [ ] (İleri) SQL Server (TDS) adaptörü · **bare-metal Linux benchmark** (Docker
      Desktop VM katmanı tek-bağlantı senaryosunu ölçülemez kılıyor — metodolojik
      gereklilik, bkz. RAPOR §7.1) · upstream TLS MySQL/Mongo (M11).

---

## 2. Teknoloji Yığını (Stack)

| Katman | Seçim | Rol |
|---|---|---|
| **Dil A** | **Go** | Tam ürün: 2 adaptör + motor. Hızlı iterasyon, goroutine eşzamanlılığı, tek binary. |
| **Dil B** | **Rust** | Veri düzlemi: proxy + PG parse + maskeleme (hot path). `tokio` async, en yüksek performans. |
| Test DB | Docker: PostgreSQL 16, MySQL 8 | İzole, tekrar üretilebilir ortam. |
| Sahte veri | Seed SQL + (ileride) `Faker` | Gerçek PII kullanmadan test. |
| Benchmark | `pgbench`, `wrk`, özel yük scripti | Go vs Rust ölçümü. |
| Versiyon | Git + GitHub | — |

**Kurulum durumu:** Rust ✅ · Docker ✅ · Git ✅ · **Go ✅ (1.26.4)**

---

## 3. Faz Faz Yol Haritası (~16 hafta)

> **Strateji:** Önce **Rust** ile iskelet (kurulu), sonra **Go** ile tam ürün, en son **karşılaştırma**. Ekipseniz Go ve Rust hatları paralel ilerleyebilir.

### FAZ 0 — Temel & Araştırma · Hafta 1  ·  🔄 devam ediyor
- [x] Git deposu + dizin yapısı + README + ROADMAP.
- [x] Docker Compose: PostgreSQL + MySQL + sahte PII'li seed veri.
- [x] Rust workspace + çalışan şeffaf TCP proxy iskeleti.
- [x] Go kurulumu (1.26.4) + Go workspace (`go/`, modül, çalışan şeffaf proxy).
- [x] PostgreSQL Frontend/Backend Protocol notlarını çıkar (`docs/protocol-notes.md`).
- 📦 **Çıktı:** ✅ Çalışan geliştirme ortamı + protokol notları + iki dilde Faz 1 proxy.

### FAZ 1 — Şeffaf TCP Proxy (İskelet) · Hafta 2–3
- [x] **Rust:** Çift yönlü byte akışı (`copy_bidirectional`), bağlantı yaşam döngüsü.
- [x] **Doğrulama (Rust):** Gerçek PostgreSQL istemcisi (`tokio-postgres`) proxy üzerinden `customers` tablosunu çekti — 4 satır. Test: `cargo run --example faz1_test`.
- [x] **Doğrulama (Go):** Aynı test Go proxy üzerinden de geçti — birebir 4 satır. Parite sağlandı.
- [ ] Kısmi paket / backpressure stres testleri (Faz 2 ile birlikte).
- 📦 **Çıktı:** ✅ İki dilde de uygulamanın fark etmeden kullanabildiği transparan proxy.

### FAZ 2 — PostgreSQL Protokol Parse'ı · Hafta 4–6 · ✅ (Go)
- [x] **(Go)** Mesaj tiplerini tanı: `T` (RowDescription), `D` (DataRow) — `internal/pgproto`.
- [x] **(Go)** `RowDescription`'dan kolon adları; `DataRow`'dan değerler (text format).
- [x] **(Go)** Mesaj çerçeveleme + TCP segmentleri arası tampon (`Framer.Feed`).
- [x] **(Go) Doğrulama:** Sonuç kolon+değerleri loglandı; iletim byte-identik (1163 B), veri bozulmadı.
- [x] **(Rust)** Aynı parser + maskeleme portu (`rust/src/pgproto.rs`) — Faz 6'da tamamlandı, parite doğrulandı.
- 📦 **Çıktı:** ✅ Sonuç setlerini "gören" ama dokunmayan proxy (Go + Rust).

### FAZ 3 — Çekirdek PII Motoru (DB-agnostic) · Hafta 6–8 · ✅ (Go)
- [x] Arayüz: `Mask(kolon adı, değer)` → `(maskeli değer, maskelendi mi?)` — `internal/engine`.
- [x] Detektörler: **TC Kimlik** (checksum), **kredi kartı** (Luhn), **telefon**, **e-posta**, **IBAN** (mod-97).
- [x] Kolon adı kuralı + değer doğrulaması (heuristik tarama) kombinasyonu.
- [x] Konfig (kolon kuralları, kod içi `Default()`) + her detektör için **birim testleri (10/10 geçti)**.
- [ ] (İyileştirme) Kuralları harici YAML/JSON konfig dosyasına taşı — sonraya.
- 📦 **Çıktı:** ✅ Bağımsız, test edilmiş tespit kütüphanesi.

### FAZ 4 — Entegrasyon: PostgreSQL Maskeleme · Hafta 8–10 · ⭐ ✅ MVP BİTTİ (Go)
- [x] Motoru `DataRow` yeniden yazımına entegre et (`pgproto.Processor`, yerinde maskeleme).
- [x] **Aynı-uzunlukta maske** (`5551234567`→`555*******`) — mesaj uzunluğu değişmez.
- [x] **Fail-open:** anlamsız/kısmi paket → aynen ilet, bağlantı bozulmaz.
- [x] **Uçtan uca test:** istemci `tc_kimlik=100******46`, `credit_card=************1111` aldı; `db→client` byte sayısı değişmedi (1174 B).
- 📦 **Çıktı:** ✅ Çalışan PostgreSQL PII maskeleme proxy'si = **MVP TAMAM.**

### FAZ 5 — Go Tam Ürün + MySQL Adaptörü · Hafta 10–12 · ✅
- [x] Go'da: transparan proxy + PostgreSQL adaptörü + çekirdek motor.
- [x] Go'da MySQL adaptörü (`internal/myproto`): paket çerçeveleme + result-set
      durum makinesi (auth→kolon tanımları→satırlar) + length-encoded değer maskeleme.
- [x] Protokol-seçmeli proxy (`VK_PROTO=postgres|mysql`) — **aynı motor, iki adaptör**.
- [x] Uçtan uca doğrulandı: `go-sql-driver` istemcisi MySQL proxy'den maskeli veri aldı
      (`tc_kimlik=100******46`...). Birim testleri (lenenc/kolon adı/satır) geçti.
- 📦 **Çıktı:** ✅ Go tarafı tam ürün — **2 gerçek DB protokolü, 1 çekirdek motor** ("tüm veritabanları" iddiası kanıtlandı).

### FAZ 6 — Rust Veri Düzlemi + Benchmark · Hafta 12–14 · 🔄 devam
- [x] Rust'ta PostgreSQL parse + maskeleme (`rust/src/{engine,pgproto}.rs`) — Go ile aynı özellik seti, PII motoru portu, birim testleri 6/6 geçti, uçtan uca parite doğrulandı (aynı maskeli çıktı).
- [x] **Go vs Rust benchmark:** gecikme/throughput ölçüldü (`benchmarks/results.md`).
      **Sonuç:** Rust proxy ek yükü ~+239µs, Go ~+640µs → Rust ~2.7× daha az gecikme,
      ~%23 daha yüksek throughput (~580 vs ~470 qps). Detay + sınırlamalar raporda.
- [x] Bellek/CPU profili (Rust ~2.7× az bellek, ~2.2× az CPU — `benchmarks/results.md`).
- [x] Eşzamanlı çok-bağlantılı throughput + p99 ölçümü (16 bağlantı).
- [x] Stretch: **TLS-terminating mod** (`VK_TLS=1`) — uçtan uca doğrulandı.
- 📦 **Çıktı:** ✅ Karşılaştırmalı benchmark raporu (`benchmarks/results.md`).

### FAZ 7 — Dokümantasyon, Rapor & Demo · Hafta 14–16 · ✅ (taslak)
- [x] Mimari dokümanı + Go vs Rust analizi (`docs/RAPOR.md` — akademik rapor taslağı).
- [x] Canlı demo scripti (`scripts/demo.ps1`).
- [x] Protokol notları (`docs/protocol-notes.md`), benchmark raporu (`benchmarks/results.md`).
- [x] Sunum slaytları (`docs/sunum.html` — tarayıcıda gezilen 13 slayt; dağıtım slaytı dahil).
- 📦 **Çıktı:** ✅ Rapor taslağı + slaytlar + çalışan demo + benchmark.

---

## 4. Dizin Yapısı

```
verikalkani/
├── rust/                     # Rust implementasyonu (veri düzlemi)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs           # FAZ 1: transparan TCP proxy ✅
│       ├── proxy/            #   bağlantı yönetimi
│       ├── protocol/         #   PostgreSQL adaptörü
│       └── engine/           #   PII motoru (detektörler + maskeleme)
├── go/                       # Go implementasyonu (tam ürün) — Go kurulunca
│   ├── go.mod
│   ├── cmd/proxy/
│   └── internal/
│       ├── proxy/  protocol/{postgres,mysql}/  engine/detectors/
├── deployments/
│   └── seed/                 # postgres-init.sql, mysql-init.sql (sahte PII)
├── benchmarks/               # Go vs Rust yük testleri + sonuçlar
├── docs/                     # protocol-notes.md, mimari diyagramları
├── shared/                   # ortak konfig şeması, test vektörleri
├── docker-compose.yml        # PG + MySQL test ortamı
├── ROADMAP.md
└── README.md
```

---

## 5. Correctness (Doğruluk) İlkeleri — Değişmez Kurallar

1. **Emin değilsen dokunma (Fail-open):** Parse edilemeyen paket → aynen ilet, bozma.
2. **Aynı-uzunlukta maske:** Byte sayısını koru → length alanlarını yeniden hesaplama.
3. **Sadece sonuç setine dokun:** Auth, keepalive, transaction mesajları aynen geçsin.
4. **Bağlantıyı asla düşürme:** En kötü senaryo bir verinin maskelenmemesi olsun.
5. **Her detektör test edilmeli:** Yanlış pozitif ve yanlış negatif ayrı ayrı.

---

## 6. Risk Kaydı

| Risk | Olasılık | Etki | Önlem |
|---|---|---|---|
| TLS'li bağlantıları okuyamama | Yüksek | Yüksek | MVP şifresizde; TLS stretch; raporda açıkla |
| Binary/extended protocol (ORM'ler) | Yüksek | Orta | Önce text; binary'yi fail-open geç |
| İki dil = 2x iş | Orta | Yüksek | Rust'ı veri düzlemiyle sınırla; ortak tasarım |
| Kısmi paket / buffering | Orta | Yüksek | Faz 1'de sağlam çerçeveleme + test |
| Kapsam şişmesi | Yüksek | Yüksek | 2 tam + 1 PoC adaptör; mimariyle iddia |
| PII yanlış pozitif/negatif | Orta | Orta | Kolon adı + değer doğrulama; birim testi |

---

## 7. Akademik Katkı / Özgünlük

1. **🏆 Go vs Rust performans karşılaştırması** — yüksek throughput'lu L7 proxy bağlamında latency/throughput/bellek/geliştirme eforu analizi. **(Başlıca bilimsel katkı.)**
2. **Türkiye'ye özgü PII** — TC Kimlik ve TR IBAN doğrulama algoritmalarıyla tespit.
3. **Protokolden bağımsız eklenti mimarisi** — tek motor, çok DB.
4. **Fail-open güvenlik modeli** — veri bütünlüğünü koruyan tasarım.

---

## 8. Hemen Sonraki Adımlar

1. [x] Repo iskeleti + Docker ortamı + Rust transparan proxy.
2. [x] Docker ortamı ayağa kalktı, proxy üzerinden uçtan uca test geçti (Faz 1 doğrulandı, Rust+Go).
3. [x] Go kuruldu (1.26.4) → Go workspace.
4. [x] FAZ 2: PostgreSQL protokol parse'ı (`RowDescription` / `DataRow`) — Go, doğrulandı.
5. [x] FAZ 3: Çekirdek PII motoru + birim testleri (10/10).
6. [x] **FAZ 4: Maskeleme entegrasyonu → ⭐ MVP TAMAM** (Go, uçtan uca doğrulandı).
7. [x] FAZ 5: MySQL adaptörü — eklenti mimarisi kanıtlandı (2 DB, 1 motor).
8. [x] FAZ 6: Rust veri düzlemi portu + **Go vs Rust benchmark**.
9. [ ] Sağlamlaştırma + Demo → Faz 7 (rapor) → TLS (stretch) — "hepsi sırayla".
