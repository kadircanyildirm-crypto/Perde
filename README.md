# Perde 🎭

**Şeffaf L7 Veritabanı PII Maskeleme Proxy'si** — Uygulama ile veritabanı arasına görünmez biçimde oturur; sonuç setlerindeki hassas verileri (TC Kimlik, kredi kartı, telefon, e-posta, IBAN) gerçek zamanlı maskeler. Uygulama açık veri çektiğini sanır, eline maskeli veri geçer.

> *Perde:* uygulama ile veritabanı arasına çekilen bir **maskeleme perdesi** — hassas veriyi tam da sahnenin önünde, uygulamaya ulaşmadan gizler.

> Go ve Rust'ta **karşılaştırmalı** geliştirilmiştir. Plan: [ROADMAP.md](./ROADMAP.md) · Rapor: [docs/RAPOR.md](./docs/RAPOR.md) · Benchmark: [benchmarks/results.md](./benchmarks/results.md) · Güvenlik: [docs/GUVENLIK.md](./docs/GUVENLIK.md)

---

## Durum

| Yetenek | Durum |
|---|---|
| Şeffaf TCP proxy (Go + Rust) | ✅ |
| PostgreSQL adaptörü + maskeleme | ✅ |
| MySQL adaptörü + maskeleme | ✅ |
| MongoDB adaptörü (BSON, PoC) | ✅ birim testli |
| Rol-tabanlı maskeleme + canlı web panel | ✅ |
| PII motoru (TC/Luhn/IBAN/e-posta/telefon) + testler | ✅ |
| Go vs Rust benchmark | ✅ (Rust ~2.7× daha az ek yük) |
| Harici konfig (`VK_CONFIG`, JSON) | ✅ |
| **TLS-terminating mod** (`VK_TLS=1`) | ✅ |

---

## Hızlı Başlangıç

### 1. Test veritabanları (Docker)
```bash
docker compose up -d
# PostgreSQL :5432 · MySQL :3306 · demo/demo, veritabanı: demo
```

### 2. Derle
```bash
cd go && go build -o bin/proxy.exe ./cmd/proxy          # Go proxy + istemciler
cargo build --release --manifest-path rust/Cargo.toml   # Rust proxy
```

### 3. Demo (öncesi/sonrası, iki DB)
```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
```

---

## Çalışma Modları (ortam değişkenleri)

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `VK_PROTO` | `postgres` | `postgres`, `mysql` veya `mongo` (PoC) |
| `VK_LISTEN` | `127.0.0.1:6432` | Proxy'nin dinlediği adres |
| `VK_UPSTREAM` | `127.0.0.1:5432` | Gerçek veritabanı adresi |
| `VK_CONFIG` | — | JSON/YAML kural dosyası ([JSON](./shared/config.example.json) · [YAML](./shared/config.example.yaml)) |
| `VK_ROLE` | — | Rol-tabanlı maskeleme (ör. `analyst`, `admin`) — config'deki role bağlı |
| `VK_TLS` | — | `1` ise TLS-terminating mod (PostgreSQL) |
| `VK_TLS_CERT` / `VK_TLS_KEY` | — | Üretim için PEM sertifika+anahtar (yoksa kendinden imzalı) |
| `VK_UPSTREAM_TLS` | — | `1` ise proxy→DB bağlantısı da TLS (PostgreSQL); `VK_UPSTREAM_TLS_INSECURE=1` doğrulamayı kapatır |
| `VK_MAX_CONNS` | `0` | Eşzamanlı bağlantı limiti (0=sınırsız) — DoS koruması |
| `VK_IDLE_TIMEOUT` | `0` | Saniye cinsinden idle timeout (0=kapalı) — slowloris koruması |
| `VK_METRICS` | — | Adres verilirse canlı web paneli açar (ör. `127.0.0.1:19091`) |
| `VK_METRICS_TOKEN` | — | Panel/`/metrics` için erişim token'ı (boşsa korumasız) |
| `VK_LOG_VALUES` | — | `1` ise satır loglarında ham değerler (güvensiz; varsayılan kapalı) |
| `VK_QUIET` | — | `1` ise satır-başı loglamayı kapatır |

> **İzleme:** `VK_METRICS=127.0.0.1:19091 ./go/bin/proxy.exe` →
> `/` canlı HTML panel · `/metrics` **Prometheus** (Grafana scrape: per-kind PII, aktif bağlantı, latency) · `/api/stats` JSON · `/healthz` sağlık. `VK_METRICS_TOKEN` ile korunur.

```bash
# PostgreSQL (varsayılan)
./go/bin/proxy.exe

# MySQL
VK_PROTO=mysql VK_LISTEN=127.0.0.1:6433 VK_UPSTREAM=127.0.0.1:3306 ./go/bin/proxy.exe

# TLS (şifreli istemci -> sslmode=require). Üretim sertifikası için:
go run ./cmd/gencert .              # cert.pem + key.pem üretir
VK_TLS=1 VK_TLS_CERT=cert.pem VK_TLS_KEY=key.pem ./go/bin/proxy.exe
VK_TLS=1 ./go/bin/proxy.exe        # ya da kendinden imzalı (geliştirme)

# Rust proxy (PostgreSQL veri düzlemi)
./rust/target/release/perde.exe
```

Test istemcileri: `cargo run --example faz1_test` (PG), `cargo run --example faz_tls` (PG+TLS), `go run ./cmd/mysqltest` (MySQL). Hepsi `VK_TARGET=host:port` ile hedeflenir.

### Container / dağıtım (sidecar)
```bash
docker compose up -d proxy        # proxy'yi container'da çalıştırır (postgres'e bağlanır)
# -> 127.0.0.1:6432 (proxy) · http://127.0.0.1:19091 (panel) · /healthz sağlık kontrolü
```
Proxy `SIGINT`/`SIGTERM` (Ctrl+C, `docker stop`) ile **graceful** kapanır; açık bağlantılar tamamlanır. `Dockerfile` çok aşamalı, distroless/nonroot statik binary üretir — sidecar dağıtımına uygundur. CI: `.github/workflows/ci.yml` (Go + Rust testleri + imaj derlemesi).

---

## Mimari

```
[Uygulama] → [Perde Proxy] → [Veritabanı]
                  │
    ┌─────────────┴───────────────────┐
    │ Protokol Adaptörleri (PG / MySQL)│  ← DB'ye özgü (pgproto, myproto)
    ├──────────────────────────────────┤
    │ Çekirdek PII Motoru (engine)     │  ← DB'den bağımsız, tek motor
    └──────────────────────────────────┘
```

**Correctness ilkeleri:** aynı-uzunlukta maske (paket bozulmaz) · fail-open (emin değilsen dokunma) · sadece sonuç setine dokun.

Ayrıntı: [ROADMAP.md](./ROADMAP.md) · [docs/RAPOR.md](./docs/RAPOR.md)
