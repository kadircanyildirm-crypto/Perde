# Benchmark — Go vs Rust

Sonuçlar: [results.md](./results.md)

## Önkoşullar
- PostgreSQL çalışıyor: `docker compose up -d postgres`
- Go proxy derli: `cd go && go build -o bin/proxy.exe ./cmd/proxy`
- Rust proxy + bench derli: `cargo build --release --manifest-path rust/Cargo.toml --example bench`
  (proxy için: `cargo build --release --manifest-path rust/Cargo.toml`)

## Benchmark istemcisi
`rust/examples/bench.rs` — `VK_TARGET` (host:port) ve `VK_N` (sorgu sayısı) ortam
değişkenleriyle çalışır. Tek bağlantıda ısınma + N sorgu ölçer.

## Çalıştırma (her senaryo ayrı, izole)

```powershell
$bench = "rust\target\release\examples\bench.exe"
$env:VK_N = "3000"

# 1) Doğrudan DB (taban çizgisi)
$env:VK_TARGET = "127.0.0.1:5432"; & $bench

# 2) Go proxy (sessiz mod, adil ölçüm)
$env:VK_QUIET = "1"
$go = Start-Process "go\bin\proxy.exe" -Passthru -WindowStyle Hidden
Start-Sleep -Seconds 1
$env:VK_TARGET = "127.0.0.1:6432"; & $bench
Stop-Process -Id $go.Id -Force
Remove-Item Env:\VK_QUIET

# 3) Rust proxy
$rust = Start-Process "rust\target\release\verikalkani.exe" -Passthru -WindowStyle Hidden
Start-Sleep -Seconds 1
$env:VK_TARGET = "127.0.0.1:6432"; & $bench
Stop-Process -Id $rust.Id -Force
```

> Not: Her seferinde **tek** proxy 6432'yi dinlemeli. Bir sonrakini başlatmadan
> öncekini durdurun (yoksa port çakışır). Tek büyük orkestrasyon script'i yerine
> senaryoları ayrı ayrı çalıştırmak daha güvenilirdir.

## Gelecek iyileştirmeler
- Eşzamanlı çok-bağlantılı throughput + p99 kuyruk gecikmesi.
- Bellek (RSS) ve CPU profili.
- Linux (bare-metal veya native container) üzerinde ölçüm — Docker Desktop ağ
  katmanının taban gecikmesini elemek için.
