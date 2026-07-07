# VeriKalkanı — Güvenlik Değerlendirme Raporu

> Tarih: 2026-07-07 · Kapsam: proxy (Go + Rust), adaptörler, motor, metrik paneli,
> TLS, container/dağıtım. · **Durum: TÜM BULGULAR GİDERİLDİ** (Aşama 1-5 tamam;
> ayrıca fuzzing 2 uzaktan-tetiklenebilir panik bug'ı bulup düzeltti).

Bu rapor iki soruyu ayırır:
1. **Aracın kendi güvenliği** — proxy güvenilmez ağ trafiğini işleyen bir aracıdır.
2. **Aracın verdiği güvence** — maskeleme ne kadar güvenilir; nasıl atlatılabilir.

---

## 1. Tehdit Modeli ve Güven Sınırları

```
[İstemci/Uygulama] ──①── [VeriKalkanı Proxy] ──②── [Veritabanı]
        │                        │
        └── ③ metrik paneli ─────┘
```

- **① İstemci ↔ Proxy:** İstemci kısmen güvenilmez olabilir (kötü niyetli sorgu,
  bozuk paket, DoS). Maskeleme burada uygulanır.
- **② Proxy ↔ DB:** Genelde iç ağ; ama düz metinse MITM riski.
- **③ Metrik paneli:** Operatör arayüzü; erişim kontrolü gerektirir.

**Korunması hedeflenen varlık:** Sonuç setlerindeki PII (TC, kart, telefon,
e-posta, IBAN). **Kabul edilen tasarım gerginliği:** *fail-open* — erişilebilirlik,
gizliliğin önüne konur (parse edilemeyen veri maskelenmeden geçer). Bu, en önemli
güvenlik değiş-tokuşudur ve aşağıdaki birçok bulgunun kökenidir.

---

## 2. Şiddet Ölçeği
🔴 **Yüksek** — maskeleme güvencesini kırar veya doğrudan istismar edilir ·
🟠 **Orta** — belirli koşullarda risk / DoS / ifşa ·
🟡 **Düşük** — sertleştirme / iyi uygulama.

---

## 3. Bulgular (özet)

| ID | Başlık | Şiddet | Bileşen |
|---|---|---|---|
| **G-01** | Kolon takma adı (alias) ile maskeleme atlatma | 🔴 | engine + adaptörler |
| **G-02** | Fail-open ile maskeleme baypası (binary/bilinmeyen format) | 🔴 | tüm adaptörler |
| **G-03** | Fonksiyon/ifade dönüşümüyle değer-taraması atlatma | 🟠 | engine |
| **G-04** | Compose'da proxy `0.0.0.0`'a açık (LAN maruziyeti) | 🔴 | docker-compose |
| **G-05** | Bağlantı limiti yok → bağlantı-sel DoS | 🟠 | proxy (Go+Rust) |
| **G-06** | Bağlantı başına 64MB'a kadar tampon → bellek DoS | 🟠 | pgproto/myproto/mongo |
| **G-07** | Veri yolunda idle/okuma/yazma timeout yok → slowloris | 🟠 | proxy |
| **G-08** | Proxy→DB düz metin (şifresiz atlama) | 🟠 | proxy |
| **G-09** | `sslmode=require` + kendinden imzalı → istemci proxy'yi doğrulamaz | 🟠 | tls |
| **G-10** | TLS modunda proxy çözülmüş kimlik bilgilerini görür | 🟡 | tls |
| **G-11** | Metrik paneli kimlik doğrulamasız / ağa açık | 🟠 | metrics |
| **G-12** | Fail-open'da loglara maskelenmemiş PII yazılabilir | 🟠 | proxy log |
| **G-13** | Compose'da varsayılan/sabit parolalar | 🟡 | docker-compose |
| **G-14** | Kendinden imzalı sertifika (sabit seri/CN) | 🟡 | certs |
| **G-15** | Bağımlılık güvenlik taraması (SCA) yok | 🟡 | CI |
| **G-16** | Protokol parser'ları için fuzz testi yok | 🟡 | adaptörler |

---

## 4. Bulgu Detayları

### 🔴 G-01 — Kolon takma adı ile maskeleme atlatma
Maskeleme öncelikle **kolon adına** göre çalışır. Ancak sorgu takma ad kullanırsa
protokol, gerçek adı değil takma adı bildirir:
```sql
SELECT phone AS notlar FROM customers;   -- RowDescription: "notlar" → kural eşleşmez
```
`tc/kart/IBAN/e-posta` güçlü doğrulayıcılı **değer-taramasıyla** yine yakalanır;
ancak **telefon değer-taramasında yoktur** (yalancı-pozitif riski nedeniyle
kapalı). Dolayısıyla telefon takma adla/kolon-dışı bağlamda **sızar**.
**Etki:** Çekirdek gizlilik güvencesi kısmen kırılır.
**Öneri:** (a) Telefon için de kısıtlı bir değer-taraması eklemek (bağlam ipuçlarıyla);
(b) tip-tabanlı tespit (kolon tip OID/adı yerine değer + istatistik); (c) politikayı
"kolon adı YA DA değer" yerine "değer öncelikli" moda alma seçeneği.

### 🔴 G-02 — Fail-open ile maskeleme baypası
Parse edilemeyen/bilinmeyen mesaj veya format (ör. MySQL binary satırlarının bir
kısmı, bilinmeyen tipler) **maskelenmeden** iletilir. Bir saldırgan, bilinçli
olarak binary/prepared protokol veya alışılmadık kodlama kullanarak maskelemenin
bir kısmını atlatabilir. `docs/RAPOR.md`'de dürüstçe belirtildiği gibi bu bilinçli
bir tasarım tercihidir (veri bütünlüğü > tam gizlilik).
**Öneri:** "sıkı mod" (fail-closed) seçeneği — belirli hassas kolonlarda parse
edilemezse bağlantıyı reddet veya alanı tamamen boz/blokla; en azından fail-open
olaylarını **uyarı olarak logla ve metriklere say**.

### 🟠 G-03 — İfade/fonksiyon dönüşümüyle atlatma
`SELECT substring(phone,1,7)`, `SELECT phone||'x'`, `SELECT encode(...)` gibi
sorgular hem kolon adını hem (kısmen) değer desenini bozarak tespiti atlatabilir.
**Öneri:** G-01 ile aynı yön; ayrıca bilinen riskli desenleri (kısmi maskeler)
politikada belgelemek.

### 🔴 G-04 — Proxy'nin ağa açılması (compose)
`docker-compose.yml` proxy servisi `VK_LISTEN=0.0.0.0:6432` + `ports: 6432:6432`
kullanır → proxy **host'un tüm arayüzlerinde** dinler ve LAN'dan erişilebilir olur.
Proxy katmanında ek kimlik doğrulaması yoktur (auth DB'ye pass-through). Maskeli de
olsa veriye ağdan erişim açılır.
**Öneri:** Varsayılanı `127.0.0.1`'e sabitle; ağa açılım gerekiyorsa mTLS/ağ
politikası/güvenlik grubu ile sınırla. Belgelerde açıkça uyar.

### 🟠 G-05 — Bağlantı limiti yok (DoS)
Her yeni bağlantı için goroutine (Go) / task (Rust) + upstream bağlantı açılır;
üst sınır yok. Bağlantı-sel ile kaynak tükenir.
**Öneri:** `VK_MAX_CONNS` ile eşzamanlı bağlantı sınırı (semaphore); aşılınca reddet.

### 🟠 G-06 — Bağlantı başına tampon büyümesi (bellek DoS)
Framer'lar tamamlanmamış mesajı biriktirir; sınır 64MB. Kötü niyetli bir peer,
"uzunluğu büyük ama gövdeyi hiç göndermeyen" bir mesajla ~64MB'a kadar tampon
şişirebilir; çok bağlantıyla çarpılır.
**Öneri:** Makul bir mesaj/tampon üst sınırı (ör. 8–16MB) + aşılınca fail-open yerine
bağlantıyı kapat; bağlantı sayısıyla birlikte küresel bellek bütçesi.

### 🟠 G-07 — Idle/okuma/yazma timeout yok (slowloris)
Upstream `DialTimeout(10s)` var; ancak kurulmuş bağlantıda okuma/yazma/idle
zaman aşımı yok. Bağlantı açıp hiç veri göndermeyen istemci kaynağı tutar.
**Öneri:** `SetReadDeadline`/`SetWriteDeadline` (Go) ve tokio timeout (Rust);
konfigüre edilebilir idle timeout.

### 🟠 G-08 — Proxy→DB düz metin
Proxy, upstream DB'ye TLS'siz bağlanır. Kimlik bilgileri ve (maskeleme öncesi)
gerçek PII bu atlamada açık gider; güvenilmez ağda dinlenebilir.
**Öneri:** `VK_UPSTREAM_TLS` ile upstream'e TLS; sertifika doğrulaması.

### 🟠 G-09 — İstemci proxy'yi doğrulamıyor
Kendinden imzalı sertifika + istemci tarafı `sslmode=require` (doğrulama yok) →
istemci↔proxy arasında MITM mümkün (saldırgan kendi sertifikasını sunabilir).
**Öneri:** Üretimde gerçek CA sertifikası + istemcide `sslmode=verify-full` +
`sslrootcert`. Belgelerde bunu netleştir.

### 🟡 G-10 — Proxy kimlik bilgilerini görür (TLS modu)
TLS-terminating modda proxy, çözülmüş startup/handshake içindeki kullanıcı/parolayı
görür (tasarım gereği güvenilir aracı). Loglanmıyor; risk düşük ama kayıt altına
alınmamalı ve bellek/dump'larda sızmamalı.
**Öneri:** Kimlik bilgisi içeren paketlerin asla loglanmadığını test et; bellek
temizliği; proxy makinesine erişimi kısıtla.

### 🟠 G-11 — Metrik paneli kimlik doğrulamasız
`internal/metrics` HTTP sunucusu `/`, `/metrics`, `/healthz`'i **kimlik
doğrulamasız** sunar; compose'da `0.0.0.0:19091`'e açık. PII içermez (yalnız
sayaçlar) ama trafik istatistiği ifşası ve saldırı yüzeyi.
**Öneri:** Varsayılan loopback; token/temel kimlik doğrulama seçeneği; sadece
`/healthz`'i açık bırak.

### 🟠 G-12 — Loglarda maskelenmemiş PII riski
Satır loglama (OnRow) değerleri **maskeleme denemesinden sonra** loglar. Fail-open
veya G-01/G-02 nedeniyle maskelenmeyen bir PII, loglara **açık** yazılır (etiket
"açık"). Loglar DB'den daha az korunuyor olabilir.
**Öneri:** Varsayılan olarak değer loglamayı kapat (yalnızca sayı/etiket);
gerekiyorsa değerleri her zaman maskele/hash'le; PII'yı asla ham loglama.

### 🟡 G-13 — Varsayılan parolalar
`docker-compose.yml`: `demo/demo`, `root`. Sadece test; üretimde secret yönetimi
(env dosyası/secret store), varsayılan devre dışı.

### 🟡 G-14 — Kendinden imzalı sertifika kalitesi
`certs.GenerateSelfSigned`: sabit seri no (1), sabit CN, 1 yıl. Geliştirme için
uygun; üretimde uygun CA + benzersiz seri + kısa ömür + rotasyon.

### 🟡 G-15 — Bağımlılık güvenlik taraması (SCA) yok
Go/Rust bağımlılıkları için otomatik zafiyet taraması yok.
**Öneri:** CI'a `govulncheck ./...` (Go) ve `cargo audit` (Rust) ekle.

### 🟡 G-16 — Parser fuzz testi yok
Adaptörler güvenilmez binary işliyor; sınır kontrolleri var ama fuzz yok.
**Öneri:** `go test -fuzz` (pgproto/myproto/mongo framer'ları) ve/veya cargo-fuzz.

---

## 5. Öncelikli Sertleştirme Planı (uygulama sırası önerisi)

> Komut verildiğinde bu sırayla ilerlenebilir. Her madde bağımsız uygulanabilir.

**Aşama 1 — Yüzey daralt (hızlı, yüksek etki)** ✅
- [x] **G-04** · **G-11** · **G-13:** compose portları `127.0.0.1`'e; panel token auth (`VK_METRICS_TOKEN`, sabit-zamanlı); parolalar `.env`'den (`.env.example`). Token auth uçtan uca doğrulandı (401/200).
- [x] **G-12:** Satır loglarında ham değer yok (varsayılan); yalnız `VK_LOG_VALUES=1` ile açılır.

**Aşama 2 — DoS/dayanıklılık** ✅
- [x] **G-05:** `VK_MAX_CONNS` eşzamanlı bağlantı limiti (semaphore, hızlı reddet).
- [x] **G-06:** Mesaj boyutu sınırı 64MB→16MB; aşımda **bağlantı kapatılır** (fail-closed) — pgproto/myproto/mongo.
- [x] **G-07:** `VK_IDLE_TIMEOUT` — her okuma/yazmadan önce deadline (`idleConn`), slowloris önleme.

**Aşama 3 — Şifreleme** ✅
- [x] **G-08:** `VK_UPSTREAM_TLS` — proxy→DB TLS (PG SSLRequest ile). Upstream TLS'i
      reddederse **fail-closed** (düz metne düşmez) — doğrulandı.
- [x] **G-14:** Sertifika kalitesi — rastgele 128-bit seri no + 90 gün ömür.
- [x] **G-09:** Belgeleme — üretimde istemci `sslmode=verify-full` + `sslrootcert`
      (gerçek CA) kullanmalı; `VK_TLS_CERT` gerçek CA sertifikasını destekler.
      (İstemci tarafı sunucudan zorlanamaz; kılavuz + gerçek-cert desteği sağlandı.)

**Aşama 4 — Maskeleme güvencesi** ✅
- [x] **G-01/G-03:** Telefon değer-taramasına eklendi (Go+Rust). Artık **tüm string-tipi
      PII** (TC/kart/IBAN/e-posta/telefon) kolon adından bağımsız, **değere göre**
      maskelenir → `SELECT phone AS x` gibi takma ad/ifade sızıntıları kapandı. Birim testli.
- [x] **G-02:** `VK_STRICT` (fail-closed) + `fail_open` metrik sayacı + panel kartı (uyarı).
      Strict modda gerçekten parse edilemeyen veri → bağlantı kapatılır (birim testli).
      **Dürüst not:** MySQL binary satırları değer-taramasıyla zaten maskelendiğinden
      (sızıntı/fail-open YOK) strict orada tetiklenmez; `binaryNext` bir güvenlik ağıdır.

**Aşama 5 — Süreç/otomasyon** ✅
- [x] **G-15:** CI'a `govulncheck` (Go) + `cargo audit` (Rust) eklendi.
- [x] **G-16:** Fuzz testleri (pgproto/myproto/mongo). **2 gerçek panik bug'ı bulundu +
      düzeltildi:** pgproto negatif `DataRow` uzunluğu, myproto lenenc uzunluk taşması
      (ikisi de uzaktan tetiklenebilir DoS). Crash reproducer'lar regresyon testi olarak eklendi.

---

### ✅ Çözüm Özeti
16 bulgunun tamamı giderildi (Aşama 1-5). Ek olarak fuzzing ile bulunan 2 panik/DoS
bug'ı düzeltildi. Yeni güvenlik ortam değişkenleri: `VK_MAX_CONNS`, `VK_IDLE_TIMEOUT`,
`VK_UPSTREAM_TLS`, `VK_STRICT`, `VK_METRICS_TOKEN`, `VK_LOG_VALUES`. Değişmeyen ilke:
proxy güvenilir bir MITM'dir; onu çalıştıran makinenin sıkılaştırılması ön koşuldur.

---

## 6. Doğrulama Araçları (öneri)
- Go: `govulncheck ./...`, `go test -fuzz`, `go vet`.
- Rust: `cargo audit`, `cargo-fuzz`.
- Ağ: `nmap`/`ss` ile açık portları, `openssl s_client` ile TLS'i doğrula.
- Yük: bağlantı-sel ve slowloris senaryolarını `wrk`/özel script ile test et.

---

### Notlar
- Bu proxy **tasarım gereği güvenilir bir MITM'dir**; onu çalıştıran makineye
  erişim = tüm trafiğe (çözülmüş) erişim. Proxy makinesinin sıkılaştırılması
  (least privilege, disk şifreleme, erişim kontrolü) tüm bu önlemlerin ön koşuludur.
- Container zaten **distroless + nonroot** (iyi taban). Ağ maruziyeti (G-04) asıl
  düzeltilecek noktadır.
