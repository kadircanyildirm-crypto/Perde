# VeriKalkanı: Şeffaf L7 Veritabanı PII Maskeleme Proxy'si
### Go ve Rust ile Karşılaştırmalı Bir Uygulama

**Yazar:** Kadir Can Yıldırım
**Tarih:** Temmuz 2026
**Tür:** Dönem/Bitirme Projesi Raporu (taslak)

---

## Özet

Bu çalışmada, uygulama ile veritabanı arasına **şeffaf (transparent)** biçimde
yerleşen, dönen sonuç setlerindeki hassas kişisel verileri (TC Kimlik No, kredi
kartı, telefon, e-posta, IBAN) **gerçek zamanlı** tespit edip maskeleyen bir L7
(uygulama katmanı) proxy tasarlanıp gerçeklenmiştir. Sistem, uygulama kaynak
kodunda hiçbir değişiklik gerektirmeden araya girer: uygulama açık veri çektiğini
sanırken eline maskelenmiş veri geçer. Mimari iki katmanlıdır — veritabanından
**bağımsız bir PII motoru** ve her veritabanı için bir **protokol adaptörü** —
ve bu sayede PostgreSQL ile MySQL, tek bir maskeleme motoruyla desteklenmiştir.
Aynı mimari **Go ve Rust** dillerinde ayrı ayrı gerçeklenip performansları
karşılaştırılmıştır. Bulgular, Rust sürümünün proxy ek yükünü Go'ya kıyasla
yaklaşık **2,7× daha az** tuttuğunu göstermektedir. Maskeleme, paket bütünlüğünü
koruyan **aynı-uzunlukta** bir strateji ve "emin değilsen dokunma" (fail-open)
ilkesiyle güvenli biçimde uygulanmıştır.

**Anahtar kelimeler:** veri maskeleme, PII, L7 proxy, wire protocol, PostgreSQL,
MySQL, Go, Rust, veri gizliliği.

---

## 1. Giriş

Kurumsal uygulamalarda geliştiriciler, test ekipleri ve üçüncü taraf araçlar sık
sık üretim benzeri verilere erişir. Bu erişim, KVKK/GDPR gibi düzenlemeler
açısından ciddi bir mahremiyet riski oluşturur: bir `SELECT` sorgusu, gerçek TC
Kimlik numaralarını veya kredi kartı bilgilerini olduğu gibi döndürebilir.
Geleneksel çözümler ya uygulama kodunu değiştirmeyi (maliyetli, hataya açık) ya
da veritabanında ayrı maskeli görünümler tutmayı gerektirir.

Bu çalışma, **araya giren şeffaf bir proxy** ile problemi ağ katmanında çözer:
uygulama ile veritabanı arasındaki TCP trafiği dinlenir, sorgu yanıtlarındaki
hassas alanlar tespit edilip maskelenir ve uygulamaya öyle iletilir. Uygulamada
tek değişiklik, bağlantı adresinin proxy'ye yönlendirilmesidir.

### Katkılar
1. Protokolden bağımsız, **eklenti mimarili** bir maskeleme proxy'si; tek motorla
   PostgreSQL ve MySQL desteği.
2. **Türkiye'ye özgü PII** doğrulaması: TC Kimlik checksum ve TR IBAN mod-97.
3. Aynı sistemin **Go ve Rust** ile karşılaştırmalı gerçeklenmesi ve performans
   analizi.
4. Paket bütünlüğünü bozmayan **aynı-uzunlukta maske** ve **fail-open** güvenlik
   modeli.

---

## 2. Amaç ve Kapsam

**Amaç:** Uygulama şeffaflığını koruyarak, sonuç setlerindeki PII'yı gerçek
zamanlı maskeleyen, düşük gecikmeli ve genişletilebilir bir L7 proxy geliştirmek.

**Kapsam içi:** Ağ üzerinden konuşan (client-server) veritabanları — PostgreSQL
ve MySQL/MariaDB. Text-protocol sonuç setleri. Şifresiz (non-TLS) bağlantılar.

**Kapsam dışı:** Gömülü (embedded) veritabanları (ör. SQLite) — ağ katmanı
bulunmadığından proxy'lenemez. Binary/extended protocol ve TLS, gelecek çalışma
olarak bırakılmıştır (bkz. Bölüm 8).

---

## 3. İlgili Çalışmalar

Dinamik veri maskeleme ticari ürünlerde mevcuttur (DataSunrise, Imperva Data
Security, Satori). Bazı veritabanları yerel "dynamic data masking" sunar (ör.
SQL Server). ProxySQL ve pgbouncer gibi proxy'ler bağlantı havuzlama/yönlendirme
için kullanılır ancak PII maskeleme sunmaz. Bu çalışmanın ayırt edici yönü;
açık kaynak, protokolden bağımsız, Türkiye'ye özgü PII'ya odaklı ve **Go/Rust
karşılaştırmalı** bir akademik gerçeklemedir. Özgünlük iddiası, kavramın
kendisinden çok bu bütünleşik gerçekleme ve karşılaştırmalı analizdedir.

---

## 4. Sistem Mimarisi

Sistem iki katmandan oluşur:

```
┌───────────────────────────────────────────────────────┐
│  PROTOKOL ADAPTÖRLERİ  (DB'ye özgü)                     │
│  [PostgreSQL]  [MySQL]  [ ... genişletilebilir ]        │
└─────────────────────────┬─────────────────────────────┘
                          │ ortak arayüz: Feed()/Flush()
                          │ + Mask(kolon, değer)
┌─────────────────────────▼─────────────────────────────┐
│  ÇEKİRDEK PII MOTORU  (DB'den bağımsız)                 │
│  Tespit (TC/Luhn/IBAN/e-posta) + Maskeleme + Konfig     │
└───────────────────────────────────────────────────────┘
```

**Veri akışı:** Proxy iki yönlü çalışır. İstemci→sunucu yönü (sorgular) şeffaf
kopyalanır. Sunucu→istemci yönü (yanıtlar) ilgili protokol adaptöründen geçer;
adaptör sonuç satırlarını çözümler, her değeri çekirdek motora sorar ve gerekirse
**yerinde** maskeler.

**Genişletilebilirlik:** "Tüm veritabanları" iddiası, her yeni DB'nin yalnızca
yeni bir adaptör (Feed/Flush arayüzünü sağlayan) gerektirmesinden gelir; motor
değişmez. Bu, 2 tam adaptör (PostgreSQL, MySQL) ile kanıtlanmıştır.

---

## 5. Uygulama

### 5.1 Şeffaf TCP Proxy
Proxy bir portu dinler, gelen her bağlantı için hedef veritabanına bir bağlantı
açar ve iki yönü eşzamanlı köprüler. Düşük gecikme için Nagle algoritması kapatılır
(`TCP_NODELAY`). Bağlantı yaşam döngüsü ve yarı-kapanma (half-close) doğru ele
alınır.

### 5.2 PostgreSQL Adaptörü
PostgreSQL Backend protokolünde her mesaj `| tip(1) | uzunluk(4, big-endian) |
gövde |` biçimindedir. Adaptör bu mesajları çerçeveler; `RowDescription` (`T`)
mesajından **kolon adlarını**, `DataRow` (`D`) mesajından **değerleri** çıkarır
(text format). Mesajlar TCP segmentleri arasına bölünebildiğinden, tam mesaj
oluşana dek bir tampon tutulur (kısmi-paket tamponlama birim testiyle doğrulanmıştır).

### 5.3 MySQL Adaptörü
MySQL paketleri `| uzunluk(3, little-endian) | sıra no(1) | gövde |` biçimindedir
ve mesajlar **kendini tanımlamaz**. Bu nedenle bir **durum makinesi** kullanılır:
`auth` → `idle` (komut fazı) → `kolon tanımları` → `satırlar`. Kolon tanımı
paketinden kolon adı, satır paketlerinden ise **length-encoded string** değerler
çözümlenir (NULL = `0xFB`). Sonuç seti, `deprecate_eof` moduna uygun olarak
`0xFE` (kısa) paketle sonlandırılır. Kimlik doğrulaması `mysql_native_password`
ile şifresiz test edilmiştir.

### 5.4 PII Tespit Motoru
Motor, `(kolon adı, değer)` alır ve `(maskeli değer, maskelendi mi?)` döndürür.
İki tespit yolu vardır: (i) **kolon-adı kuralı** (deterministik, güvenilir —
kolon "hassas" ilan edilmişse değerden bağımsız maskelenir); (ii) **değer taraması**
(checksum'lı doğrulayıcılarla beklenmedik kolonlardaki sızıntıları yakalar).
Doğrulayıcılar:
- **TC Kimlik:** 11 hane + resmi checksum (10. ve 11. hane algoritması).
- **Kredi kartı:** Luhn algoritması.
- **TR IBAN:** 26 karakter + mod-97 == 1.
- **E-posta / telefon:** desen tabanlı.

Detektörlerin her biri pozitif ve negatif durumlar için birim testiyle
doğrulanmıştır (Go 10+ test, Rust 6 test).

### 5.5 Maskeleme ve Güvenlik İlkeleri
- **Aynı-uzunlukta maske:** `5551234567 → 555*******`. Byte sayısı korunduğundan
  paketin uzunluk alanları yeniden hesaplanmaz; paket bozulmaz.
- **Fail-open ("emin değilsen dokunma"):** Adaptör anlamadığı/kısmi bir paketi
  aynen iletir; en kötü senaryo bir verinin maskelenmemesidir, bağlantının
  kopması değil. Bu ilke, üretim güvenliği için kritiktir.

---

## 6. Go vs Rust Karşılaştırmalı Uygulama

Projenin başlıca özgün yönü, aynı mimarinin iki dilde gerçeklenmesidir:
- **Go:** Referans/tam ürün — PostgreSQL + MySQL adaptörleri, çekirdek motor,
  konfig, testler. Goroutine tabanlı eşzamanlılık.
- **Rust:** Veri düzlemi portu — PostgreSQL adaptörü + motor (saf `std`, `tokio`
  async). Basit sorgu (simple query) yolunda Go ile **birebir aynı çıktı**
  (parite doğrulandı).

İki gerçekleme, FFI olmadan, ayrı ve temiz kod tabanları olarak tutulmuştur;
böylece adil bir performans karşılaştırması mümkün olur.

**Parite (Denetim #18 sonrası):** M1 düzeltmesi — genişletilmiş sorgu protokolünde
istemci tarafı `Parse/Bind/Describe/Execute` izleme — **her iki dilde de**
gerçeklenmiştir (`internal/pgproto/extended.go` ↔ `rust/src/extended.rs`).
Önbellekli prepared statement senaryosu dahil parite korunur; §7 ölçümü eşit iş
yapan iki uygulamayı karşılaştırır.

Rust portu sırasında, yalnız uçtan uca testin yakalayabildiği bir hata çıkmıştır:
PostgreSQL **StartupMessage'ın tip byte'ı yoktur**. Go'da bu mesajı `ReadStartupUser`
izleyiciden önce tüketirken, Rust proxy'sinde böyle bir aşama olmadığından izleyici
ilk mesajı tipli sanıp çerçevelemeyi kalıcı olarak kaydırıyor, izleme sürekli
*degraded* moda düşüyor ve `tc_kimlik` sızıyordu. Birim testleri bunu kaçırmıştı
(sentetik akışta startup mesajı yoktu); `faz1_test` uçtan uca yakaladı. Regresyon
testi eklenmiştir (`m1_startup_message_is_skipped`, SSLRequest varyantıyla birlikte).

---

## 7. Deneysel Değerlendirme

**Yöntem:** Tek bağlantı üzerinden ısınma sonrası N sıralı `SELECT`; üç senaryo
(doğrudan DB, Go proxy, Rust proxy); her senaryo izole, tekrarlı koşular. Adil
karşılaştırma için Go proxy'de satır-başı loglama kapatıldı; her iki proxy de
release/optimize derlemeli.

| Senaryo | qps (ort.) | ort. gecikme | Proxy ek yükü |
|---|---:|---:|---:|
| Doğrudan DB | ~674 | ~1485 µs | — |
| Go proxy | ~470 | ~2125 µs | +~640 µs |
| Rust proxy | ~580 | ~1724 µs | +~239 µs |

**Bulgular:** Rust proxy, maskeleme için Go'ya kıyasla yaklaşık **2,7× daha az
gecikme** ekler (~+239µs vs ~+640µs) ve **~%23 daha yüksek throughput** sağlar.
Muhtemel nedenler: Rust'ta çöp toplayıcı bulunmaması ve hot path'te daha az
bellek tahsisi. İki dil de yüksek performanslıdır; fark, gecikmeye duyarlı,
yüksek ölçekli senaryolarda önem kazanır.

**Eşzamanlı yük (16 bağlantı):** Sonuç tutarlıdır ve daha belirgindir — Rust
throughput'u doğrudan DB'ye çok yakın kalırken (~%9 ek yük) Go ~%27 düşer; Rust
Go'dan ~%24 daha yüksek throughput ve ~%15 daha iyi p99 kuyruk gecikmesi sağlar.

**Bellek/CPU:** Yük altında Rust ~2.7× daha az bellek (RSS ~5.8 MB vs ~15.7 MB;
Rust'ın belleği neredeyse sabit, Go'nunki GC yığınıyla büyür) ve ~2.2× daha az
CPU süresi kullanır. (Ayrıntı: `benchmarks/results.md`.)

### 7.1 M1 sonrası yeniden ölçüm (eşit işlevsellik)

Yukarıdaki sayılar M1 düzeltmesinden **öncedir**. M1, her iki proxy'ye de
istemci→DB yönünü parse etme işi eklediğinden (genişletilmiş sorgu izleme), Rust
portu tamamlandıktan (Denetim #18) sonra ölçüm **eşit işlevsellikle** yenilenmiştir.
İlgisiz container'lar ölçüm süresince durdurulmuştur (öncesinde ~%76 CPU rekabeti
ölçümü geçersiz kılıyordu).

**Uygulama simetrisi düzeltmesi:** İlk yeniden ölçümde Go'nun izleyicisi okuma
başına tampon tahsis ediyor, Rust'ınki kapasiteyi koruyordu — Go'yu haksız yere
cezalandıran bir asimetri. Go yerinde sıkıştırmaya çevrildikten **sonra** ölçüldü.

**16 bağlantı × 400 sorgu (6 koşu, medyan) — birincil sonuç:**

| Senaryo | qps | p50 | p99 | Ek yük (p50) |
|---|---:|---:|---:|---:|
| Doğrudan DB | ~4089 | ~3366 µs | ~7152 µs | — |
| Go proxy | ~2348 | ~6075 µs | ~12730 µs | +~2709 µs |
| Rust proxy | ~3004 | ~4580 µs | ~8906 µs | +~1214 µs |

Rust, Go'dan **~%28 daha yüksek throughput**, **~%30 daha iyi p99** ve **~2.2×
daha az gecikme ek yükü** sağlar. M1 her iki dili de benzer oranda yavaşlatmıştır
(Go ~%20, Rust ~%17): düzeltmenin bedeli dile özgü değildir ve **oranlar
korunmuştur** — bulgu artık eşit işlevsellikle geçerlidir.

> **Dürüstlük notu — tek bağlantı senaryosu bu makinede güvenilir değildir.**
> Koşular arası gürültü, Go/Rust farkından büyüktür; bazı koşularda proxy doğrudan
> DB'den "hızlı" çıkmıştır (Go 598 vs doğrudan 587 qps) ki bu fiziksel olarak
> imkânsızdır. Sebep: senaryo **gecikme sınırlıdır** ve Docker Desktop'ın VM/ağ
> katmanı proxy'nin CPU işinin yanında baskındır. Bu nedenle Go/Rust ayrımı için
> **16-bağlantılı (CPU-sınırlı)** senaryo esas alınmıştır; §7'nin başındaki M1
> öncesi tek-bağlantı farkı (~%23) da aynı temkinle okunmalıdır. (Ayrıntı ve ham
> koşular: `benchmarks/results.md`.)

---

## 8. Dağıtım (Deployment)

VeriKalkanı bağımsız olarak "host edilen" bir uygulama değil, bir **ağ aracısıdır**;
uygulama ile veritabanının arasına yerleştirilir. Uygulamada gereken tek değişiklik,
veritabanı **bağlantı adresinin proxy'ye çevrilmesidir** — kaynak kodda değişiklik
gerekmez. Dolayısıyla "nerede çalışır" sorusunun yanıtı, akıştaki konumudur.

**Geliştirme / demo ortamı (bu çalışma):** Tek makinede — veritabanları Docker
container'ında, proxy host'ta doğrudan; tümü `127.0.0.1` üzerinden. Sunum için bu
yeterlidir; harici sunucu/bulut gerekmez.

**Üretim yerleşim senaryoları:**

| Senaryo | Proxy'nin konumu | Özellik |
|---|---|---|
| **Sidecar (önerilen)** | Uygulama sunucusuyla aynı makinede | Uygulama `localhost`'a bağlanır; proxy uzak DB'ye gider. Sıfıra yakın ek gecikme, yatay ölçeklenir. |
| **Kubernetes sidecar** | Aynı pod'da ikinci container | Uygulama container'ı `localhost` üzerinden konuşur; her pod kendi proxy'sini taşır. |
| **Ayrı proxy/gateway** | Uygulamalar ile DB arasında kendi sunucusu | Tüm DB trafiği tek noktadan (DB firewall gibi); merkezi yönetim, ama tek nokta. |
| **DB önünde** | Veritabanı sunucusuyla aynı makinede | DB'ye gelen her bağlantı proxy'den geçer. |

```
[Uygulama Sunucusu]                         [Veritabanı Sunucusu]
   uygulama → proxy(:6432) ──── ağ ────────→  PostgreSQL(:5432)
              ▲ sidecar (aynı makine)
```

**Neden sidecar tercih edilir:** (i) proxy ile uygulama aynı makinede olduğundan
ağ gecikmesi eklenmez; (ii) her uygulama örneği kendi proxy'sini taşıdığından
merkezi bir darboğaz/tek-nokta oluşmaz ve uygulama ile birlikte yatay ölçeklenir;
(iii) rol-tabanlı maskeleme (`VK_ROLE`) her uygulama/servis için ayrı politika
tanımlamayı kolaylaştırır. Fail-open tasarımı, proxy katmanının uygulama
kullanılabilirliğini düşürmemesini sağlar.

---

## 9. Tartışma ve Sınırlamalar

- **TLS:** TLS-terminating mod uygulanmıştır (`VK_TLS`); üretim için dosyadan PEM
  sertifika/anahtar yüklenir (`VK_TLS_CERT`/`VK_TLS_KEY`, üretim aracı `cmd/gencert`).
  Sertifika döndürme (rotation) ve proxy→DB yönünün de şifrelenmesi gelecek çalışmadır.
- **Binary/extended protocol:** PostgreSQL genişletilmiş protokol (prepared
  statement) ve BINARY sonuç formatı, **metin-tipi PII kolonları için ÇALIŞIR** —
  bu tiplerin (varchar/text/char) binary kodlaması string byte'larının kendisidir
  ve maskeleme kolon adına göre yapıldığından format fark etmez. `faz_binary`
  örneğiyle hem text (`simple_query`) hem binary (`query`) yolları uçtan uca
  doğrulanmıştır. MySQL prepared-statement (COM_STMT_EXECUTE) **binary** sorguları da
  **bozulmadan çalışır** — açık `Prepare` ile uçtan uca doğrulandı. Binary protokolde
  string kolonlar da length-encoded olduğundan, güçlü doğrulayıcılı PII (TC/kart/IBAN/
  e-posta) bu satırlarda da değer-taramasıyla maskelenir; ayrıca client komutları
  izlenerek binary sonuç setleri algılanabilir (`WatchClient`+`BinaryNext`, güvenlik
  ağı, birim testli). Her durumda **veri bütünlüğü korunur** (aynı-uzunlukta maske).
  **Denetim düzeltmesi (C4 → Denetim #17):** format kararı artık **kolon bazında
  ve tip-farkındadır** ve yetkili kaynağı `Bind` mesajının sonuç format
  kodlarıdır. (İlk C4 düzeltmesi yalnız RowDescription'ın format kodunu okuyordu;
  `Describe('S')` yanıtında bu kod **her zaman 0** olduğundan kontrol gerçek
  sürücülerde hiç tetiklenmiyordu — bkz. §9.1, C4-a.) Metin tipli kolonlar binary
  formatta da maskelenir; sayısal PII kolonları **sıfırlanır** (aynı byte genişliği,
  değer 0 → geçerli sayı); güvenle maskelenemeyen tiplerde (numeric/uuid/jsonb)
  değere dokunulmaz, fail-open sinyali verilir ve `strict` modda bağlantı kapatılır.
  Aynı sıfırlama deseni MySQL binary yolunda da uygulanır (H2/M4, bkz. §9.1).
- **Gömülü DB'ler:** SQLite gibi ağ katmanı olmayan DB'ler kapsam dışıdır.
- **Ölçüm ortamı:** Docker Desktop (Windows) yüksek taban gecikmesi getirir;
  mutlak sayılar gerçek bir Linux sunucuda çok daha düşük olur — **göreli**
  karşılaştırma anlamlıdır. Ölçümler tek ve 16-bağlantılı (eşzamanlı, p99 dahil)
  senaryolarda yapılmış; bellek (RSS) ve CPU süresi de profillenmiştir. Detaylı
  flamegraph/pprof analizi ise gelecek çalışmadır.
- **Yanlış pozitif/negatif:** Değer taraması, checksum'lı güçlü sinyallere
  dayandırılarak yanlış pozitif azaltılmıştır. Kart ve telefon değer-taramasında,
  serbest metindeki gömülü rakamların yanlışlıkla PII sanılıp veriyi bozmasını
  önlemek için değerin **harf içermeyen sade bir sayı** olması şartı aranır (H6).

---

### 9.1 Güvenlik ve Tamlık Denetimi

Projeye, geliştirmenin sonunda kapsamlı bir **iç denetim** uygulanmıştır: ağır
testler (üç protokol parser'ında toplam **~121M fuzz çalıştırması** — sıfır çökme;
`staticcheck` + `go vet` temiz; CI'da `go test -race`) ve dört bağımsız derinlemesine
kod incelemesi (PostgreSQL, MySQL, MongoDB+motor, proxy çekirdeği+Rust). Toplam
**37 bulgu** çıkarılmış; büyük çoğunluğu **fail-open ilkesinin sızıntıları *sessiz*
kılması** temasında toplanmıştır: bağlantı çalışmaya devam eder ama maskeleme
atlanır. Bulgular önem sırasına göre ele alınmış; kod düzeltmeleri regresyon
testleriyle birlikte commit'lenmiştir.

**Düzeltilen başlıca bulgular (özet):**

| Kod | Sorun | Düzeltme |
|-----|-------|----------|
| C1 | Panic recover yanlış goroutine'de → tek bozuk yanıt tüm proxy'yi çökertir | recover her iki veri-düzlemi goroutine'ine taşındı |
| C2/H5 | Mongo `compressors=snappy` / legacy OP_REPLY → maskeleme baypas | OP_MSG-dışı opcode fail-open sinyali + `strict`'te fail-closed |
| C3 | PostgreSQL COPY (toplu dışa aktarım) maskelemeyi baypas eder | CopyData tespiti → fail-open sinyali + `strict` fail-closed |
| C4 | PG binary-format değerleri sessizce sızıyor | RowDescription format kodu okunur; binary'de fail-closed/sinyal |
| C5 | non-TLS'te SSLRequest tünellenip baypas + deadlock | `refuseSSL`: SSLRequest'e `'N'`, upstream'e iletmez |
| H4 | MySQL `compress=true` → sonuç seti maskesiz | Handshake'ten `CLIENT_COMPRESS`/`ZSTD` bitleri kırpılır |
| H6 | Luhn/telefon yanlış-pozitifi serbest metni bozar | `isBareNumeric` şartı (harf içeren değer PII sayılmaz) |
| H9/H10/M7 | Handshake deadline yok · Accept CPU-spin · drain yok | Handshake timeout + backoff + `WaitGroup` drain |
| H11/L6 | Rust tip-farkında değil (type-cast çökmesi) · gevşek eşik | `mask_styled` (numeric→'0') + fail-closed 16MB |
| M3 | Yinelenen `user` → rol karışıklığı | `ReadStartupUser` fail-closed reddeder |
| L2 | Config gömülü kuralları siler; `value_scan` sessiz kapanır | Kurallar birleştirilir; `value_scan` varsayılan açık |
| L9/L10 | CI'da race/staticcheck/fuzz/tarama yok; HEALTHCHECK yok | CI genişletildi; Docker HEALTHCHECK + digest notu |

**İkinci düzeltme turu (Denetim #10–#15).** İlk turda "gelecek iş" olarak
belgelenen bulguların büyük kısmı ikinci turda kod + regresyon testiyle kapatılmıştır:

| Kod | Sorun | Düzeltme |
|-----|-------|----------|
| H2/M4 | Sayısal (int/bigint) PII binary yolda maskelenmiyor | Değer LE tamsayı okunur; PII kolonuysa (yalnız kolon-adı kuralı) hücre **sıfırlanır** — aynı genişlik, değer 0 |
| H3/M5/M6 | MySQL prepared/klasik/session-OK durum makinesi kayması | `phasePrepareDefs` (PREPARE yanıtı atlanır) + `phaseRowsFirst` (klasik ara-EOF) + `0xFE & len<0xffffff` (session-OK) |
| H8/M2 | ErrorResponse/DETAIL'de gömülü PII sızıntısı | `engine.ScanText`: metin içi e-posta/IBAN/kart/TC'yi aynı-uzunlukta maskeler (doğrulayıcıyla teyit) |
| M8 | Checksum'lı OP_MSG maskeleme sonrası CRC bozuluyor | CRC-32C yeniden hesaplanır (section'lar CRC hariç gezilir) |
| M10 | TLS zorunlu değil; sertifika reload yok | `VK_TLS_REQUIRE` (downgrade reddi) + `GetCertificate` atomik reload |
| H1 | Rust MySQL/Mongo önünde sessiz sızıntı | PG-dışı `VK_PROTO`'da **başlamayı reddeder** (fail-closed) |
| L4/L5/L7 | Bayat binaryNext · 4096 kolon sınırı · Mongo metrik 0 | EXECUTE-dışı komut bayrağı sıfırlar · 65536 · `OnMask` sayacı |

**Üçüncü düzeltme turu (Denetim #17) — bayat RowDescription (M1).** İlk iki turda
"gelecek iş" olarak bırakılan M1, kod + regresyon testi + uçtan uca doğrulamayla
kapatılmıştır. Bulgunun **teorik değil gerçek** olduğu, gerçek bir sürücüyle
(`tokio-postgres`) ve gerçek PostgreSQL 16 ile kanıtlanmıştır:

```
        Eski davranış                    Düzeltilmiş
full_name = "Meh******ya"   →   full_name = "Mehmet Kaya"
   (PII OLMAYAN veri bozuldu)        (bütünlük korundu)
```

Sürücüler bir statement'ı bir kez `Parse`+`Describe` edip önbelleğe alır; sonraki
çalıştırmalar yalnız `Bind`+`Execute`'tur ve sunucu **RowDescription göndermez**.
Proxy "en son gördüğü" tanıma dayandığında, bir önceki sorgunun kolon adlarını
uygular. Kolon kuralları değeri **doğrulamadan** maskelediğinden (`tc_kimlik`
kuralı → her değeri maskeler), PII olmayan `full_name` bozulmuştur. Ters yönde
ise önbellekli bir PII kolonu maskesiz kalabilir.

| Kod | Sorun | Düzeltme |
|-----|-------|----------|
| M1 | Önbellekli prepared statement → bayat kolon adları (yanlış kolon maskelenir / PII kaçar) | `pgproto.ExtState`: istemci tarafı `Parse/Bind/Describe/Execute` izleyicisi; kolonlar statement adına önbelleklenir, Execute edilen **portal zincirinden** çözülür |
| M1-a | Çözülemeyen kolon bağlamında bayat veriye düşme | Bayat veri **kullanılmaz**; kolon adı boş geçilir → kolon-adı kuralları atlanır, checksum'lı PII değer taramasıyla yine maskelenir (*degraded*, `verikalkani_degraded_rows_total`) |
| C4-a | **C4'ün kör noktası:** `Describe('S')` yanıtındaki format kodları **her zaman 0'dır** (gerçek format `Bind`'da belirlenir) → C4 kontrolü gerçek sürücülerde hiç tetiklenmiyordu | Yetkili kaynak `Bind`'ın sonuç format kodları; karar artık **kolon bazında** |
| H2/M4-pg | Binary yolda sayısal PII kolonu sessizce sızıyor (MySQL'de kapatılmıştı, PG'de açıktı) | Sıfırlanabilir tamsayı tiplerinde hücre **sıfırlanır** (aynı genişlik, değer 0) |

Format kararı artık **kolon bazında ve tip-farkındadır** — bu, "tümü-veya-hiç"
yaklaşımının hem sızıntı hem gereksiz bağlantı kesme sorununu çözer:

| Hücre | Karar |
|-------|-------|
| text | normal maskele |
| binary + **metin** tipi (varchar/text/char/name/json/xml) | **maskele** — bu tiplerin binary kodlaması string byte'larının aynısıdır |
| binary + sayısal + **PII kolonu** | **sıfırla** (aynı genişlik, geçerli sayı) |
| binary + sayısal + PII değil | dokunma, **sinyal verme** (aksi halde her binary `id` kolonu `strict` modda bağlantıyı düşürürdü) |
| binary + güvenle maskelenemeyen tip (numeric/uuid/jsonb) + PII | dokunma + fail-open sinyali (`strict` → kapat) |

Ek olarak, önceden %0 kapsamlı güvenlik-kritik yollar (`ReadStartupUser`, PREPARE
akışı, Mongo kind-1, sayısal binary, checksum, TLS reload) için regresyon testleri
yazılmış; tüm kod tabanı `gofmt`/`cargo fmt` ile standartlaştırılmış, CI `-race` +
`staticcheck` + fuzz-smoke + `clippy` ile sertleştirilmiştir.

**Kalan bilinen sınırlar (gerçek gelecek iş).**

- **PG genişletilmiş sorgu — istemci-tarafı Describe zorunluluğu:** kolon adları
  ancak sürücü en az bir kez `Describe` ederse öğrenilebilir (gerçek sürücülerin
  tümü hazırlık anında bunu yapar). Hiç `Describe` etmeyen bir istemcide kolon-adı
  kuralları atlanır; checksum'lı PII değer taramasıyla yakalanmaya devam eder
  (*degraded* mod, sayaçla gözlenir).
- **Proxy→DB TLS: MySQL/Mongo (M11):** upstream şifreleme yalnız PostgreSQL'de.
  MySQL/Mongo için protokole özgü upstream-TLS müzakeresi + TLS'li DB ile
  entegrasyon testi gerekir.
- **MySQL >16MB çok-paketli satır (L3):** tek satır 16MB'ı aşarsa `0xffffff`
  devam paketleri birleştirilmez (nadir kenar durum).
- **Aynı-uzunluk maskesi (L1, tasarım gereği):** e-posta domain'i ve kısmi
  bilgi (kart son-4) açıkta kalır — bu, paket boyunu değiştirmeme kısıtının
  zorunlu sonucudur.

---

## 10. Sonuç ve Gelecek Çalışmalar

Şeffaf, protokolden bağımsız bir PII maskeleme proxy'si başarıyla gerçeklenmiş;
PostgreSQL ve MySQL üzerinde uçtan uca doğrulanmıştır. Go/Rust karşılaştırması,
bu tür byte-yoğun bir veri düzlemi için Rust'ın ölçülebilir bir gecikme avantajı
sunduğunu göstermiştir.

Bu rapor kapsamında ek olarak şunlar da gerçeklenmiştir: TLS-terminating mod +
üretim sertifika yönetimi, PostgreSQL binary/extended protokol doğrulaması,
üçüncü adaptör PoC'si (MongoDB, BSON), eşzamanlı throughput + p99 ve bellek/CPU
profili, YAML konfig + rol-tabanlı maskeleme, canlı web izleme paneli.

**Gelecek çalışmalar:** proxy→DB şifrelemesinin MySQL/Mongo'ya genişletilmesi (M11);
MySQL >16MB çok-paketli satır (L3); SQL Server (TDS) adaptörü; yüksek
erişilebilirlik/dağıtık dağıtım; ML tabanlı bağlamsal PII tespiti; **bare-metal
Linux üzerinde performans ölçümü** — §7.1'de görüldüğü gibi Docker Desktop'ın VM
katmanı gecikme-sınırlı senaryoyu ölçülemez kılmaktadır, bu yüzden bu artık
yalnızca "daha iyi sayılar" değil, **metodolojik bir gereklilik**tir.

---

## Kaynaklar

1. PostgreSQL Frontend/Backend Protocol. https://www.postgresql.org/docs/current/protocol.html
2. MySQL Client/Server Protocol. https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html
3. ISO/IEC 7812 (Luhn algoritması); ISO 13616 (IBAN).
4. T.C. Kimlik No doğrulama algoritması (NVİ).
5. KVKK — 6698 sayılı Kişisel Verilerin Korunması Kanunu.
6. Proje deposu: `ROADMAP.md`, `benchmarks/results.md`.
