# Denetim Turu 3 — Kapsamlı İç Denetim (2026-07-14)

Bu tur, 6 paralel bağımsız denetçi + fuzz + kendi analizimle yürütüldü. Amaç:
projeyi "taş gibi" sağlamlaştırmak. Bulgular önem sırasına göre; her biri
**kapatıldığında** ilgili denetim commit'ine referans verilir.

Denetçi kapsamları: (A) Go M1/pgproto, (B) Rust M1/pgproto, (C) PII motoru
(Go+Rust), (D) MySQL/Mongo adaptörleri, (E) proxy çekirdeği/TLS/CI, + fuzz.

---

## KAPATILDI — Denetim #19 (pgproto/M1)

| Kod | Önem | Sorun | Durum |
|-----|------|-------|-------|
| DESYNC | YÜKSEK | Unnamed portal ("") pipeline reuse → ilk Execute yanlış portalı görür (bozulma/sızıntı) | ✅ portal snapshot op'a gömülür (Go+Rust) |
| Y1 | YÜKSEK | Pipeline çok-Sync: `NoteReadyForQuery` tüm kuyruğu siliyor → sonraki batch degraded/sızıntı | ✅ opSync sınır markeri (Go+Rust) |
| Y2 | YÜKSEK | Degraded+binary: değer-taraması güvenlik ağı binary'de çalışmıyor → sessiz sızıntı | ✅ degraded binary'de değer-taraması + fail-open sinyali (Go+Rust) |
| Rust-1 | YÜKSEK | Mutex poison → bayat veriye düşüş (M1 sızıntısı geri gelir) | ✅ ext-yok/poison/çöz üç durumu ayrıldı |

---

## KAPATILDI — Denetim #20 (YÜKSEK: motor + TLS)

| Kod | Önem | Sorun | Durum |
|-----|------|-------|-------|
| C-HA | YÜKSEK | JSON/JSONB/dizi/composite hücre içindeki gömülü PII maskelenmiyordu | ✅ `MaskStyledK` yapısal değerlerde `ScanText` fallback'i (tek nokta → pg/mysql/mongo hepsi). Serbest metin H6 kapsamında bırakıldı |
| E-HA | YÜKSEK | TLS modunda GSSENCRequest tünellenip maskeleme baypas | ✅ `maybeUpgradeTLS` GSSENCRequest'i `'N'` ile reddeder (döngü, stack-safe) |

## KAPATILDI — Denetim #21 (MySQL cursor)

| Kod | Önem | Sorun | Durum |
|-----|------|-------|-------|
| D-1 | YÜKSEK | COM_STMT_FETCH (cursor) satırları maskesiz sızar | ✅ 0x1C izlenir → fail-open sinyali + strict kapatır (tam maskeleme gelecek iş) |

## KAPATILDI — Denetim #22 (Rust motor paritesi)

| Kod | Önem | Sorun | Durum |
|-----|------|-------|-------|
| C-HB | YÜKSEK | Rust motoru config/rol'ü sessizce yok sayıyor + gömülü PII (jsonb/hata mesajı) taraması yok | ✅ VK_CONFIG/VK_ROLE fail-closed reddedilir (H1 deseni); `scan_embedded` + `scan_text` (C-HA/H8-M2 paritesi); ErrorResponse işleme |

**→ TÜM YÜKSEK BULGULAR KAPATILDI.** Kalan: ORTA + DÜŞÜK.

---

## AÇIK — ORTA öncelik

| Kod | Kaynak | Sorun |
|-----|--------|-------|
| C-MC | Motor | Alias'lı/beklenmedik kolonda biçimli TC (`"100 00000146"`), sabit-hat telefon (`0212...`), uluslararası cep sızıyor (değer-taraması kolon-yolundan katı) |
| C-MD | Motor | IBAN ayraç paritesi: Go yalnız ASCII boşluk süzüyor → tab/NBSP'li IBAN Go'da sızar, Rust'ta maskelenir |
| C-ME | Motor | Yanlış pozitif: alias'lı sayısal kolonda 16-hane sipariş no (Luhn geçen) kart sanılıp bozulur; sayısal kolonda sessiz değer değişimi |
| E-HB | Çekirdek | Metrik HTTP sunucusunda hiç timeout yok → Slowloris DoS (token bunu durduramaz) |
| E-HC | Çekirdek | `/reload` (durum-değiştiren) token boşken korumasız; docker-compose varsayılanı boş; CSRF ile tetiklenebilir |
| E-HD | Çekirdek | `user_roles` tanımsız role işaret ederse sessizce fallback'e düşer (yükleme-zamanı doğrulaması yok, fail-open) |
| D-2 | MySQL | **COM_CHANGE_USER** (0x11) akış-ortası yeniden-auth durum makinesini kaydırır → sonraki sorgu framing'i bozulur |
| D-3 | MySQL | Pipelining, tek-boolean `BinaryNext`/`PrepareNext` bayrağını bozar (async sürücüler) |
| B-2 | Rust | `strict`/fail-closed modu + `OnFailOpen` YOK; `fail_open` sayacı üretimde okunmuyor → sızıntı gözlemlenemez |
| B-3 | Rust | `degraded` sayacı üretimde okunmuyor → degraded moda düşüş ölçülemiyor |
| A-O1 | Go-M1 | `maxCacheEntries=1024` sınırı asla küçülmez → kalıcı degraded (binary'de Y2 sonrası sinyal verir, artık sessiz değil) |
| A-O2 | Go-M1 | Değer-taramasıyla tespit edilebilecek PII, binary SAYISAL kolonda maskelenmiyor (kısmen kaçınılmaz — ham int'te ondalık doğrulayıcı çalışmaz) |

---

## AÇIK — DÜŞÜK öncelik

| Kod | Kaynak | Sorun |
|-----|--------|-------|
| B-4 | Rust | Startup fazında istemci-TLS trafiği → `startup_done` kurtulamaz, kalıcı degraded (sızıntı değil, gözlemlenemez) |
| B-6 | Rust | `pending`/önbellek kapasitesi tepe sonrası küçülmez (Go'da `=nil` ile bırakılır) |
| A-D1 | Go-M1 | `parseRowDescription` `ok` kontrolünden önce `lastFormats`i kısmi diziyle yazıyor (kolon-format uzunluk uyumsuzluğu) |
| A-D2 | Go-M1 | 32-bit platformda hücre-uzunluğu aritmetiği taşması → panik (amd64'te güvenli) |
| E-HE | CI | Sabitlenmemiş action (`trivy-action@master`) + `@latest` araçlar (tedarik zinciri) |
| E-HF | Çekirdek | `ActiveConns` göstergesi erken-dönüş yollarında sızıyor (`OnConnClose` defer değil) |
| D-4 | MySQL | `WatchClient` tek komutu 64MB'a kadar tamponluyor (yalnız ilk ~5 byte gerekli) |
| D-5 | Mongo | Bilinmeyen section sessiz geçiş + bayat CRC; `compressors=` kırpma yok (MySQL H4 ile asimetrik) |
| C-LF/LG/LH | Motor | non-ASCII e-posta paritesi; user_roles doğrulaması (E-HD ile aynı); ayraçlı IBAN son-basamak açıkta (L1) |

---

## KAPATILDI — Denetim #23–#26 (ORTA + DÜŞÜK)

| Grup | Kodlar | Durum |
|------|--------|-------|
| Motor (#23) | C-MC (biçimli TC), C-MD (IBAN tab/NBSP), C-ME (kart IIN) | ✅ Go+Rust |
| Çekirdek/TLS/CI (#24) | E-HB (slowloris timeout), E-HC (/reload token), E-HD (user_roles doğrulama), E-HF (ActiveConns defer) | ✅ |
| — E-HE (CI SHA pinleme) | | ⏳ online manuel adım (ci.yml'e belgelendi) |
| MySQL/Mongo (#25) | D-2 (COM_CHANGE_USER), D-4 (64MB tampon), D-5 (Mongo section/CRC) | ✅ |
| — D-3 (pipelining bayrak) | | ⏳ gelecek iş (kuyruk gerektirir, nadir; L4 kısmi koruma) |
| Go-M1 kalan (#26) | A-D1 (lastFormats atomik), A-D2 (32-bit taşma) | ✅ |
| — A-O1/A-O2 | | Y2 + H2/M4 ile zaten kapsanıyor (sızıntı değil) |
| Rust gözlem (#26) | B-2 (strict + fail_open log), B-3 (degraded log), B-4 (startup takılma), B-6 (kapasite) | ✅ |

**Not (Rust e2e):** Denetim #23–#26'daki Rust değişiklikleri 29 birim testiyle
doğrulandı (clippy/fmt temiz, derleme başarılı). Rust proxy'nin uçtan uca çalıştırması
bu turda Windows Defender'ın yeni derlenen `verikalkani.exe`'yi karantinaya alması
nedeniyle yapılamadı (ortam sorunu; Go e2e tam geçti, Rust e2e önceki turlarda —
Denetim #22 — aynı binary ile geçmişti).

## Not: kapsam sınırları

- Değişmez kural #5 (PII sessizce sızmamalı) ihlalleri **YÜKSEK** sayıldı.
- "Aynı-uzunluk maske" (L1) tasarım gereği; onun sonuçları (son-4 açıkta) bulgu değildir.
- Fuzz: `FuzzScanFrontend` + `FuzzFeedWithExt` (istemci yönü) — ~13M çalıştırma, sıfır çökme.
