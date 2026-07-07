# PostgreSQL Wire Protocol Notları (FAZ 2 için)

> Resmi dokümantasyon: https://www.postgresql.org/docs/current/protocol.html
> Mesaj formatları: https://www.postgresql.org/docs/current/protocol-message-formats.html

## Genel mesaj formatı
İlk startup mesajı hariç, her mesaj şu yapıdadır:
```
| tip (1 byte) | uzunluk (4 byte, big-endian, kendisi dahil) | gövde (uzunluk-4 byte) |
```
- **Uzunluk alanı kendini içerir ama tip byte'ını içermez.** Yani gerçek gövde = uzunluk - 4.
- Tüm çok-baytlı sayılar **big-endian (network byte order)**.

## Bizi ilgilendiren mesajlar (Backend → Client, yani DB → uygulama)

| Tip | Ad | İçerik | Bizim için |
|---|---|---|---|
| `T` | RowDescription | Kolon sayısı + her kolon için: ad, tablo OID, kolon no, tip OID, tip boyutu, tip modu, **format kodu (0=text, 1=binary)** | **Kolon adlarını buradan al** — hangi kolon hassas, ipucu için |
| `D` | DataRow | Kolon sayısı + her değer için: uzunluk (4 byte, -1=NULL) + değer byte'ları | **Değerleri buradan al ve maskele** |
| `C` | CommandComplete | Etiket (ör. "SELECT 4") | Sorgu bitti işareti |
| `Z` | ReadyForQuery | Transaction durumu | Bağlantı boşta |
| `E` | ErrorResponse | Hata alanları | Dokunma, aynen geçir |

## Client → Backend (uygulama → DB) — genelde dokunmayız
| Tip | Ad |
|---|---|
| `Q` | Query (simple query) |
| `P`/`B`/`E` | Parse/Bind/Execute (extended query — binary format riski burada) |

## Kritik noktalar
1. **Text vs binary format:** RowDescription'daki format kodu 0 ise değer ASCII metin (ör. "5551234567") — kolay. 1 ise binary (ör. integer 4 byte) — zor. **MVP: sadece text format.** Binary → fail-open (aynen geçir).
2. **Startup/SSL:** İlk pakette client `SSLRequest` gönderebilir. MVP'de SSL kapalı olduğundan sunucu 'N' döner ve düz bağlantı devam eder.
3. **Mesaj çerçeveleme:** Bir TCP okuması yarım mesaj getirebilir veya birden fazla mesaj içerebilir. Uzunluk alanına göre tampon biriktirip tam mesajları ayıklamalıyız (FAZ 2'nin ana zorluğu).
4. **Aynı-uzunlukta maske:** DataRow'da bir değeri maskelerken byte sayısını korursak, hem değerin uzunluk alanını hem de mesajın uzunluk alanını değiştirmemize gerek kalmaz → paket bozulmaz.

## MySQL notu (FAZ 5)
MySQL protokolü farklı: paketler `| 3 byte uzunluk (little-endian) | 1 byte sıra no | gövde |`.
Sonuç setleri: ColumnDefinition paketleri + Row paketleri (text protocol'de length-encoded string).
Dokümantasyon: https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html
