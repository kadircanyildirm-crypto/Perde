package engine

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// onlyDigits sadece rakamları döndürür (boşluk, tire vb. atılır).
func onlyDigits(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// isBareNumeric değerin YALNIZCA rakam ve sayı-ayraçlarından (boşluk, tire, nokta,
// artı, parantez, eğik çizgi) oluşup oluşmadığını söyler. H6: kart/telefon
// değer-taramasında yanlış-pozitifi önler — "sipariş 321234567 numarası" gibi
// serbest metinden onlyDigits ile rakam süzülüp yanlışlıkla PII sanılması ve
// veri bozulması engellenir. En az bir rakam gerekir.
func isBareNumeric(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == ' ' || c == '-' || c == '.' || c == '+' || c == '(' || c == ')' || c == '/':
			// izinli sayı-ayraçları
		default:
			return false // harf veya başka karakter -> serbest metin, PII sayısı değil
		}
	}
	return hasDigit
}

// ValidTC bir T.C. Kimlik Numarasını doğrular:
//   - 11 hane, tamamı rakam
//   - ilk hane 0 olamaz
//   - 10. hane = ((tek konum toplamı * 7) - çift konum toplamı) mod 10
//   - 11. hane = (ilk 10 hanenin toplamı) mod 10
func ValidTC(s string) bool {
	if len(s) != 11 {
		return false
	}
	for i := 0; i < 11; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	d := func(i int) int { return int(s[i] - '0') }
	if d(0) == 0 {
		return false
	}
	odd := d(0) + d(2) + d(4) + d(6) + d(8) // 1,3,5,7,9. haneler
	even := d(1) + d(3) + d(5) + d(7)       // 2,4,6,8. haneler
	c10 := ((odd * 7) - even) % 10
	if c10 < 0 {
		c10 += 10
	}
	if c10 != d(9) {
		return false
	}
	sum := 0
	for i := 0; i < 10; i++ {
		sum += d(i)
	}
	return sum%10 == d(10)
}

// ValidLuhn kredi kartı numaralarını Luhn algoritmasıyla doğrular
// (13-19 hane arası, ayraçlar yok sayılır).
func ValidLuhn(s string) bool {
	digits := onlyDigits(s)
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

// looksLikeCardIIN, değer-taramasında (kolon adı kuralı YOKken) Luhn-geçen bir
// sayının GERÇEKTEN kart olma olasılığını artırır (C-ME). Gerçek kartlar bilinen
// bir IIN (Issuer Identification Number) ile başlar: 3 (Amex/Diners/JCB), 4 (Visa),
// 5 (Mastercard), 6 (Discover/UnionPay). Rastgele sipariş/hesap numaraları (1,2,7,8,9
// ile başlayan) tesadüfen Luhn'dan geçse de kart sayılmaz → meşru sayısal veri
// sessizce bozulmaz. Kolon-adı kuralı olan kart kolonları bu kontrolden ETKİLENMEZ.
func looksLikeCardIIN(s string) bool {
	d := onlyDigits(s)
	return len(d) > 0 && d[0] >= '3' && d[0] <= '6'
}

var emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)

// Gömülü (metin İÇİNDE) PII taraması için çapasız kalıplar (H8/M2). Adaylar
// ScanText'te doğrulayıcılarla (Luhn/checksum/mod-97) teyit edilir.
var embedEmailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
var embedDigitsRe = regexp.MustCompile(`\b\d{11,19}\b`)       // TC(11) veya kart(13-19) adayı
var embedIBANRe = regexp.MustCompile(`\bTR[0-9A-Za-z]{24}\b`) // TR IBAN adayı (26 karakter)

// ValidEmail basit ama pratik bir e-posta doğrulaması yapar.
func ValidEmail(s string) bool {
	return emailRe.MatchString(strings.TrimSpace(s))
}

// ValidIBANTr bir TR IBAN'ını doğrular (26 karakter, TR ön eki, mod-97 == 1).
// C-MD: TÜM unicode boşlukları (ASCII boşluk, tab, NBSP...) süzer — kopyala-yapıştır
// verilerde NBSP/tab ayraçlı IBAN gerçekçidir ve eskiden yalnız ASCII boşluk
// süzülüp bu IBAN'lar kaçıyordu (Rust `is_whitespace` paritesi).
func ValidIBANTr(s string) bool {
	s = strings.ToUpper(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s))
	if len(s) != 26 || s[0] != 'T' || s[1] != 'R' {
		return false
	}
	// İlk 4 karakteri sona taşı, harfleri sayıya çevir (A=10 .. Z=35), mod 97.
	rearranged := s[4:] + s[:4]
	var num strings.Builder
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			num.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			num.WriteString(strconv.Itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	return mod97(num.String()) == 1
}

// mod97 çok basamaklı bir sayı dizgisinin 97'ye göre kalanını hesaplar.
func mod97(num string) int {
	rem := 0
	for i := 0; i < len(num); i++ {
		rem = (rem*10 + int(num[i]-'0')) % 97
	}
	return rem
}

// LooksPhoneTR değerin bir Türkiye telefon numarasına benzeyip benzemediğini
// söyler. Değer taramasında (engine.go scanValue) kullanılır ANCAK yalancı-pozitif
// riski nedeniyle yalnızca isBareNumeric(v) ile birlikte — yani değer harf
// içermeyen sade bir sayıysa (H6). Sadece rakam örüntüsüne bakar; ayraç toleranslıdır.
func LooksPhoneTR(s string) bool {
	d := onlyDigits(s)
	switch {
	case len(d) == 10 && d[0] == '5': // 5XXXXXXXXX (cep)
		return true
	case len(d) == 11 && d[0] == '0' && d[1] == '5': // 05XXXXXXXXX
		return true
	case len(d) == 12 && d[0] == '9' && d[1] == '0' && d[2] == '5': // 905XXXXXXXXX
		return true
	}
	return false
}
