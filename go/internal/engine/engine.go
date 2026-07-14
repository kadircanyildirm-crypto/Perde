package engine

import "strings"

// Engine PII tespit ve maskeleme motorudur. Salt okunur olduğu için birden çok
// goroutine tarafından eşzamanlı güvenle kullanılabilir.
type Engine struct {
	// columnRules: küçük harfe indirgenmiş kolon adı -> PII türü. En güvenilir
	// yol budur (deterministik). Bir kolon burada tanımlıysa, değeri doğrulamaya
	// bakılmaksızın maskelenir (o kolon "hassas" ilan edilmiştir).
	columnRules map[string]Kind

	// valueScan true ise, kolon kuralı olmayan değerler için güçlü doğrulayıcılarla
	// heuristik tespit yapılır (beklenmedik kolonlardaki sızıntıları yakalar).
	valueScan bool

	// allowedMask nil ise TÜM tespit edilen türler maskelenir. Rol-tabanlı
	// politikada ise yalnızca bu kümedeki türler maskelenir (ör. admin -> boş
	// küme -> hiçbir şey maskelenmez; analist -> {tc, kart}).
	allowedMask map[Kind]bool
}

// defaultColumnRules gömülü (yerleşik) kolon-adı -> PII türü haritasını döndürür.
// Hem Default() hem config birleştirme (L2) bunu kullanır; harici config bu
// yerleşik kapsamı SİLMEZ, üzerine ekler/geçersiz kılar.
func defaultColumnRules() map[string]Kind {
	return map[string]Kind{
		"tc_kimlik": KindTC, "tckn": KindTC, "tc": KindTC, "kimlik_no": KindTC,
		"credit_card": KindCard, "card": KindCard, "kart": KindCard,
		"kart_no": KindCard, "kredi_karti": KindCard,
		"phone": KindPhone, "telefon": KindPhone, "gsm": KindPhone, "tel": KindPhone,
		"email": KindEmail, "e_posta": KindEmail, "eposta": KindEmail, "mail": KindEmail,
		"iban": KindIBAN,
	}
}

// Default varsayılan kolon kurallarıyla, değer taraması açık bir motor döndürür.
func Default() *Engine {
	return &Engine{
		columnRules: defaultColumnRules(),
		valueScan:   true,
	}
}

// Classify kolon adı ve değere göre PII türünü belirler.
func (e *Engine) Classify(column, value string) Kind {
	if k, ok := e.columnRules[strings.ToLower(strings.TrimSpace(column))]; ok {
		return k
	}
	if e.valueScan {
		return e.scanValue(value)
	}
	return KindNone
}

// scanValue kolon kuralı olmayan bir değeri güçlü doğrulayıcılarla sınıflandırır.
// TC/IBAN/e-posta zaten tam-değer (çapalı/tam-uzunluk) eşleşir. Kart ve telefon
// ise onlyDigits ile rakam süzdüğünden, serbest metindeki gömülü rakamların
// yanlışlıkla PII sanılıp veriyi BOZMASINI önlemek için ek olarak isBareNumeric
// şartı aranır (H6): değer harf içeriyorsa kart/telefon sayılmaz.
func (e *Engine) scanValue(v string) Kind {
	v = strings.TrimSpace(v)
	switch {
	case ValidTC(v):
		return KindTC
	case ValidIBANTr(v):
		return KindIBAN
	case ValidEmail(v):
		return KindEmail
	case isBareNumeric(v) && ValidTC(onlyDigits(v)):
		// C-MC: biçimli TC (`100 00000146`, `100-00000-146`) — ayraçlı ama sade sayı.
		// Checksum çok güçlü olduğundan yanlış-pozitif ~0; H6 için isBareNumeric şartı.
		return KindTC
	case isBareNumeric(v) && ValidLuhn(v) && looksLikeCardIIN(v):
		// C-ME: yalnız bilinen kart IIN öneki (3-6). Luhn-geçen sipariş/hesap no'ları
		// (1,2,7,8,9 ile başlayan) kart sanılıp bozulmaz.
		return KindCard
	case isBareNumeric(v) && LooksPhoneTR(v):
		// Değerin TAMAMI sade bir telefon numarası ise maskele. Aşırı-maskeleme
		// sızıntıya tercih edilir ama serbest metin artık kapsam dışı (H6).
		return KindPhone
	}
	return KindNone
}

// Mask kolon+değer için maskeli değeri döndürür. İkinci dönüş değeri, maskeleme
// yapıldıysa true'dur. Maskeli değer HER ZAMAN orijinalle aynı byte uzunluğundadır;
// aksi halde (ör. çok baytlı karakter) güvenlik için hiç dokunulmaz (fail-open).
func (e *Engine) Mask(column, value string) (string, bool) {
	return e.MaskStyled(column, value, false)
}

// allowed rol politikası bu türün maskelenmesine izin veriyor mu (allowedMask
// nil ise tümü serbest).
func (e *Engine) allowed(k Kind) bool {
	return e.allowedMask == nil || e.allowedMask[k]
}

// ScanText metin İÇİNDEKİ gömülü PII'yi (e-posta, IBAN, kart, TC) bulup her birini
// AYNI byte uzunluğunda maskeler; kalanı korur. Tam-değer eşleşmeyen yerler için:
// PG hata mesajı DETAIL alanı, JSONB, dizi, serbest metin (H8/M2). Adaylar
// checksum/Luhn/mod-97 ile teyit edilir → yanlış-pozitif düşük. Telefon, gömülü
// taramada YOKtur (yalancı-pozitif metni bozar). Rol politikasına uyar.
func (e *Engine) ScanText(s string) string {
	if e.allowed(KindEmail) {
		s = embedEmailRe.ReplaceAllStringFunc(s, func(m string) string {
			return maskFor(KindEmail, m, '*')
		})
	}
	if e.allowed(KindIBAN) {
		s = embedIBANRe.ReplaceAllStringFunc(s, func(m string) string {
			if ValidIBANTr(m) {
				return maskFor(KindIBAN, m, '*')
			}
			return m
		})
	}
	s = embedDigitsRe.ReplaceAllStringFunc(s, func(m string) string {
		switch {
		case len(m) == 11 && e.allowed(KindTC) && ValidTC(m):
			return maskFor(KindTC, m, '*')
		case len(m) >= 13 && len(m) <= 19 && e.allowed(KindCard) && ValidLuhn(m) && looksLikeCardIIN(m):
			return maskFor(KindCard, m, '*')
		}
		return m
	})
	return s
}

// looksStructured değer JSON/dizi/composite gibi YAPISAL mı (gömülü PII taraması
// yalnız bunlarda yapılır — düz serbest metin H6 kapsamında, C-HA). PostgreSQL
// jsonb `{`/`[`, dizi `{`, composite `(`, JSON string `"` içerir.
func looksStructured(s string) bool {
	return strings.ContainsAny(s, "{[(\"")
}

// MaskStyled tip-farkında maskeler. numericSafe true ise (kolon int/bigint/numeric)
// maske rakamla ('0') yapılır → maskeli değer geçerli bir sayı olarak kalır ve
// istemci sürücüsü type-casting hatası vermez. Aksi halde '*' kullanılır.
func (e *Engine) MaskStyled(column, value string, numericSafe bool) (string, bool) {
	m, ok, _ := e.MaskStyledK(column, value, numericSafe)
	return m, ok
}

// MaskStyledK, MaskStyled ile aynıdır ama tespit edilen PII türünü de döndürür
// (per-kind metrik sayımı için).
func (e *Engine) MaskStyledK(column, value string, numericSafe bool) (string, bool, Kind) {
	k := e.Classify(column, value)
	if k == KindNone {
		// C-HA: değerin TAMAMI PII değil ama İÇİNDE gömülü PII olabilir — jsonb
		// (`{"tc_kimlik":"..."}`), text[] dizisi veya composite tip. ScanText bunları
		// aynı-uzunlukta maskeler (checksum'lı, rol politikasına uyar).
		//
		// Yalnız YAPISAL değerlerde: düz SERBEST METİN (`Fatura No 4111... odendi`)
		// H6 kapsamındadır — oradaki Luhn-geçen sayılar yanlış-pozitif sayılıp
		// veri bozulmasın diye taranmaz. value_scan kapalıysa veya sayısal kolonsa
		// da atlanır. Hızlı ön-eleme: PII ya rakam ya '@' içerir.
		if e.valueScan && !numericSafe && looksStructured(value) &&
			strings.ContainsAny(value, "0123456789@") {
			if scanned := e.ScanText(value); scanned != value && len(scanned) == len(value) {
				return scanned, true, KindEmbedded
			}
		}
		return value, false, KindNone
	}
	if e.allowedMask != nil && !e.allowedMask[k] {
		return value, false, KindNone
	}
	mb := byte('*')
	if numericSafe {
		mb = '0'
	}
	masked := maskFor(k, value, mb)
	if len(masked) != len(value) {
		return value, false, KindNone
	}
	return masked, true, k
}
