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

// Default varsayılan kolon kurallarıyla, değer taraması açık bir motor döndürür.
func Default() *Engine {
	return &Engine{
		columnRules: map[string]Kind{
			"tc_kimlik": KindTC, "tckn": KindTC, "tc": KindTC, "kimlik_no": KindTC,
			"credit_card": KindCard, "card": KindCard, "kart": KindCard,
			"kart_no": KindCard, "kredi_karti": KindCard,
			"phone": KindPhone, "telefon": KindPhone, "gsm": KindPhone, "tel": KindPhone,
			"email": KindEmail, "e_posta": KindEmail, "eposta": KindEmail, "mail": KindEmail,
			"iban": KindIBAN,
		},
		valueScan: true,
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

// scanValue yalnızca KESİN sinyallerle (checksum'lı doğrulayıcılar) tür tahmin
// eder. Telefon burada kasıtlı olarak yoktur (10 haneli her sayı telefon değildir).
func (e *Engine) scanValue(v string) Kind {
	v = strings.TrimSpace(v)
	switch {
	case ValidTC(v):
		return KindTC
	case ValidIBANTr(v):
		return KindIBAN
	case ValidEmail(v):
		return KindEmail
	case ValidLuhn(v):
		return KindCard
	case LooksPhoneTR(v):
		// G-01/G-03: değerin TAMAMI bir telefon ise maskele (alias/ifade ile
		// sızmayı önler). Aşırı-maskeleme, sızıntıya tercih edilir (gizlilik önceliği).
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
