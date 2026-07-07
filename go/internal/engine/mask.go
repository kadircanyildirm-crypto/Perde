package engine

import "strings"

// maskMiddle baştan `front`, sondan `back` karakteri açık bırakıp aradakini '*'
// ile maskeler. Sonuç HER ZAMAN girdiyle aynı byte uzunluğundadır (length alanı
// korunur -> paket yeniden hesaplanmaz).
func maskMiddle(s string, front, back int) string {
	b := []byte(s)
	if front+back >= len(b) {
		// Çok kısa: tamamını maskele (yine aynı uzunluk).
		for i := range b {
			b[i] = '*'
		}
		return string(b)
	}
	for i := front; i < len(b)-back; i++ {
		b[i] = '*'
	}
	return string(b)
}

// maskEmail yerel kısmın ilk harfini ve '@alan' kısmını korur:
//
//	ahmet@example.com -> a****@example.com
func maskEmail(s string) string {
	at := strings.IndexByte(s, '@')
	if at <= 1 {
		return maskMiddle(s, 1, 0)
	}
	b := []byte(s)
	for i := 1; i < at; i++ {
		b[i] = '*'
	}
	return string(b)
}

// maskFor türe göre uygun maskeyi uygular.
func maskFor(k Kind, s string) string {
	switch k {
	case KindTC:
		return maskMiddle(s, 3, 2) // 100******46
	case KindCard:
		return maskMiddle(s, 0, 4) // ************1111 (yalnız son 4)
	case KindPhone:
		return maskMiddle(s, 3, 0) // 555*******
	case KindEmail:
		return maskEmail(s)
	case KindIBAN:
		return maskMiddle(s, 4, 4) // TR33****...****1326
	default:
		return s
	}
}
