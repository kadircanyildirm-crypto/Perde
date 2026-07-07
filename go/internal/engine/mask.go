package engine

import "strings"

// maskMiddle baştan `front`, sondan `back` karakteri açık bırakıp aradakini `mb`
// (maske byte'ı) ile maskeler. Sonuç HER ZAMAN girdiyle aynı byte uzunluğundadır.
func maskMiddle(s string, front, back int, mb byte) string {
	b := []byte(s)
	n := len(b)
	if front+back >= n {
		for i := range b {
			b[i] = mb
		}
		return string(b)
	}
	for i := front; i < n-back; i++ {
		b[i] = mb
	}
	return string(b)
}

// maskEmail yerel kısmın ilk harfini ve '@alan' kısmını korur (e-posta hep metindir).
func maskEmail(s string) string {
	at := strings.IndexByte(s, '@')
	if at <= 1 {
		return maskMiddle(s, 1, 0, '*')
	}
	b := []byte(s)
	for i := 1; i < at; i++ {
		b[i] = '*'
	}
	return string(b)
}

// maskFor türe göre uygun maskeyi uygular. mb, maske karakteridir: metin kolonlar
// için '*', SAYISAL kolonlar için '0' (tip güvenliği — type-casting hatası önleme).
func maskFor(k Kind, s string, mb byte) string {
	switch k {
	case KindTC:
		return maskMiddle(s, 3, 2, mb)
	case KindCard:
		return maskMiddle(s, 0, 4, mb) // yalnız son 4
	case KindPhone:
		return maskMiddle(s, 3, 0, mb)
	case KindEmail:
		return maskEmail(s)
	case KindIBAN:
		return maskMiddle(s, 4, 4, mb)
	default:
		return s
	}
}

// IsAllDigits, değerin tamamen rakamlardan oluşup oluşmadığını söyler. Sayısal
// (int/bigint/numeric) kolonlarda maskeyi rakamla yapmak için kullanılır.
func IsAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
