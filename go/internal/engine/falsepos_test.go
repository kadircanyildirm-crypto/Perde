package engine

import "testing"

// H6: serbest metindeki gömülü rakamlar kart/telefon sanılıp maskelenmemeli
// (aksi halde PII-olmayan açıklama/not alanları BOZULUR). Ama sade (harf içermeyen)
// numaralar hâlâ yakalanmalı.
func TestH6NoFalsePositiveOnFreeText(t *testing.T) {
	e := Default()

	// Maskelenmemesi gerekenler (serbest metin — harf var):
	noMask := []string{
		"siparis 321234567 numarali urun",     // içindeki rakamlar sahte telefon oluşturur
		"Fatura No 4111111111111111 odendi",   // Luhn-geçerli kart gömülü ama metin
		"Oda 5, koltuk 55512345 67",           // dağınık rakamlar
		"aciklama: 90 5551234567 nolu hat",    // baştaki 90 + numara
	}
	for _, v := range noMask {
		if _, ok := e.Mask("aciklama", v); ok {
			t.Errorf("yanlış-pozitif: %q maskelendi (serbest metin bozuldu)", v)
		}
	}

	// Hâlâ maskelenmesi gerekenler (sade numara — ayraç olabilir):
	mustMask := []string{
		"4111 1111 1111 1111", // ayraçlı kart
		"4111-1111-1111-1111", // tireli kart
		"0555 123 45 67",      // ayraçlı telefon
		"5551234567",          // sade telefon
	}
	for _, v := range mustMask {
		if _, ok := e.Mask("aciklama", v); !ok {
			t.Errorf("kaçırıldı: %q sade bir PII numarası, maskelenmeliydi", v)
		}
	}
}

// isBareNumeric birim testi.
func TestIsBareNumeric(t *testing.T) {
	yes := []string{"5551234567", "4111 1111 1111 1111", "+90 (555) 123-45-67", "0555.123.4567"}
	no := []string{"abc123", "siparis 123", "", "   ", "12a34", "kadir@x.com"}
	for _, s := range yes {
		if !isBareNumeric(s) {
			t.Errorf("isBareNumeric(%q) = false; true bekleniyordu", s)
		}
	}
	for _, s := range no {
		if isBareNumeric(s) {
			t.Errorf("isBareNumeric(%q) = true; false bekleniyordu", s)
		}
	}
}
