package engine

import "testing"

// C-MD: tab/NBSP ayraçlı IBAN da doğrulanmalı (eskiden yalnız ASCII boşluk süzülüyordu).
func TestIBANWhitespaceParity(t *testing.T) {
	valid := "TR330006100519786457841326"
	cases := []string{
		"TR33 0006 1005 1978 6457 8413 26",       // ASCII boşluk
		"TR33\t0006\t1005\t1978\t6457\t8413\t26", // tab
		"TR33 0006 1005 1978 6457 8413 26",       // NBSP
	}
	for _, c := range cases {
		if !ValidIBANTr(c) {
			t.Errorf("ayraçlı IBAN doğrulanmadı: %q", c)
		}
	}
	if !ValidIBANTr(valid) {
		t.Error("ayraçsız IBAN doğrulanmalı")
	}
}

// C-MC: biçimli (ayraçlı) TC alias/bilinmeyen kolonda da yakalanmalı.
func TestFormattedTCInValueScan(t *testing.T) {
	e := Default()
	// bilinmeyen kolon -> değer taraması
	for _, v := range []string{"100 00000146", "100-00000-146"} {
		if _, ok := e.Mask("x", v); !ok {
			t.Errorf("biçimli TC yakalanmadı: %q", v)
		}
	}
	// H6: harf içeren serbest metin TC sanılmamalı
	if _, ok := e.Mask("aciklama", "kayit 100 00000146 numarali"); ok {
		t.Error("serbest metindeki TC-benzeri sayı maskelenmemeli (H6)")
	}
}

// C-ME: Luhn-geçen ama kart-IIN'i OLMAYAN sayı (sipariş no) kart sanılıp bozulmamalı.
func TestCardIINPreventsFalsePositive(t *testing.T) {
	e := Default()
	// "1234567890123452" Luhn'dan geçer ama 1 ile başlar -> kart değil.
	if !ValidLuhn("1234567890123452") {
		t.Fatal("ön koşul: test verisi Luhn'dan geçmeli")
	}
	if _, ok := e.Mask("siparis", "1234567890123452"); ok {
		t.Error("C-ME: Luhn-geçen sipariş no (IIN yok) kart sanılıp bozuldu")
	}
	// Gerçek kart önekleri (3-6) hâlâ yakalanmalı.
	for _, card := range []string{"4111111111111111", "5500005555555559", "340000000000009", "6011000000000004"} {
		if _, ok := e.Mask("x", card); !ok {
			t.Errorf("gerçek kart yakalanmadı: %q", card)
		}
	}
}
