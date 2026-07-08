package engine

import "testing"

func TestValidTC(t *testing.T) {
	valid := []string{"10000000146", "19191919190"} // checksum-geçerli sahte TC'ler
	invalid := []string{
		"00000000000",  // ilk hane 0
		"12345678901",  // checksum tutmaz
		"11111111111",  // checksum tutmaz
		"1234567890",   // 10 hane
		"123456789012", // 12 hane
		"abcdefghijk",  // rakam değil
		"29292929292",  // checksum tutmaz
	}
	for _, s := range valid {
		if !ValidTC(s) {
			t.Errorf("ValidTC(%q) = false; true bekleniyordu", s)
		}
	}
	for _, s := range invalid {
		if ValidTC(s) {
			t.Errorf("ValidTC(%q) = true; false bekleniyordu", s)
		}
	}
}

func TestValidLuhn(t *testing.T) {
	valid := []string{"4111111111111111", "5500005555555559", "4000000000000002", "5105105105105100"}
	invalid := []string{"4111111111111112", "0000000000000001", "1234", "abcd"}
	for _, s := range valid {
		if !ValidLuhn(s) {
			t.Errorf("ValidLuhn(%q) = false; true bekleniyordu", s)
		}
	}
	for _, s := range invalid {
		if ValidLuhn(s) {
			t.Errorf("ValidLuhn(%q) = true; false bekleniyordu", s)
		}
	}
}

func TestValidIBANTr(t *testing.T) {
	if !ValidIBANTr("TR330006100519786457841326") {
		t.Error("geçerli TR IBAN reddedildi")
	}
	if !ValidIBANTr("TR33 0006 1005 1978 6457 8413 26") { // boşluklu da geçerli
		t.Error("boşluklu geçerli TR IBAN reddedildi")
	}
	invalid := []string{
		"TR330006100519786457841327", // son hane bozuk -> mod97 tutmaz
		"DE89370400440532013000",     // TR değil
		"TR33000610051978645784132",  // kısa
		"XX330006100519786457841326", // ön ek yanlış
	}
	for _, s := range invalid {
		if ValidIBANTr(s) {
			t.Errorf("ValidIBANTr(%q) = true; false bekleniyordu", s)
		}
	}
}

func TestValidEmail(t *testing.T) {
	valid := []string{"ahmet@example.com", "a.b+c@sub.domain.co", "x_y@a-b.io"}
	invalid := []string{"abc", "a@b", "@x.com", "a@b.", "a b@c.com"}
	for _, s := range valid {
		if !ValidEmail(s) {
			t.Errorf("ValidEmail(%q) = false; true bekleniyordu", s)
		}
	}
	for _, s := range invalid {
		if ValidEmail(s) {
			t.Errorf("ValidEmail(%q) = true; false bekleniyordu", s)
		}
	}
}

func TestLooksPhoneTR(t *testing.T) {
	valid := []string{"5551234567", "05551234567", "905551234567"}
	invalid := []string{"1234567890", "555", "5551234567890", "4441234567"}
	for _, s := range valid {
		if !LooksPhoneTR(s) {
			t.Errorf("LooksPhoneTR(%q) = false; true bekleniyordu", s)
		}
	}
	for _, s := range invalid {
		if LooksPhoneTR(s) {
			t.Errorf("LooksPhoneTR(%q) = true; false bekleniyordu", s)
		}
	}
}

// TestMaskSameLength maskenin HER ZAMAN aynı byte uzunluğunu koruduğunu doğrular
// (bu, paketi bozmadan yeniden yazmanın anahtarı).
func TestMaskSameLength(t *testing.T) {
	cases := []struct {
		kind Kind
		in   string
	}{
		{KindTC, "10000000146"},
		{KindCard, "4111111111111111"},
		{KindCard, "340000000000009"}, // 15 haneli (Amex) da olur
		{KindPhone, "5551234567"},
		{KindEmail, "ahmet@example.com"},
		{KindIBAN, "TR330006100519786457841326"},
	}
	for _, c := range cases {
		got := maskFor(c.kind, c.in, '*')
		if len(got) != len(c.in) {
			t.Errorf("maskFor(%s, %q) uzunluk %d; %d bekleniyordu (%q)", c.kind, c.in, len(got), len(c.in), got)
		}
		if got == c.in {
			t.Errorf("maskFor(%s, %q) hiç maskelemedi", c.kind, c.in)
		}
	}
}

func TestMaskContent(t *testing.T) {
	if got := maskFor(KindCard, "4111111111111111", '*'); got != "************1111" {
		t.Errorf("kart maskesi = %q; ************1111 bekleniyordu", got)
	}
	if got := maskFor(KindEmail, "ahmet@example.com", '*'); got != "a****@example.com" {
		t.Errorf("email maskesi = %q; a****@example.com bekleniyordu", got)
	}
	if got := maskFor(KindPhone, "5551234567", '*'); got != "555*******" {
		t.Errorf("telefon maskesi = %q; 555******* bekleniyordu", got)
	}
	if got := maskFor(KindTC, "10000000146", '*'); got != "100******46" {
		t.Errorf("TC maskesi = %q; 100******46 bekleniyordu", got)
	}
	// Tip-farkında: sayısal (all-digits) değer -> rakam maskesi (type-safe).
	if got := maskFor(KindPhone, "5551234567", '0'); got != "5550000000" {
		t.Errorf("sayısal telefon maskesi = %q; 5550000000 bekleniyordu", got)
	}
}

// TestEngineMaskByColumn kolon-adı kuralının, değer geçerli olmasa bile
// maskelediğini doğrular.
func TestEngineMaskByColumn(t *testing.T) {
	e := Default()
	// 29292929292 geçerli bir TC DEĞİL, ama kolon "tc_kimlik" -> yine maskelenmeli.
	if m, ok := e.Mask("tc_kimlik", "29292929292"); !ok || len(m) != 11 || m == "29292929292" {
		t.Errorf("tc_kimlik kolonu maskelenmedi: %q (ok=%v)", m, ok)
	}
	if m, ok := e.Mask("credit_card", "4111111111111111"); !ok || m != "************1111" {
		t.Errorf("credit_card maskesi = %q (ok=%v)", m, ok)
	}
	if m, ok := e.Mask("EMAIL", "ahmet@example.com"); !ok || m != "a****@example.com" {
		t.Errorf("email maskesi (büyük harf kolon) = %q (ok=%v)", m, ok)
	}
}

// TestEngineScanValue beklenmedik kolonlardaki güçlü PII sinyallerinin
// yakalandığını doğrular.
func TestEngineScanValue(t *testing.T) {
	e := Default()
	if _, ok := e.Mask("notlar", "10000000146"); !ok { // geçerli TC
		t.Error("değer taraması geçerli TC'yi yakalamadı")
	}
	if _, ok := e.Mask("veri", "4111111111111111"); !ok { // Luhn
		t.Error("değer taraması Luhn kartını yakalamadı")
	}
	if _, ok := e.Mask("aciklama", "TR330006100519786457841326"); !ok { // IBAN
		t.Error("değer taraması IBAN'ı yakalamadı")
	}
}

// TestPhoneValueScan G-01/G-03: takma adlı/bilinmeyen kolondaki telefon değerinin
// de değer-taramasıyla maskelendiğini doğrular (alias ile sızma önlenir).
func TestPhoneValueScan(t *testing.T) {
	e := Default()
	// SELECT phone AS musteri_no ... -> kolon "musteri_no", değer telefon -> maskeli.
	if m, ok := e.Mask("musteri_no", "5551234567"); !ok || m != "555*******" {
		t.Errorf("takma adlı telefon maskelenmedi: %q ok=%v", m, ok)
	}
	// Telefon olmayan (1 ile başlayan) 10 haneli değer -> maskelenmemeli.
	if _, ok := e.Mask("adet", "1234567890"); ok {
		t.Error("telefon olmayan değer maskelendi (yanlış pozitif)")
	}
}

// TestEngineNoMask hassas OLMAYAN verinin dokunulmadan geçtiğini doğrular.
func TestEngineNoMask(t *testing.T) {
	e := Default()
	for _, c := range []struct{ col, val string }{
		{"full_name", "Ahmet Yılmaz"},
		{"city", "İstanbul"},
		{"notlar", "merhaba dünya"},
		{"adet", "42"},
	} {
		if m, ok := e.Mask(c.col, c.val); ok || m != c.val {
			t.Errorf("Mask(%q,%q) = %q,%v; değişmemesi bekleniyordu", c.col, c.val, m, ok)
		}
	}
}
