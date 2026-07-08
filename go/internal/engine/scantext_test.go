package engine

import (
	"strings"
	"testing"
)

// H8/M2: metin İÇİNDEKİ gömülü PII maskelenmeli, kalan metin korunmalı, uzunluk
// değişmemeli (aynı-uzunluk maske).
func TestScanText(t *testing.T) {
	e := Default()

	cases := []struct {
		in       string
		leaked   string // çıktıda görünMEMELİ
		contains string // çıktıda görünMELİ (korunan bağlam)
	}{
		{`Key (email)=(kadir@example.com) already exists`, "kadir@example.com", "already exists"},
		{`TC 10000000146 zaten kayitli`, "10000000146", "zaten kayitli"},
		{`kart 4111111111111111 reddedildi`, "4111111111111111", "reddedildi"},
		{`IBAN TR330006100519786457841326 gecersiz`, "TR330006100519786457841326", "gecersiz"},
	}
	for _, c := range cases {
		got := e.ScanText(c.in)
		if len(got) != len(c.in) {
			t.Errorf("uzunluk değişti: %q -> %q", c.in, got)
		}
		if strings.Contains(got, c.leaked) {
			t.Errorf("SIZINTI: %q hâlâ %q içeriyor", c.in, c.leaked)
		}
		if !strings.Contains(got, c.contains) {
			t.Errorf("bağlam bozuldu: %q -> %q (%q bekleniyordu)", c.in, got, c.contains)
		}
	}
}

// Gömülü tarama PII-olmayan sayıları (sipariş no, tarih) BOZMAMALI.
func TestScanTextNoFalsePositive(t *testing.T) {
	e := Default()
	safe := []string{
		"siparis 100000 tamamlandi",     // kısa sayı
		"tarih 2026-07-08 saat 14:30",   // tarih
		"toplam 123456789012 kurus",     // 12 hane (TC değil, kart değil)
		"kod ABC12345678901234 gecerli", // harfe bitişik
	}
	for _, s := range safe {
		if got := e.ScanText(s); got != s {
			t.Errorf("yanlış-pozitif: %q -> %q (değişmemeliydi)", s, got)
		}
	}
}

// Rol politikası: analyst yalnız TC maskeliyorsa, gömülü e-posta maskelenMEZ.
func TestScanTextRespectsRole(t *testing.T) {
	e := &Engine{
		columnRules: defaultColumnRules(),
		valueScan:   true,
		allowedMask: map[Kind]bool{KindTC: true}, // yalnız TC
	}
	got := e.ScanText(`mail kadir@x.com tc 10000000146`)
	if !strings.Contains(got, "kadir@x.com") {
		t.Error("e-posta maskelenmemeliydi (rol izin vermiyor)")
	}
	if strings.Contains(got, "10000000146") {
		t.Error("TC maskelenmeliydi (rol izin veriyor)")
	}
}
