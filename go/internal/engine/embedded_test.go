package engine

import (
	"strings"
	"testing"
)

// C-HA: değerin TAMAMI PII değil ama İÇİNDE gömülü PII olan HÜCRELER (jsonb, dizi,
// composite, serbest metin) de MaskStyledK ile maskelenmeli. Bu, tam-değer eşleşen
// scanValue'nun (Classify) kaçırdığı yapılandırılmış veriyi kapsar.
func TestEmbeddedPIIInCells(t *testing.T) {
	e := Default()

	cases := []struct {
		name   string
		col    string
		val    string
		leaked string // çıktıda görünMEMELİ
		keep   string // korunmalı (bağlam)
	}{
		{"jsonb-tc", "profil", `{"tc_kimlik":"10000000146","sehir":"Ankara"}`, "10000000146", "sehir"},
		{"jsonb-email", "data", `{"mail":"kadir@example.com"}`, "kadir@example.com", "mail"},
		{"jsonb-iban", "hesap", `{"iban":"TR330006100519786457841326"}`, "TR330006100519786457841326", "iban"},
		{"jsonb-card", "odeme", `{"card":"4111111111111111"}`, "4111111111111111", "card"},
		{"text-array-tc", "etiketler", `{10000000146,aktif}`, "10000000146", "aktif"},
		{"composite-tc", "musteri", `(Mehmet,"10000000146")`, "10000000146", "Mehmet"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			masked, ok, kind := e.MaskStyledK(c.col, c.val, false)
			if !ok {
				t.Fatalf("gömülü PII maskelenmedi: %q", c.val)
			}
			if kind != KindEmbedded {
				t.Errorf("tür KindEmbedded olmalı, %q döndü", kind)
			}
			if len(masked) != len(c.val) {
				t.Errorf("uzunluk değişti: %d != %d", len(masked), len(c.val))
			}
			if strings.Contains(masked, c.leaked) {
				t.Errorf("SIZINTI: %q maskelenmedi -> %q", c.leaked, masked)
			}
			if !strings.Contains(masked, c.keep) {
				t.Errorf("bağlam bozuldu: %q kayboldu -> %q", c.keep, masked)
			}
		})
	}
}

// C-HA + H6 sınırı: düz SERBEST METİN yapısal değildir; içindeki Luhn-geçen sayı
// yanlış-pozitif sayılıp maskelenMEMELİ (veri bozulmasın). Yalnız yapısal değerler
// (JSON/dizi/composite) taranır.
func TestEmbeddedSkipsFreeText(t *testing.T) {
	e := Default()
	freeText := []string{
		`Fatura No 4111111111111111 odendi`,  // Luhn geçer ama serbest metin
		`Siparis 5500005555555559 kargoda`,   // Luhn geçer ama serbest metin
		`Musteri 10000000146 numarali kayit`, // geçerli TC ama serbest metin
	}
	for _, v := range freeText {
		if masked, ok, _ := e.MaskStyledK("aciklama", v, false); ok {
			t.Errorf("H6 ihlali: serbest metin maskelendi %q -> %q", v, masked)
		}
	}
}

// C-HA: PII içermeyen normal metin/JSON DEĞİŞMEDEN geçmeli (yanlış-pozitif yok).
func TestEmbeddedNoFalsePositive(t *testing.T) {
	e := Default()
	clean := []string{
		`{"sehir":"Ankara","aktif":true}`,
		`siparis basariyla olusturuldu`,
		`{durum,beklemede}`,
		`fiyat 100 TL, adet 3`, // kısa sayılar PII değil
	}
	for _, v := range clean {
		if masked, ok, _ := e.MaskStyledK("aciklama", v, false); ok {
			t.Errorf("yanlış-pozitif: temiz değer maskelendi %q -> %q", v, masked)
		}
	}
}

// C-HA: sayısal kolonda (numericSafe) gömülü tarama ATLANMALI — ham sayı JSON değildir
// ve gereksiz regex + yanlış-pozitif riski doğurur. Gömülü PII içeren bir değer
// numericSafe iken fallback'e girmemeli (kolon adı kuralı da yok).
func TestEmbeddedSkippedForNumericColumns(t *testing.T) {
	e := Default()
	// Tam-değer PII DEĞİL (JSON) ama içinde gömülü kart var; numericSafe -> atlanmalı.
	embedded := `{"card":"4111111111111111"}`
	if _, ok, _ := e.MaskStyledK("bakiye", embedded, true); ok {
		t.Error("numericSafe kolonda gömülü tarama çalışmamalıydı (atlanmalı)")
	}
	// Aynı değer numericSafe=false iken MASKELENMELİ (kontrol: fallback gerçekten var).
	if _, ok, _ := e.MaskStyledK("data", embedded, false); !ok {
		t.Error("numericSafe=false iken gömülü kart maskelenmeliydi")
	}
}

// C-HA: rol politikası gömülü taramada da geçerli — izin verilmeyen tür maskelenmez.
func TestEmbeddedRespectsRolePolicy(t *testing.T) {
	// Yalnız e-postaya izin veren bir motor.
	e := &Engine{
		columnRules: defaultColumnRules(),
		valueScan:   true,
		allowedMask: map[Kind]bool{KindEmail: true},
	}
	val := `{"mail":"kadir@example.com","tc":"10000000146"}`
	masked, ok, _ := e.MaskStyledK("data", val, false)
	if !ok {
		t.Fatal("e-posta maskelenmeliydi")
	}
	if strings.Contains(masked, "kadir@example.com") {
		t.Error("izin verilen e-posta maskelenmedi")
	}
	if !strings.Contains(masked, "10000000146") {
		t.Error("izin VERİLMEYEN TC maskelendi (rol politikası ihlali)")
	}
}
