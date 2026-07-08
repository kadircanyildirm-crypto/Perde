package mongo

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestUnknownTypeNoLeak: maskeye konu olmayan bir tip (decimal128 = 0x13)
// dokümanın ORTASINDA yer alsa bile, ardındaki PII string maskelenmelidir.
// Regresyon: eski kod ilk bilinmeyen tipte tüm dokümanı terk edip TC'yi sızdırıyordu.
func TestUnknownTypeNoLeak(t *testing.T) {
	// decimal128 alanı: 0x13 "bal" \0 + 16 byte
	dec := []byte{0x13}
	dec = append(dec, "bal"...)
	dec = append(dec, 0)
	dec = append(dec, make([]byte, 16)...)

	doc := bDoc(dec, bStr("tc_kimlik", "10000000146"))

	p := &Processor{Mask: testMask}
	p.maskDoc(doc)

	if bytes.Contains(doc, []byte("10000000146")) {
		t.Error("SIZINTI: bilinmeyen tipten sonraki TC maskelenmedi")
	}
	if !bytes.Contains(doc, []byte("***********")) {
		t.Error("maskeli değer yok (11 yıldız beklendi)")
	}
}

// TestRegexAndSymbolSkip: değişken uzunluklu deprecated tipler (regex, symbol,
// code_w_scope) doğru atlanmalı ve ardındaki e-posta maskelenmeli.
func TestRegexAndSymbolSkip(t *testing.T) {
	// regex: 0x0B key \0 pattern-cstring \0 flags-cstring \0
	rgx := []byte{0x0B}
	rgx = append(rgx, "re"...)
	rgx = append(rgx, 0)
	rgx = append(rgx, "ab.*c"...)
	rgx = append(rgx, 0)
	rgx = append(rgx, "i"...)
	rgx = append(rgx, 0)

	// symbol: 0x0E key \0 len(4) bytes \0  (string ile aynı kodlama)
	sym := []byte{0x0E}
	sym = append(sym, "sy"...)
	sym = append(sym, 0)
	sym = append(sym, le32(len("legacy")+1)...)
	sym = append(sym, "legacy"...)
	sym = append(sym, 0)

	doc := bDoc(rgx, sym, bStr("email", "ahmet@example.com"))

	p := &Processor{Mask: testMask}
	p.maskDoc(doc)

	if bytes.Contains(doc, []byte("ahmet@example.com")) {
		t.Error("SIZINTI: regex/symbol sonrası e-posta maskelenmedi")
	}
}

// buildDeepDoc: verilen derinlikte iç içe geçmiş boş BSON dokümanı TEK GEÇİŞTE
// (O(n)) kurar. Her seviye: [len(4)][0x03][key=\0][child][terminator=\0].
func buildDeepDoc(depth int) []byte {
	total := 5 + 7*depth // en iç (5) + her seviye 7 byte
	b := make([]byte, total)
	p, s := 0, total
	for s > 5 {
		binary.LittleEndian.PutUint32(b[p:p+4], uint32(s))
		b[p+4] = 0x03      // embedded document tipi
		b[p+5] = 0x00      // boş anahtar (cstring sonu)
		b[p+s-1] = 0x00    // bu dokümanın sonlandırıcısı
		p += 6             // child, [p+6]'dan başlar
		s -= 7
	}
	binary.LittleEndian.PutUint32(b[p:p+4], 5) // en iç boş doküman
	// b[p+4] zaten 0 (terminator)
	return b
}

// TestDeepNestingNoCrash: kötücül derin-nested BSON, özyineleme derinlik sınırı
// sayesinde stack-overflow ile ÇÖKMEDEN tamamlanmalı (G-06 türevi DoS koruması).
func TestDeepNestingNoCrash(t *testing.T) {
	doc := buildDeepDoc(50_000) // sınırın (200) çok üstünde
	p := &Processor{Mask: testMask}
	p.maskDoc(doc) // derinlik sınırı yoksa burada fatal çöker
	t.Logf("derinlik=50000 çökme olmadan tamamlandı (doc=%d byte)", len(doc))
}

// TestDepthLimitFailOpen: derinlik sınırı aşıldığında OnFailOpen tetiklenmeli
// (gözlemlenebilirlik: alt ağaç maskelenmeden geçtiği sinyallenir).
func TestDepthLimitFailOpen(t *testing.T) {
	doc := buildDeepDoc(maxDepth + 50)
	fired := false
	p := &Processor{Mask: testMask, OnFailOpen: func() { fired = true }}
	p.maskDoc(doc)
	if !fired {
		t.Error("derinlik sınırı aşıldı ama OnFailOpen tetiklenmedi")
	}
}
