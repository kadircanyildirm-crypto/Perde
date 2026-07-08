package myproto

import (
	"bytes"
	"encoding/binary"
	"strings"
	"sync/atomic"
	"testing"
)

// H4: greeting'den CLIENT_COMPRESS (0x20) ve CLIENT_ZSTD (1<<26) bitleri
// temizlenmeli; paket uzunluğu değişmemeli.
func TestStripCompression(t *testing.T) {
	body := []byte{0x0a}
	body = append(body, "8.0.30"...)
	body = append(body, 0)                         // server_version null
	body = append(body, 1, 2, 3, 4)                // connid
	body = append(body, 5, 6, 7, 8, 9, 10, 11, 12) // auth-data-1
	body = append(body, 0)                         // filler
	body = append(body, 0x20, 0x00)                // düşük caps: COMPRESS set
	body = append(body, 0x21)                      // charset
	body = append(body, 0x02, 0x00)                // status
	body = append(body, 0x00, 0x04)                // üst caps: ZSTD set
	orig := len(body)

	stripCompression(body)

	if len(body) != orig {
		t.Fatalf("uzunluk değişti: %d != %d", len(body), orig)
	}
	if body[21]&0x20 != 0 {
		t.Error("CLIENT_COMPRESS temizlenmedi")
	}
	if body[27]&0x04 != 0 {
		t.Error("CLIENT_ZSTD temizlenmedi")
	}
}

// H2/M4: sayısal (int) bir PII kolonu binary yolda SIFIRLANARAK maskelenmeli;
// sayısal PII-olmayan kolon (id) korunmalı; uzunluk değişmemeli.
func TestBinaryNumericPIIMasked(t *testing.T) {
	var bn atomic.Bool
	bn.Store(true)

	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "tc_kimlik" || col == "telefon" {
				return strings.Repeat("*", len(val)), true // val="" -> ("",true): kolon PII
			}
			return val, false
		},
		BinaryNext: &bn,
		ph:         phaseIdle,
	}

	var stream []byte
	stream = append(stream, myPkt(1, []byte{0x02})...)               // 2 kolon
	stream = append(stream, myPkt(2, fullColDef("id", 3))...)        // LONG (int, PII değil)
	stream = append(stream, myPkt(3, fullColDef("tc_kimlik", 8))...) // LONGLONG (int, PII)

	// Binary satır: header 0x00 + null-bitmap(1) + id(4 LE) + tc(8 LE).
	binRow := []byte{0x00, 0x00}
	idBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(idBytes, 42)
	binRow = append(binRow, idBytes...)
	tcBytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(tcBytes, 10000000146)
	binRow = append(binRow, tcBytes...)
	stream = append(stream, myPkt(4, binRow)...)
	stream = append(stream, myPkt(5, []byte{0xfe, 0, 0, 2, 0, 0, 0})...) // EOF

	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	got := out.Bytes()

	// TC değerinin ham 8 baytı (LE) çıktıda görünmemeli (sıfırlandı).
	if bytes.Contains(got, tcBytes) {
		t.Error("SIZINTI: sayısal TC binary satırda sıfırlanmadı")
	}
	// id değeri (42) korunmalı.
	if !bytes.Contains(got, idBytes) {
		t.Error("sayısal PII-olmayan kolon (id) bozuldu")
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti: %d != %d", len(got), len(stream))
	}
}

// H2/M4: değer-taraması sayısal kolonlarda ÇALIŞMAMALI — meşru bir sayı (5'le
// başlayan 10-hane, telefon sanılabilir) PII kolonu OLMADIĞI için sıfırlanmamalı.
func TestBinaryNumericNoValueScanFalsePositive(t *testing.T) {
	var bn atomic.Bool
	bn.Store(true)
	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "telefon" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		BinaryNext: &bn,
		ph:         phaseIdle,
	}
	var stream []byte
	stream = append(stream, myPkt(1, []byte{0x01})...)
	stream = append(stream, myPkt(2, fullColDef("siparis_no", 8))...) // LONGLONG, PII değil
	binRow := []byte{0x00, 0x00}
	v := make([]byte, 8)
	binary.LittleEndian.PutUint64(v, 5000000000) // 5'le başlayan 10-hane
	binRow = append(binRow, v...)
	stream = append(stream, myPkt(3, binRow)...)
	stream = append(stream, myPkt(4, []byte{0xfe, 0, 0, 2, 0, 0, 0})...)
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	if !bytes.Contains(out.Bytes(), v) {
		t.Error("YANLIŞ-POZİTİF: PII-olmayan sayısal değer (siparis_no) sıfırlandı")
	}
}

// H3: TAM prepared-statement akışı — COM_STMT_PREPARE yanıtı (PREPARE_OK +
// param-def + kolon-def) durum makinesini KAYDIRMAMALI; ardından gelen
// COM_STMT_EXECUTE binary sonuç seti doğru maskelenmelidir. (Eski test PREPARE
// fazını atlayıp binaryNext'i elle set ediyordu — bu kör noktayı kapatır.)
func TestPrepareFlowThenExecuteMasks(t *testing.T) {
	var bn, pn atomic.Bool
	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "tc_kimlik" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		BinaryNext:  &bn,
		PrepareNext: &pn,
		ph:          phaseIdle,
	}

	// 1) İstemci COM_STMT_PREPARE gönderdi.
	pn.Store(true)
	// 2) Sunucu PREPARE yanıtı: PREPARE_OK(cols=1,params=1) + 1 param-def + 1 kolon-def.
	prepOK := []byte{0x00, 0x01, 0, 0, 0, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	var prep []byte
	prep = append(prep, myPkt(1, prepOK)...)
	prep = append(prep, myPkt(2, colDef("param"))...)     // atlanır
	prep = append(prep, myPkt(3, colDef("tc_kimlik"))...) // atlanır
	if err := p.Feed(prep); err != nil {
		t.Fatal(err)
	}
	if p.ph != phaseIdle {
		t.Fatalf("PREPARE sonrası phase=%d; phaseIdle bekleniyordu (DESYNC!)", p.ph)
	}

	// 3) İstemci COM_STMT_EXECUTE -> binary sonuç seti.
	bn.Store(true)
	var rs []byte
	rs = append(rs, myPkt(1, []byte{0x01})...)                 // 1 kolon
	rs = append(rs, myPkt(2, fullColDef("tc_kimlik", 253))...) // VAR_STRING
	binRow := []byte{0x00, 0x00, 0x0b}
	binRow = append(binRow, "10000000146"...)
	rs = append(rs, myPkt(3, binRow)...)
	rs = append(rs, myPkt(4, []byte{0xfe, 0, 0, 2, 0, 0, 0})...)
	out.Reset()
	if err := p.Feed(rs); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	if bytes.Contains(out.Bytes(), []byte("10000000146")) {
		t.Error("SIZINTI: PREPARE+EXECUTE akışında TC maskelenmedi (desync)")
	}
	if !bytes.Contains(out.Bytes(), []byte("***********")) {
		t.Error("maskeli TC yok")
	}
}

// M6: session-state-tracking ile sonuç setini sonlandıran ≥9-byte OK paketi
// bitiş olarak tanınmalı; sonraki sorgunun sonuç seti hâlâ doğru maskelenmeli.
func TestSessionStateOKTerminator(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "phone" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		ph: phaseIdle,
	}
	build := func(seq0 byte) []byte {
		var s []byte
		s = append(s, myPkt(seq0, []byte{0x01})...)
		s = append(s, myPkt(seq0+1, colDef("phone"))...)
		s = append(s, myPkt(seq0+2, lenencStr("5551234567"))...)
		// terminator: 0xFE başlıklı, session-state taşıyan 13-byte OK (≥9)
		s = append(s, myPkt(seq0+3, []byte{0xfe, 0, 0, 0x02, 0, 0, 0, 0x01, 0x05, 0x04, 0x03, 0x02, 0x01})...)
		return s
	}
	stream := append(build(1), build(1)...) // iki ardışık sonuç seti
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	if bytes.Contains(out.Bytes(), []byte("5551234567")) {
		t.Error("SIZINTI: session-state OK sonrası ikinci sonuç seti maskelenmedi (desync)")
	}
	if p.ph != phaseIdle {
		t.Errorf("son phase=%d; phaseIdle bekleniyordu", p.ph)
	}
}

// M5: klasik protokol (deprecate_eof KAPALI) — kolon-def'lerden sonra ara EOF(5)
// gelir; framer onu tüketip satırları maskelemeli.
func TestClassicProtocolIntermediateEOF(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "phone" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		ph: phaseIdle,
	}
	eof5 := []byte{0xfe, 0x00, 0x00, 0x00, 0x00} // klasik EOF, tam 5 byte
	var s []byte
	s = append(s, myPkt(1, []byte{0x01})...)            // 1 kolon
	s = append(s, myPkt(2, colDef("phone"))...)         // kolon-def
	s = append(s, myPkt(3, eof5)...)                    // ARA EOF (klasik)
	s = append(s, myPkt(4, lenencStr("5551234567"))...) // satır
	s = append(s, myPkt(5, eof5)...)                    // sonlandırıcı EOF
	if err := p.Feed(s); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	if bytes.Contains(out.Bytes(), []byte("5551234567")) {
		t.Error("SIZINTI: klasik protokolde satır maskelenmedi (ara EOF desync)")
	}
	if !bytes.Contains(out.Bytes(), []byte("**********")) {
		t.Error("maskeli telefon yok")
	}
}

// PROBE: binary satırda KARIŞIK tipler (int + string PII + datetime) doğru
// gezilip yalnız string PII maskeleniyor mu, diğer tipler ve toplam uzunluk
// bozulmuyor mu? maskBinaryRow'un sayısal/tarih dallarını zorlar (%47 -> daha).
func TestProbeBinaryMixedTypes(t *testing.T) {
	var bn atomic.Bool
	bn.Store(true)

	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "tc_kimlik" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		BinaryNext: &bn,
		ph:         phaseIdle,
	}

	var stream []byte
	stream = append(stream, myPkt(1, []byte{0x03})...)                 // 3 kolon
	stream = append(stream, myPkt(2, fullColDef("id", 3))...)          // LONG (4 bayt)
	stream = append(stream, myPkt(3, fullColDef("tc_kimlik", 253))...) // VAR_STRING
	stream = append(stream, myPkt(4, fullColDef("created", 12))...)    // DATETIME (lenenc)

	// Binary satır: header 0x00 + null-bitmap(1) + değerler.
	binRow := []byte{0x00, 0x00}
	binRow = append(binRow, 0x2a, 0x00, 0x00, 0x00) // id = 42 (LONG, 4 bayt)
	binRow = append(binRow, 0x0b)                   // tc: lenenc len 11
	binRow = append(binRow, "10000000146"...)
	// created DATETIME: length 7 + [year(2) month day hour min sec]
	binRow = append(binRow, 0x07, 0xe6, 0x07, 0x01, 0x01, 0x00, 0x00, 0x00)
	stream = append(stream, myPkt(5, binRow)...)
	stream = append(stream, myPkt(6, []byte{0xfe, 0, 0, 2, 0, 0, 0})...) // EOF

	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	got := out.Bytes()

	if bytes.Contains(got, []byte("10000000146")) {
		t.Error("SIZINTI: karışık binary satırda TC maskelenmedi")
	}
	if !bytes.Contains(got, []byte("***********")) {
		t.Error("maskeli TC yok")
	}
	// id=42 (0x2a) ve datetime baytları bozulmamalı; toplam uzunluk korunmalı.
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti: %d != %d (karışık binary satır bozuldu)", len(got), len(stream))
	}
	if !bytes.Contains(got, []byte{0x2a, 0x00, 0x00, 0x00}) {
		t.Error("id (LONG) değeri bozuldu")
	}
}
