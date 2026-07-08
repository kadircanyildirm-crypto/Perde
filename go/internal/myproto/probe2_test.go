package myproto

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
)

// H4: greeting'den CLIENT_COMPRESS (0x20) ve CLIENT_ZSTD (1<<26) bitleri
// temizlenmeli; paket uzunluğu değişmemeli.
func TestStripCompression(t *testing.T) {
	body := []byte{0x0a}
	body = append(body, "8.0.30"...)
	body = append(body, 0)                             // server_version null
	body = append(body, 1, 2, 3, 4)                    // connid
	body = append(body, 5, 6, 7, 8, 9, 10, 11, 12)     // auth-data-1
	body = append(body, 0)                             // filler
	body = append(body, 0x20, 0x00)                    // düşük caps: COMPRESS set
	body = append(body, 0x21)                          // charset
	body = append(body, 0x02, 0x00)                    // status
	body = append(body, 0x00, 0x04)                    // üst caps: ZSTD set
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
	stream = append(stream, myPkt(1, []byte{0x03})...) // 3 kolon
	stream = append(stream, myPkt(2, fullColDef("id", 3))...)        // LONG (4 bayt)
	stream = append(stream, myPkt(3, fullColDef("tc_kimlik", 253))...) // VAR_STRING
	stream = append(stream, myPkt(4, fullColDef("created", 12))...)  // DATETIME (lenenc)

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
