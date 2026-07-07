package myproto

import (
	"bytes"
	"strings"
	"testing"
)

func TestReadLenenc(t *testing.T) {
	cases := []struct {
		in  []byte
		val uint64
		hdr int
		ok  bool
	}{
		{[]byte{0x05}, 5, 1, true},               // 1 byte
		{[]byte{0xfc, 0x10, 0x01}, 0x0110, 3, true}, // 272
		{[]byte{0xfd, 0x01, 0x00, 0x00}, 1, 4, true},
		{[]byte{0xfb}, 0, 0, false}, // NULL işareti -> geçersiz uzunluk
		{[]byte{0xfc, 0x01}, 0, 0, false}, // yetersiz byte
		{[]byte{}, 0, 0, false},
	}
	for _, c := range cases {
		v, h, ok := readLenenc(c.in)
		if ok != c.ok || (ok && (v != c.val || h != c.hdr)) {
			t.Errorf("readLenenc(%v) = (%d,%d,%v); (%d,%d,%v) bekleniyordu",
				c.in, v, h, ok, c.val, c.hdr, c.ok)
		}
	}
}

func TestParseColumnName(t *testing.T) {
	// catalog "def", schema "", table "", org_table "", name "email"
	body := []byte{0x03, 'd', 'e', 'f', 0x00, 0x00, 0x00, 0x05, 'e', 'm', 'a', 'i', 'l'}
	name, ok := parseColumnName(body)
	if !ok || name != "email" {
		t.Errorf("parseColumnName = %q,%v; \"email\",true bekleniyordu", name, ok)
	}
}

// TestMaskRow text-protocol bir satırdaki length-encoded değerlerin YERİNDE ve
// aynı uzunlukta maskelendiğini, hassas olmayan kolonun korunduğunu doğrular.
func TestMaskRow(t *testing.T) {
	p := &Processor{
		Out: &bytes.Buffer{},
		Mask: func(col, val string) (string, bool) {
			if col == "phone" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		cols: []string{"name", "phone"},
	}
	// name "Ali" (03 'A' 'l' 'i')  +  phone "5551234567" (0a + 10 byte)
	body := []byte{0x03, 'A', 'l', 'i', 0x0a, '5', '5', '5', '1', '2', '3', '4', '5', '6', '7'}
	p.maskRow(body)

	if got := string(body[5:15]); got != "**********" {
		t.Errorf("phone maskelenmedi: %q", got)
	}
	if got := string(body[1:4]); got != "Ali" {
		t.Errorf("name değişmemeliydi: %q", got)
	}
}

// TestNullValue NULL (0xFB) değerin doğru atlandığını doğrular.
func TestMaskRowWithNull(t *testing.T) {
	p := &Processor{
		Out:  &bytes.Buffer{},
		Mask: func(col, val string) (string, bool) { return val, false },
		cols: []string{"a", "b"},
	}
	// a = NULL (0xfb), b = "x" (01 'x')
	body := []byte{0xfb, 0x01, 'x'}
	p.maskRow(body) // panik/hata olmamalı
	if string(body[2:3]) != "x" {
		t.Errorf("değer bozuldu: %q", body[2:3])
	}
}
