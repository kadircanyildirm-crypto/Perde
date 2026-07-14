package myproto

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReadLenenc(t *testing.T) {
	cases := []struct {
		in  []byte
		val uint64
		hdr int
		ok  bool
	}{
		{[]byte{0x05}, 5, 1, true},                  // 1 byte
		{[]byte{0xfc, 0x10, 0x01}, 0x0110, 3, true}, // 272
		{[]byte{0xfd, 0x01, 0x00, 0x00}, 1, 4, true},
		{[]byte{0xfb}, 0, 0, false},       // NULL işareti -> geçersiz uzunluk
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

// --- tam durum-makinesi + kısmi-paket stres testi ---

func myPkt(seq byte, payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...)
}

func lenencStr(s string) []byte { // len < 251 varsayımıyla
	return append([]byte{byte(len(s))}, s...)
}

func colDef(name string) []byte {
	var b []byte
	b = append(b, lenencStr("def")...) // catalog
	b = append(b, lenencStr("")...)    // schema
	b = append(b, lenencStr("")...)    // table
	b = append(b, lenencStr("")...)    // org_table
	b = append(b, lenencStr(name)...)  // NAME
	return b
}

// fullColDef gerçek bir MySQL kolon-tanımı paketi kurar: 6 lenenc string
// (catalog..org_name) + 0x0c sabit blok (charset, column_length, TYPE, flags,
// decimals, filler). Binary sonuç setlerinde kolon tipini çıkarmak için gerekir.
func fullColDef(name string, mysqlType byte) []byte {
	var b []byte
	b = append(b, lenencStr("def")...)    // catalog
	b = append(b, lenencStr("test")...)   // schema
	b = append(b, lenencStr("t")...)      // table
	b = append(b, lenencStr("t")...)      // org_table
	b = append(b, lenencStr(name)...)     // name
	b = append(b, lenencStr(name)...)     // org_name
	b = append(b, 0x0c)                   // sabit blok uzunluğu
	b = append(b, 0x21, 0x00)             // charset (utf8_general_ci)
	b = append(b, 0xff, 0x00, 0x00, 0x00) // column_length
	b = append(b, mysqlType)              // TYPE
	b = append(b, 0x00, 0x00)             // flags
	b = append(b, 0x00)                   // decimals
	b = append(b, 0x00, 0x00)             // filler
	return b
}

// TestFeedResultSetPartial tam bir MySQL sonuç setini (kolon sayısı → tanımlar →
// satır → EOF) 1'er byte besleyip durum makinesi + maskeleme + uzunluk korunumunu
// doğrular.
func TestFeedResultSetPartial(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "phone" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		ph: phaseIdle, // auth geçilmiş varsayılıyor
	}

	var stream []byte
	stream = append(stream, myPkt(1, []byte{0x02})...) // 2 kolon
	stream = append(stream, myPkt(2, colDef("name"))...)
	stream = append(stream, myPkt(3, colDef("phone"))...)
	row := append(lenencStr("Ali"), lenencStr("5551234567")...)
	stream = append(stream, myPkt(4, row)...)
	stream = append(stream, myPkt(5, []byte{0xfe, 0, 0, 2, 0, 0, 0})...) // EOF

	for i := 0; i < len(stream); i++ { // 1'er byte
		if err := p.Feed(stream[i : i+1]); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("5551234567")) {
		t.Error("açık telefon sızdı")
	}
	if !bytes.Contains(got, []byte("**********")) {
		t.Error("maskeli telefon yok")
	}
	if !bytes.Contains(got, []byte("Ali")) {
		t.Error("name bozuldu")
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti: %d != %d", len(got), len(stream))
	}
}

// TestBinaryResultSetMasked prepared-statement (binary) sonuç setinde string
// tipli bir PII kolonunun YERİNDE, aynı byte uzunluğunda maskelendiğini doğrular.
func TestBinaryResultSetMasked(t *testing.T) {
	var bn atomic.Bool
	bn.Store(true) // binary sonuç seti bekleniyor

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
	stream = append(stream, myPkt(1, []byte{0x01})...)                 // 1 kolon
	stream = append(stream, myPkt(2, fullColDef("tc_kimlik", 253))...) // VAR_STRING
	// Binary satır: 0x00 header + 1 byte null-bitmap + lenenc string değeri.
	binRow := []byte{0x00, 0x00, 0x0b}
	binRow = append(binRow, "10000000146"...)
	stream = append(stream, myPkt(3, binRow)...)
	stream = append(stream, myPkt(4, []byte{0xfe, 0, 0, 2, 0, 0, 0})...) // EOF

	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("10000000146")) {
		t.Error("açık TC sızdı (binary satır maskelenmedi)")
	}
	if !bytes.Contains(got, []byte("***********")) { // 11 yıldız
		t.Error("maskeli TC yok")
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti: %d != %d (aynı-uzunlukta maske bozulmuş)", len(got), len(stream))
	}
}

// TestBinaryMalformedRowFailOpen: parse edilemeyen bir binary satır (bozuk lenenc
// uzunluğu) maskelenemez; fail-open ilkesi gereği bağlantıyı bozmadan AYNEN geçer.
func TestBinaryMalformedRowFailOpen(t *testing.T) {
	var bn atomic.Bool
	bn.Store(true)

	var out bytes.Buffer
	failOpens := 0
	p := &Processor{
		Out:        &out,
		Mask:       func(col, val string) (string, bool) { return strings.Repeat("*", len(val)), true },
		BinaryNext: &bn,
		OnFailOpen: func() { failOpens++ },
		ph:         phaseIdle,
	}

	var stream []byte
	stream = append(stream, myPkt(1, []byte{0x01})...)
	stream = append(stream, myPkt(2, colDef("tc_kimlik"))...) // eksik (tipsiz) tanım -> fallback
	// Değer baytı '1' (0x31=49) lenenc uzunluk sanılır ama gövde 49 bayt değil -> parse hatası.
	binRow := []byte{0x00, 0x00, '1', '0', '0', '0', '0', '0', '0', '0', '1', '4', '6'}
	stream = append(stream, myPkt(3, binRow)...)
	stream = append(stream, myPkt(4, []byte{0xfe, 0, 0, 2, 0, 0, 0})...)

	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	if !bytes.Equal(out.Bytes(), stream) {
		t.Error("parse edilemeyen binary satır bozuldu; aynen geçmeliydi (fail-open)")
	}
	if failOpens == 0 {
		t.Error("fail-open sinyali verilmedi")
	}
}

func TestScanCommands(t *testing.T) {
	var bn, pn, fn, ra atomic.Bool
	scanCommands(myPkt(0, []byte{0x17, 1, 2, 3}), 0, &bn, &pn, &fn, &ra) // COM_STMT_EXECUTE
	if !bn.Load() {
		t.Error("COM_STMT_EXECUTE binary'yi işaretlemeliydi")
	}
	scanCommands(myPkt(0, append([]byte{0x03}, []byte("SELECT 1")...)), 0, &bn, &pn, &fn, &ra) // COM_QUERY
	if bn.Load() {
		t.Error("COM_QUERY text'e dönmeliydi")
	}
	// H3: COM_STMT_PREPARE (0x16) prepareNext'i işaretlemeli.
	scanCommands(myPkt(0, []byte{0x16, 'S', 'E', 'L'}), 0, &bn, &pn, &fn, &ra)
	if !pn.Load() {
		t.Error("COM_STMT_PREPARE prepareNext'i işaretlemeliydi")
	}
	// D-1: COM_STMT_FETCH (0x1c) fetchNext'i işaretlemeli.
	scanCommands(myPkt(0, []byte{0x1c, 1, 2, 3, 4}), 0, &bn, &pn, &fn, &ra)
	if !fn.Load() {
		t.Error("COM_STMT_FETCH fetchNext'i işaretlemeliydi")
	}
	// D-2: COM_CHANGE_USER (0x11) reAuthNext'i işaretlemeli.
	scanCommands(myPkt(0, []byte{0x11, 'u', 's', 'r'}), 0, &bn, &pn, &fn, &ra)
	if !ra.Load() {
		t.Error("COM_CHANGE_USER reAuthNext'i işaretlemeliydi")
	}
}

// D-4: büyük komut paketi (>32K) TAM biriktirilmemeli — komut işlenir, gövde skip
// ile atlanır. Bellek DoS önleme.
func TestScanCommandsSkipsLargeBody(t *testing.T) {
	var bn, pn, fn, ra atomic.Bool
	// 100KB'lık bir COM_QUERY (LOAD DATA/INSERT benzeri). plen = 1 + 100000.
	big := make([]byte, 1+100000)
	big[0] = 0x03 // COM_QUERY
	pkt := myPkt(0, big)

	// İlk 5KB'ı besle (komut byte'ı içerir ama paket tam değil).
	rest, skip := scanCommands(pkt[:5000], 0, &bn, &pn, &fn, &ra)
	if len(rest) != 0 {
		t.Errorf("büyük paket biriktirildi (%d byte) — skip kullanılmalıydı", len(rest))
	}
	if skip <= 0 {
		t.Error("kalan gövde için skip>0 olmalıydı")
	}
	// Kalan byte'ları besle; skip tükendiğinde temiz dönmeli.
	rest2, skip2 := scanCommands(pkt[5000:], skip, &bn, &pn, &fn, &ra)
	if len(rest2) != 0 || skip2 != 0 {
		t.Errorf("skip sonrası temiz olmalıydı (rest=%d, skip=%d)", len(rest2), skip2)
	}
}

// D-2: COM_CHANGE_USER sonrası yeniden-auth paketleri (auth-switch 0xFE, AuthMoreData
// 0x01) sonuç seti sanılıp durum makinesi kaymamalı; sonraki gerçek sorgu maskelenmeli.
func TestChangeUserResync(t *testing.T) {
	var out bytes.Buffer
	var ra atomic.Bool
	ra.Store(true) // COM_CHANGE_USER gönderildi
	p := &Processor{
		Out: &out,
		Mask: func(col, val string) (string, bool) {
			if col == "tc_kimlik" {
				return strings.Repeat("*", len(val)), true
			}
			return val, false
		},
		ReAuthNext: &ra,
		ph:         phaseIdle,
	}

	// Yeniden-auth yanıtları: auth-switch (0xFE) + AuthMoreData (0x01) + OK (0x00).
	_ = p.Feed(myPkt(1, []byte{0xfe, 'm', 'y', 's', 'q', 'l', '_', 'n', 'a', 't', 'i', 'v', 'e', 0}))
	_ = p.Feed(myPkt(2, []byte{0x01, 0xaa, 0xbb}))    // AuthMoreData — sonuç seti SANILMAMALI
	_ = p.Feed(myPkt(3, []byte{0x00, 0, 0, 2, 0, 0})) // OK -> phaseIdle

	// Şimdi gerçek bir sorgu: kolon sayısı + tanım + satır + EOF.
	out.Reset()
	var stream []byte
	stream = append(stream, myPkt(1, []byte{0x01})...) // 1 kolon
	stream = append(stream, myPkt(2, colDef("tc_kimlik"))...)
	stream = append(stream, myPkt(3, lenencStr("10000000146"))...)
	stream = append(stream, myPkt(4, []byte{0xfe, 0, 0, 2, 0, 0, 0})...)
	_ = p.Feed(stream)
	_ = p.Flush()

	if bytes.Contains(out.Bytes(), []byte("10000000146")) {
		t.Error("D-2: COM_CHANGE_USER sonrası desync — sonraki sorgunun TC'si maskelenmedi (sızıntı)")
	}
	if !bytes.Contains(out.Bytes(), []byte("***********")) {
		t.Error("D-2: yeniden-auth sonrası maskeleme çalışmalıydı")
	}
}

// D-1: cursor FETCH yanıtı (kolon-sayısı öneksiz binary satırlar) SESSİZ geçmemeli;
// her satır fail-open sinyali vermeli, EOF batch'i bitirmeli.
func TestCursorFetchSignalsFailOpen(t *testing.T) {
	var out bytes.Buffer
	failOpens := 0
	var fn atomic.Bool
	fn.Store(true) // COM_STMT_FETCH gönderildi
	p := &Processor{
		Out:        &out,
		ph:         phaseIdle,
		FetchNext:  &fn,
		Mask:       func(c, v string) (string, bool) { return v, false },
		OnFailOpen: func() { failOpens++ },
	}
	// İki binary satır (0x00 başlık) + sonlandırıcı EOF.
	_ = p.Feed(myPkt(1, []byte{0x00, 0x01, 0x05, '1', '0', '0', '0', '0'}))
	_ = p.Feed(myPkt(2, []byte{0x00, 0x02, 0x05, '2', '0', '0', '0', '0'}))
	_ = p.Feed(myPkt(3, []byte{0xfe, 0, 0, 0, 0})) // EOF (5 byte)
	_ = p.Flush()

	if failOpens < 2 {
		t.Errorf("cursor satırları fail-open sinyali vermeliydi (sessiz sızıntı), aldı: %d", failOpens)
	}
	if fn.Load() {
		t.Error("EOF cursor batch'ini bitirmeliydi (fetchNext=false)")
	}
	// Satırlar aynen geçmeli (fail-open: bağlantı bozulmaz).
	if !bytes.Contains(out.Bytes(), []byte("10000")) {
		t.Error("cursor satırları aynen iletilmeliydi")
	}
}

// D-1 strict: cursor satırı iletilmeden bağlantı kapatılmalı.
func TestCursorFetchStrictFailClosed(t *testing.T) {
	var out bytes.Buffer
	var fn atomic.Bool
	fn.Store(true)
	p := &Processor{
		Out:        &out,
		ph:         phaseIdle,
		FetchNext:  &fn,
		Strict:     true,
		Mask:       func(c, v string) (string, bool) { return v, false },
		OnFailOpen: func() {},
	}
	err := p.Feed(myPkt(1, []byte{0x00, 0x01, 0x05, 's', 'e', 'c', 'r', 't'}))
	if err == nil {
		t.Error("strict: cursor satırı errFailClosed döndürmeliydi")
	}
	if bytes.Contains(out.Bytes(), []byte("secrt")) {
		t.Error("strict: cursor satırı iletilmemeliydi")
	}
}

// FuzzFeed rastgele/bozuk MySQL paketlerinde parser'ın PANİK atmadığını doğrular (G-16).
func FuzzFeed(f *testing.F) {
	f.Add(myPkt(1, []byte{0x02}))
	f.Add(myPkt(3, append(lenencStr("Ali"), lenencStr("5551234567")...)))
	f.Add([]byte{0xff, 0xff, 0xff, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		p := &Processor{
			Out:  &out,
			ph:   phaseRows,
			cols: []string{"a", "b"},
			Mask: func(c, v string) (string, bool) { return v, false },
		}
		_ = p.Feed(data) // panik atmamalı
		_ = p.Flush()
	})
}
