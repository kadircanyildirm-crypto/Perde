package pgproto

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// --- yardımcılar: sentetik PostgreSQL mesajları ---

func frame(typ byte, body []byte) []byte {
	msg := make([]byte, 5+len(body))
	msg[0] = typ
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body))) // uzunluk kendini içerir
	copy(msg[5:], body)
	return msg
}

func buildRowDesc(cols []string) []byte {
	body := make([]byte, 2)
	binary.BigEndian.PutUint16(body, uint16(len(cols)))
	for _, c := range cols {
		body = append(body, c...)
		body = append(body, 0)                   // null-terminated ad
		body = append(body, make([]byte, 18)...) // sabit 18 byte alan
	}
	return frame('T', body)
}

func buildDataRow(vals []string) []byte {
	body := make([]byte, 2)
	binary.BigEndian.PutUint16(body, uint16(len(vals)))
	for _, v := range vals {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(v)))
		body = append(body, l[:]...)
		body = append(body, v...)
	}
	return frame('D', body)
}

func starMask(col, val string) (string, bool) {
	if col == "secret" {
		return strings.Repeat("*", len(val)), true
	}
	return val, false
}

// --- testler ---

func TestFeedMasksResultSet(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask}

	stream := append(buildRowDesc([]string{"secret"}), buildDataRow([]string{"hello"})...)
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("hello")) {
		t.Error("açık değer sızdı")
	}
	if !bytes.Contains(got, []byte("*****")) {
		t.Error("maskeli değer yok")
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti: %d != %d (aynı-uzunlukta maske bozulmuş)", len(got), len(stream))
	}
}

// TestFeedPartial mesajları küçük parçalar halinde besleyip TCP segmentasyonu
// altında tamponlamanın doğru çalıştığını doğrular.
func TestFeedPartial(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask}

	stream := append(buildRowDesc([]string{"secret"}), buildDataRow([]string{"hello"})...)
	for i := 0; i < len(stream); i += 3 { // 3'er byte besle
		end := i + 3
		if end > len(stream) {
			end = len(stream)
		}
		if err := p.Feed(stream[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("hello")) {
		t.Error("açık değer sızdı (kısmi besleme)")
	}
	if !bytes.Contains(got, []byte("*****")) {
		t.Error("maskeli değer yok (kısmi besleme)")
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti (kısmi): %d != %d", len(got), len(stream))
	}
}

// TestNonSensitivePassthrough hassas olmayan kolonun aynen geçtiğini doğrular.
func TestNonSensitivePassthrough(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask}

	stream := append(buildRowDesc([]string{"city"}), buildDataRow([]string{"Istanbul"})...)
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	if !bytes.Equal(out.Bytes(), stream) {
		t.Error("hassas olmayan veri değişti; aynen geçmeliydi")
	}
}

// TestFeedByteByByte en uç kısmi-paket senaryosu: mesajları 1'er byte besler.
func TestFeedByteByByte(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask}

	stream := append(buildRowDesc([]string{"secret"}), buildDataRow([]string{"hello"})...)
	for i := 0; i < len(stream); i++ {
		if err := p.Feed(stream[i : i+1]); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("hello")) {
		t.Error("açık değer sızdı (byte-byte)")
	}
	if !bytes.Contains(got, []byte("*****")) {
		t.Error("maskeli değer yok (byte-byte)")
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti (byte-byte): %d != %d", len(got), len(stream))
	}
}

// TestFeedManyRows çok satırlı bir sonuç setini değişen boyutlu parçalarla besleyip
// tampon büyümesi ve tekrar eden maskelemeyi doğrular (stres/backpressure).
func TestFeedManyRows(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask}

	stream := buildRowDesc([]string{"secret"})
	const rows = 200
	for i := 0; i < rows; i++ {
		stream = append(stream, buildDataRow([]string{"hello"})...)
	}
	// Değişken parça boyutlarıyla besle (1,2,3,...,17,1,2,... döngüsü).
	for i := 0; i < len(stream); {
		size := (i % 17) + 1
		end := i + size
		if end > len(stream) {
			end = len(stream)
		}
		if err := p.Feed(stream[i:end]); err != nil {
			t.Fatal(err)
		}
		i = end
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("hello")) {
		t.Error("açık değer sızdı (çok satır)")
	}
	if n := bytes.Count(got, []byte("*****")); n != rows {
		t.Errorf("maskeli satır sayısı = %d; %d bekleniyordu", n, rows)
	}
	if len(got) != len(stream) {
		t.Errorf("uzunluk değişti (çok satır): %d != %d", len(got), len(stream))
	}
}

// TestStrictFailClosed G-02: strict modda parse edilemeyen mesaj bağlantıyı
// kapatır (hata döner) ve fail-open olayını sayar.
func TestStrictFailClosed(t *testing.T) {
	var out bytes.Buffer
	failCount := 0
	p := &Processor{Out: &out, Strict: true, OnFailOpen: func() { failCount++ }}

	bad := []byte{'X', 0, 0, 0, 3} // uzunluk 3 (<4) -> anlamsız
	if err := p.Feed(bad); err == nil {
		t.Error("strict modda hata (fail-closed) bekleniyordu")
	}
	if failCount != 1 {
		t.Errorf("OnFailOpen çağrı sayısı = %d; 1 bekleniyordu", failCount)
	}

	// Strict olmayan modda aynı girdi fail-open (hata yok, aynen iletilir).
	var out2 bytes.Buffer
	p2 := &Processor{Out: &out2}
	if err := p2.Feed(bad); err != nil {
		t.Errorf("strict olmayan modda hata olmamalıydı: %v", err)
	}
}

// FuzzFeed rastgele/bozuk girdilerde parser'ın PANİK atmadığını doğrular (G-16).
// Çalıştırma: go test ./internal/pgproto/ -fuzz=FuzzFeed -fuzztime=30s
func FuzzFeed(f *testing.F) {
	f.Add(append(buildRowDesc([]string{"secret"}), buildDataRow([]string{"hello"})...))
	f.Add([]byte{'T', 0, 0, 0, 6, 0, 0})
	f.Add([]byte{'D', 0, 0, 0, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		p := &Processor{Out: &out, Mask: starMask}
		_ = p.Feed(data) // panik atmamalı
		_ = p.Flush()
	})
}

// FuzzScanFrontend M1 istemci→DB izleyicisini fuzz'lar. Bu YÖN SALDIRGAN
// KONTROLÜNDEDİR (client'tan gelir); onBind'daki offset/çarpım aritmetiği ve
// cstr taramaları hiçbir girdide panik atmamalı, sonsuz döngüye girmemeli.
func FuzzScanFrontend(f *testing.F) {
	// Tohum: geçerli Parse/Bind/Describe/Execute dizileri + patolojik uzunluklar.
	f.Add([]byte{'P', 0, 0, 0, 8, 's', 0, 'q', 0}) // eksik gövde
	f.Add([]byte{'B', 0, 0, 0, 6, 'p', 0})         // eksik Bind
	f.Add([]byte{'D', 0, 0, 0, 6, 'S', 'x', 0})
	f.Add([]byte{'E', 0, 0, 0, 9, 'p', 0, 0, 0, 0})
	f.Add([]byte{'B', 0xff, 0xff, 0xff, 0xff}) // dev uzunluk
	f.Fuzz(func(t *testing.T, data []byte) {
		e := NewExtState()
		consumed := e.scanFrontend(data) // panik/sonsuz döngü atmamalı
		if consumed < 0 || consumed > len(data) {
			t.Fatalf("scanFrontend geçersiz tüketim döndürdü: %d (len=%d)", consumed, len(data))
		}
		// Çözümleyiciler de panik atmamalı.
		_ = e.RowContext()
		e.NoteReadyForQuery()
	})
}

// FuzzFeedWithExt M1 izleme AÇIKKEN backend akışını fuzz'lar — handleDataRow'un
// Ext yolu (RowContext + kolon-bazında format) da panik-güvenli olmalı.
func FuzzFeedWithExt(f *testing.F) {
	f.Add(append(buildRowDesc([]string{"secret"}), buildDataRow([]string{"hello"})...))
	f.Add([]byte{'D', 0, 0, 0, 8, 0, 1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		ext := NewExtState()
		// İzleyiciye de aynı byte'ları besle (gerçekçi: iki yön de bozuk olabilir).
		_ = ext.scanFrontend(data)
		p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnDegraded: func() {}, OnFailOpen: func() {}}
		_ = p.Feed(data)
		_ = p.Flush()
	})
}
