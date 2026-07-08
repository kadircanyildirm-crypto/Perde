package pgproto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildRowDescFmt: kolonların format kodunu (0=text, 1=binary) ayarlayabilen
// RowDescription kurar. Format kodu 18-byte sabit alanın SON 2 baytıdır.
func buildRowDescFmt(cols []string, format uint16) []byte {
	body := make([]byte, 2)
	binary.BigEndian.PutUint16(body, uint16(len(cols)))
	for _, c := range cols {
		body = append(body, c...)
		body = append(body, 0)
		field := make([]byte, 18)
		binary.BigEndian.PutUint16(field[16:18], format) // format kodu
		body = append(body, field...)
	}
	return frame('T', body)
}

// C4: binary-format DataRow maskelenemez -> non-strict OnFailOpen, mesaj aynen geçer.
func TestBinaryFormatSignalsFailOpen(t *testing.T) {
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, OnFailOpen: func() { fired++ }}

	stream := append(buildRowDescFmt([]string{"secret"}, 1), buildDataRow([]string{"12345"})...)
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	if fired == 0 {
		t.Error("binary DataRow OnFailOpen tetiklemeliydi (sessiz sızıntı)")
	}
	if !bytes.Equal(out.Bytes(), stream) {
		t.Error("non-strict: binary mesaj aynen geçmeliydi (bozulmadan)")
	}
}

// C4 strict: binary DataRow iletilmeden bağlantı kapatılır.
func TestBinaryFormatStrictFailClosed(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Strict: true, OnFailOpen: func() {}}
	stream := append(buildRowDescFmt([]string{"secret"}, 1), buildDataRow([]string{"12345"})...)
	err := p.Feed(stream)
	if err == nil {
		t.Error("strict: binary DataRow errFailClosed döndürmeliydi")
	}
	// RowDesc iletildi ama binary DataRow İLETİLMEMELİ.
	if bytes.Contains(out.Bytes(), []byte("12345")) {
		t.Error("strict: binary satır iletilmemeliydi")
	}
}

// C4: text formatı (varsayılan) normal maskelenmeye devam etmeli (regresyon yok).
func TestTextFormatStillMasks(t *testing.T) {
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, OnFailOpen: func() { fired++ }}
	stream := append(buildRowDescFmt([]string{"secret"}, 0), buildDataRow([]string{"hello"})...)
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	if fired != 0 {
		t.Error("text formatında fail-open olmamalı")
	}
	if bytes.Contains(out.Bytes(), []byte("hello")) {
		t.Error("text değer maskelenmeliydi")
	}
}

// C3: COPY ... TO STDOUT akışındaki CopyData maskelenemez -> OnFailOpen; strict'te kapatılır.
func TestCopyDataSignalsFailOpen(t *testing.T) {
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, OnFailOpen: func() { fired++ }}

	stream := frame('H', []byte{0, 0, 0}) // CopyOutResponse (format + kolon sayısı basit)
	stream = append(stream, frame('d', []byte("100,kadir@x.com\n"))...)
	stream = append(stream, frame('c', nil)...) // CopyDone
	if err := p.Feed(stream); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()

	if fired == 0 {
		t.Error("CopyData OnFailOpen tetiklemeliydi (toplu dışa aktarım sızıntısı)")
	}
	if !bytes.Contains(out.Bytes(), []byte("kadir@x.com")) {
		t.Error("non-strict: COPY verisi aynen geçmeliydi")
	}

	// strict: CopyData iletilmeden kapatılmalı.
	var out2 bytes.Buffer
	p2 := &Processor{Out: &out2, Mask: starMask, Strict: true, OnFailOpen: func() {}}
	s2 := frame('H', []byte{0, 0, 0})
	s2 = append(s2, frame('d', []byte("100,kadir@x.com\n"))...)
	if err := p2.Feed(s2); err == nil {
		t.Error("strict: CopyData errFailClosed döndürmeliydi")
	}
	if bytes.Contains(out2.Bytes(), []byte("kadir@x.com")) {
		t.Error("strict: COPY verisi iletilmemeliydi")
	}
}
