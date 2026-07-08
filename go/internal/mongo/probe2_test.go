package mongo

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// opNonMsg: OP_MSG DIŞI bir mesaj kurar (varsayılan OP_COMPRESSED=2012).
// Gövde maskelenemez; framer fail-open sinyali vermeli, strict'te kapatmalı.
func opNonMsg(opcode int32, body []byte) []byte {
	pkt := make([]byte, 16)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(16+len(body)))
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(opcode))
	return append(pkt, body...)
}

// C2/H5: sıkıştırılmış (OP_COMPRESSED) veya legacy (OP_REPLY) mesaj maskelenemez.
// Non-strict: OnFailOpen tetiklenir + mesaj aynen geçer (gözlemlenebilir baypas).
func TestNonOpMsgSignalsFailOpen(t *testing.T) {
	for _, oc := range []int32{2012, 1} { // OP_COMPRESSED, OP_REPLY
		var out bytes.Buffer
		fired := false
		p := &Processor{Out: &out, Mask: testMask, OnFailOpen: func() { fired = true }}
		pkt := opNonMsg(oc, bytes.Repeat([]byte{0xaa}, 12))
		if err := p.Feed(pkt); err != nil {
			t.Fatalf("opcode %d: beklenmedik hata: %v", oc, err)
		}
		_ = p.Flush()
		if !fired {
			t.Errorf("opcode %d: OnFailOpen tetiklenmedi (baypas sessiz)", oc)
		}
		if !bytes.Equal(out.Bytes(), pkt) {
			t.Errorf("opcode %d: non-strict mesaj aynen geçmeliydi", oc)
		}
	}
}

// Strict mod: maskelenemeyen mesaj İLETİLMEDEN bağlantı kapatılır (baypas engellenir).
func TestNonOpMsgStrictFailClosed(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: testMask, Strict: true, OnFailOpen: func() {}}
	pkt := opNonMsg(2012, bytes.Repeat([]byte{0xaa}, 12))
	err := p.Feed(pkt)
	if err == nil {
		t.Error("strict modda OP_COMPRESSED hata döndürmeliydi (fail-closed)")
	}
	if out.Len() != 0 {
		t.Error("strict modda maskelenemeyen mesaj İLETİLMEMELİYDİ")
	}
}

// opMsgKind1: OP_MSG'i section kind 1 (doküman dizisi) ile kurar — newer
// MongoDB sürücülerinin toplu cursor sonuçlarında kullandığı yol. maskDocSeq
// bu paketle test edilir (aksi halde %0 coverage).
func opMsgKind1(id string, docs ...[]byte) []byte {
	var seq []byte
	for _, d := range docs {
		seq = append(seq, d...)
	}
	payload := append([]byte(id), 0) // cstring identifier
	payload = append(payload, seq...)
	size := 4 + len(payload)
	section := []byte{0x01}
	section = append(section, le32(size)...)
	section = append(section, payload...)

	body := []byte{0, 0, 0, 0} // flagBits
	body = append(body, section...)
	pkt := make([]byte, 16)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(16+len(body)))
	binary.LittleEndian.PutUint32(pkt[12:16], opMsg)
	return append(pkt, body...)
}

// PROBE: kind-1 doküman dizisindeki PII maskeleniyor mu?
func TestProbeKind1DocSeq(t *testing.T) {
	d1 := bDoc(bStr("tc_kimlik", "10000000146"), bStr("city", "Istanbul"))
	d2 := bDoc(bStr("email", "ahmet@example.com"))
	pkt := opMsgKind1("documents", d1, d2)

	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: testMask}
	if err := p.Feed(pkt); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	got := out.Bytes()

	if bytes.Contains(got, []byte("10000000146")) {
		t.Error("SIZINTI: kind-1 doküman dizisinde TC maskelenmedi")
	}
	if bytes.Contains(got, []byte("ahmet@example.com")) {
		t.Error("SIZINTI: kind-1 ikinci dokümanda e-posta maskelenmedi")
	}
	if !bytes.Contains(got, []byte("Istanbul")) {
		t.Error("hassas olmayan alan bozuldu")
	}
	if len(got) != len(pkt) {
		t.Errorf("uzunluk değişti: %d != %d", len(got), len(pkt))
	}
}
