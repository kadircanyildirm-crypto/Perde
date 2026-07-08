package mongo

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

// L7: OnMask her OP_MSG için maskelenen alan sayısıyla çağrılmalı.
func TestOnMaskCounter(t *testing.T) {
	doc := bDoc(
		bStr("tc_kimlik", "10000000146"),
		bStr("email", "ahmet@example.com"),
		bStr("city", "Istanbul"),
	)
	pkt := opMsgPacket(doc)

	got := -1
	p := &Processor{Mask: testMask, OnMask: func(n int) { got = n }}
	if err := p.Feed(pkt); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	if got != 2 { // tc_kimlik + email maskelendi, city değil
		t.Errorf("OnMask sayacı %d; 2 bekleniyordu", got)
	}
}

// M8: checksumPresent (flagBits bit 0) set iken maskeleme sonrası CRC-32C yeniden
// hesaplanmalı; istemcinin doğrulaması için geçerli kalmalı.
func TestChecksumRecomputed(t *testing.T) {
	doc := bDoc(bStr("tc_kimlik", "10000000146"))
	// OP_MSG: header(16) + flagBits(4, bit0=checksumPresent) + section(kind0+doc) + CRC(4)
	body := []byte{0x01, 0, 0, 0} // flagBits: checksumPresent
	body = append(body, 0)        // section kind 0
	body = append(body, doc...)
	pkt := make([]byte, 16)
	total := 16 + len(body) + 4 // +4 CRC
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(total))
	binary.LittleEndian.PutUint32(pkt[12:16], opMsg)
	pkt = append(pkt, body...)
	pkt = append(pkt, 0, 0, 0, 0) // yer tutucu CRC (yanlış)

	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: testMask}
	if err := p.Feed(pkt); err != nil {
		t.Fatal(err)
	}
	_ = p.Flush()
	got := out.Bytes()

	if bytes.Contains(got, []byte("10000000146")) {
		t.Error("SIZINTI: checksum'lı mesajda TC maskelenmedi")
	}
	if len(got) != len(pkt) {
		t.Fatalf("uzunluk değişti: %d != %d", len(got), len(pkt))
	}
	// Son 4 byte, maskelenmiş gövdenin CRC-32C'si olmalı.
	wantCRC := crc32.Checksum(got[:len(got)-4], crc32.MakeTable(crc32.Castagnoli))
	gotCRC := binary.LittleEndian.Uint32(got[len(got)-4:])
	if gotCRC != wantCRC {
		t.Errorf("CRC yeniden hesaplanmadı: got=%08x want=%08x", gotCRC, wantCRC)
	}
}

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
