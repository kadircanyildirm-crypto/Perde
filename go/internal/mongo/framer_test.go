package mongo

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
)

// --- sentetik BSON kurucular ---

func le32(n int) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(n))
	return b
}

func bStr(key, val string) []byte {
	b := []byte{0x02}
	b = append(b, key...)
	b = append(b, 0)
	b = append(b, le32(len(val)+1)...) // uzunluk (null dahil)
	b = append(b, val...)
	b = append(b, 0)
	return b
}

func bDoc(elems ...[]byte) []byte {
	var body []byte
	for _, e := range elems {
		body = append(body, e...)
	}
	body = append(body, 0) // sonlandırıcı
	return append(le32(len(body)+4), body...)
}

func bSub(key string, doc []byte) []byte { // embedded document
	b := []byte{0x03}
	b = append(b, key...)
	b = append(b, 0)
	return append(b, doc...)
}

func bArr(key string, docs ...[]byte) []byte { // array = keys "0","1",...
	elems := make([][]byte, len(docs))
	for i, d := range docs {
		elems[i] = bSub(strconv.Itoa(i), d)
	}
	b := []byte{0x04}
	b = append(b, key...)
	b = append(b, 0)
	return append(b, bDoc(elems...)...)
}

func opMsgPacket(doc []byte) []byte {
	body := []byte{0, 0, 0, 0} // flagBits
	body = append(body, 0)     // section kind 0
	body = append(body, doc...)
	pkt := make([]byte, 16)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(16+len(body))) // msgLen
	binary.LittleEndian.PutUint32(pkt[12:16], opMsg)              // opCode
	return append(pkt, body...)
}

func testMask(field, val string) (string, bool) {
	if field == "tc_kimlik" || field == "email" {
		return strings.Repeat("*", len(val)), true
	}
	return val, false
}

// find yanıtını taklit eden iç içe doküman:
// { cursor: { firstBatch: [ {tc_kimlik, email, city} ] }, ok: ... }
func findReply() []byte {
	inner := bDoc(
		bStr("tc_kimlik", "10000000146"),
		bStr("email", "ahmet@example.com"),
		bStr("city", "Istanbul"),
	)
	cursor := bDoc(bArr("firstBatch", inner))
	return bDoc(bSub("cursor", cursor))
}

// --- testler ---

func TestMaskDocNested(t *testing.T) {
	p := &Processor{Mask: testMask}
	doc := findReply()
	p.maskDoc(doc)

	if bytes.Contains(doc, []byte("10000000146")) {
		t.Error("TC sızdı (iç içe doküman maskelenmedi)")
	}
	if bytes.Contains(doc, []byte("ahmet@example.com")) {
		t.Error("e-posta sızdı")
	}
	if !bytes.Contains(doc, []byte("Istanbul")) {
		t.Error("hassas olmayan alan (city) bozuldu")
	}
	if !bytes.Contains(doc, []byte("***********")) { // 11 yıldız (TC)
		t.Error("maskeli değer yok")
	}
}

func TestFeedOpMsgByteByByte(t *testing.T) {
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: testMask}

	pkt := opMsgPacket(findReply())
	for i := 0; i < len(pkt); i++ { // 1'er byte (kısmi paket)
		if err := p.Feed(pkt[i : i+1]); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.Flush()

	got := out.Bytes()
	if bytes.Contains(got, []byte("10000000146")) || bytes.Contains(got, []byte("ahmet@example.com")) {
		t.Error("açık PII sızdı (OP_MSG)")
	}
	if !bytes.Contains(got, []byte("Istanbul")) {
		t.Error("city bozuldu")
	}
	if len(got) != len(pkt) {
		t.Errorf("uzunluk değişti: %d != %d (aynı-uzunlukta maske bozulmuş)", len(got), len(pkt))
	}
}

// FuzzFeed rastgele/bozuk BSON/OP_MSG girdilerinde parser'ın PANİK atmadığını
// doğrular (G-16). Çalıştırma: go test ./internal/mongo/ -fuzz=FuzzFeed -fuzztime=30s
func FuzzFeed(f *testing.F) {
	f.Add(opMsgPacket(findReply()))
	f.Add([]byte{16, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		p := &Processor{Out: &out, Mask: testMask}
		_ = p.Feed(data) // panik atmamalı
		_ = p.Flush()
	})
}
