// Package mongo — MongoDB wire protocol (OP_MSG) adaptörü: PoC.
//
// Genişletilebilirlik kanıtı: MongoDB SQL DEĞİLDİR; sonuçlar binary BSON
// dokümanlarıdır (çoğu zaman iç içe: cursor.firstBatch[...]). Buna rağmen aynı
// DB-agnostic PII motoru ve aynı `Feed/Flush` arayüzü kullanılır. Adaptör, yanıt
// dokümanlarını özyinelemeli (recursive) gezip anahtarı bir PII kolonuyla eşleşen
// string alanları YERİNDE (aynı byte uzunluğunda) maskeler.
//
// Not: Bu bir PoC'dir; birim testleriyle doğrulanmıştır. Canlı MongoDB
// entegrasyonu aynı arayüzle düz bir eklentidir.
//
// OP_MSG paketi:
//   | msgLen(4,LE) | requestID(4) | responseTo(4) | opCode(4,LE=2013) |
//   | flagBits(4) | section(kind 1 byte + gövde)... |
package mongo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// maxMsgLen tek bir OP_MSG için üst sınır (G-06: bellek DoS önleme).
const maxMsgLen = 16 << 20

var errMsgTooLarge = errors.New("mongo: mesaj boyutu sınırı aşıldı")

const opMsg = 2013

// MaskFunc verilen alan adı + değer için maskeli değeri döndürür (aynı uzunluk).
type MaskFunc func(field, value string) (string, bool)

type Processor struct {
	buf  []byte
	Out  io.Writer
	Mask MaskFunc

	// G-02: strict mod + fail-open gözlem.
	Strict     bool
	OnFailOpen func()
}

var errFailClosed = errors.New("mongo: strict mod — parse edilemedi, bağlantı kapatıldı")

func (p *Processor) Feed(chunk []byte) error {
	p.buf = append(p.buf, chunk...)
	for {
		if len(p.buf) < 16 { // mesaj başlığı
			return nil
		}
		msgLen := int(binary.LittleEndian.Uint32(p.buf[0:4]))
		if msgLen < 16 { // anlamsız kısa -> fail-open (veya strict'te kapat)
			if p.OnFailOpen != nil {
				p.OnFailOpen()
			}
			if p.Strict {
				return errFailClosed
			}
			err := p.write(p.buf)
			p.buf = nil
			return err
		}
		if msgLen > maxMsgLen { // G-06: aşırı büyük -> bağlantıyı kapat
			return errMsgTooLarge
		}
		if len(p.buf) < msgLen {
			return nil // kısmi mesaj
		}
		msg := p.buf[:msgLen]
		p.process(msg)
		if err := p.write(msg); err != nil {
			return err
		}
		p.buf = p.buf[msgLen:]
	}
}

func (p *Processor) Flush() error {
	if len(p.buf) == 0 {
		return nil
	}
	err := p.write(p.buf)
	p.buf = nil
	return err
}

func (p *Processor) write(b []byte) error {
	if p.Out == nil || len(b) == 0 {
		return nil
	}
	_, err := p.Out.Write(b)
	return err
}

func (p *Processor) process(msg []byte) {
	if len(msg) < 20 {
		return
	}
	if int32(binary.LittleEndian.Uint32(msg[12:16])) != opMsg {
		return // sadece OP_MSG'i işliyoruz
	}
	off := 20 // header(16) + flagBits(4)
	for off < len(msg) {
		kind := msg[off]
		off++
		switch kind {
		case 0: // tek BSON doküman
			if off+4 > len(msg) {
				return
			}
			dlen := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if dlen < 5 || off+dlen > len(msg) {
				return
			}
			p.maskDoc(msg[off : off+dlen])
			off += dlen
		case 1: // doküman dizisi: size(4) + cstring id + docs...
			if off+4 > len(msg) {
				return
			}
			size := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if size < 5 || off+size > len(msg) {
				return
			}
			inner := msg[off+4 : off+size]
			if z := bytes.IndexByte(inner, 0); z >= 0 {
				p.maskDocSeq(inner[z+1:])
			}
			off += size
		default:
			return // bilinmeyen bölüm -> güvenli dur
		}
	}
}

// maskDocSeq ardışık BSON dokümanlarını gezer.
func (p *Processor) maskDocSeq(b []byte) {
	off := 0
	for off+4 <= len(b) {
		dlen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		if dlen < 5 || off+dlen > len(b) {
			return
		}
		p.maskDoc(b[off : off+dlen])
		off += dlen
	}
}

// maskDoc bir BSON dokümanını özyinelemeli gezer; anahtarı PII kolonuyla eşleşen
// string alanları YERİNDE maskeler. Diğer tipler atlanır (fail-open).
func (p *Processor) maskDoc(doc []byte) {
	if len(doc) < 5 {
		return
	}
	off := 4 // doküman uzunluğunu atla
	for off < len(doc) {
		t := doc[off]
		off++
		if t == 0x00 { // doküman sonlandırıcı
			return
		}
		z := bytes.IndexByte(doc[off:], 0) // anahtar (cstring)
		if z < 0 {
			return
		}
		key := string(doc[off : off+z])
		off += z + 1

		switch t {
		case 0x02: // string: len(4) + bytes + null
			if off+4 > len(doc) {
				return
			}
			slen := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			vs := off + 4
			if slen < 1 || vs+slen > len(doc) {
				return
			}
			val := doc[vs : vs+slen-1] // sondaki null hariç
			if p.Mask != nil {
				if masked, ok := p.Mask(key, string(val)); ok && len(masked) == len(val) {
					copy(val, masked) // yerinde, aynı uzunluk
				}
			}
			off = vs + slen
		case 0x03, 0x04: // embedded document / array -> özyinele
			if off+4 > len(doc) {
				return
			}
			sub := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			if sub < 5 || off+sub > len(doc) {
				return
			}
			p.maskDoc(doc[off : off+sub])
			off += sub
		case 0x01, 0x09, 0x11, 0x12: // double, datetime, timestamp, int64
			off += 8
		case 0x10: // int32
			off += 4
		case 0x08: // bool
			off++
		case 0x07: // ObjectId
			off += 12
		case 0x0A, 0xFF, 0x7F: // null, minKey, maxKey
			// 0 byte
		case 0x05: // binary: len(4) + subtype(1) + bytes
			if off+4 > len(doc) {
				return
			}
			blen := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			off += 4 + 1 + blen
		default:
			return // bilinmeyen tip -> güvenli dur
		}
		if off > len(doc) {
			return
		}
	}
}
