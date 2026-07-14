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
//
//	| msgLen(4,LE) | requestID(4) | responseTo(4) | opCode(4,LE=2013) |
//	| flagBits(4) | section(kind 1 byte + gövde)... |
package mongo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
)

// castagnoli, OP_MSG checksum'ı (CRC-32C) için tablo (M8).
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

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

	// OnMask her OP_MSG mesajı için maskelenen alan sayısıyla çağrılır (L7:
	// Mongo gözlemlenebilirliği — aksi halde satır sayaçları hep 0 kalırdı).
	OnMask func(masked int)
	masked int // mevcut mesajda maskelenen alan sayısı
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
		// C2/H5: OP_MSG dışı mesajlar (OP_COMPRESSED=2012 sıkıştırma, OP_REPLY=1
		// legacy) maskelenemez. Eskiden sessizce iletiliyordu -> istemci
		// compressors=snappy ile maskelemeyi tümüyle baypas edebiliyordu. Artık
		// fail-open sinyali verilir (gözlemlenebilirlik) ve strict'te kapatılır.
		p.masked = 0
		if !p.process(msg) {
			if p.OnFailOpen != nil {
				p.OnFailOpen()
			}
			if p.Strict {
				return errFailClosed // iletmeden kapat (baypası engelle)
			}
		} else if p.OnMask != nil {
			p.OnMask(p.masked) // L7: bu mesaj için maskeleme sayacı
		}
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

// process bir mesajı işler; OP_MSG tanınıp gezildiyse true, tanınmayan opcode
// (OP_COMPRESSED/OP_REPLY/OP_QUERY — maskelenemez) durumunda false döner.
func (p *Processor) process(msg []byte) bool {
	if len(msg) < 16 {
		return false // başlık yok — tanınmadı
	}
	if int32(binary.LittleEndian.Uint32(msg[12:16])) != opMsg {
		return false // OP_MSG değil -> maskelenemez (sıkıştırma/legacy)
	}
	if len(msg) < 20 {
		return true // OP_MSG ama flagBits/section yok (zararsız, PII taşımaz)
	}
	// M8: checksumPresent (flagBits bit 0) set ise mesajın SON 4 byte'ı CRC-32C'dir
	// (bir section değil). Section'ları bu 4 byte'ı hariç tutarak (end) gez;
	// maskeleme sonrası CRC'yi YENİDEN HESAPLA — aksi halde aynı-uzunlukta maske
	// bile CRC'yi bozar ve istemci mesajı reddederdi (erişilebilirlik).
	flags := binary.LittleEndian.Uint32(msg[16:20])
	checksum := flags&0x01 != 0
	end := len(msg)
	if checksum && len(msg) >= 24 {
		end = len(msg) - 4
	}
	off := 20 // header(16) + flagBits(4)
	// D-5: section gezinmesi bir bozuk/bilinmeyen (kind≥2) section'a ÇARPARSA, o
	// noktadan sonraki dokümanlarda PII kalmış olabilir. Eskiden `return true` ile
	// sessizce geçiliyordu (sinyalsiz sızıntı). Artık fail-open SİNYALİ verilir
	// (ok=false → çağıran gözler, strict'te kapatır). CRC ise HER durumda yeniden
	// hesaplanır: erken çıkışta bile önceki section'lar maskelenmiş olabileceğinden,
	// güncellenmezse mesaj CRC-geçersiz iletilir ve istemci düşürür (erişilebilirlik).
	ok := true
	for off < end {
		kind := msg[off]
		off++
		done := false
		switch kind {
		case 0: // tek BSON doküman
			if off+4 > end {
				ok, done = false, true
				break
			}
			dlen := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if dlen < 5 || off+dlen > end {
				ok, done = false, true
				break
			}
			p.maskDoc(msg[off : off+dlen])
			off += dlen
		case 1: // doküman dizisi: size(4) + cstring id + docs...
			if off+4 > end {
				ok, done = false, true
				break
			}
			size := int(binary.LittleEndian.Uint32(msg[off : off+4]))
			if size < 5 || off+size > end {
				ok, done = false, true
				break
			}
			inner := msg[off+4 : off+size]
			if z := bytes.IndexByte(inner, 0); z >= 0 {
				p.maskDocSeq(inner[z+1:])
			}
			off += size
		default:
			ok, done = false, true // bilinmeyen bölüm -> fail-open sinyali
		}
		if done {
			break
		}
	}
	if checksum && end == len(msg)-4 {
		crc := crc32.Checksum(msg[:end], castagnoli)
		binary.LittleEndian.PutUint32(msg[end:], crc)
	}
	return ok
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

// maxDepth: BSON iç içe geçme üst sınırı. Özyineleme stack-overflow'u
// kurtarılamaz (recover ile yakalanamaz) bir fatal çökmedir; kötücül/bozuk bir
// yanıt derin-nested BSON ile proxy'yi düşürebilir (G-06 türevi DoS). MongoDB'nin
// varsayılan BSON nesting limiti 100'dür; 200 gerçek dokümanları asla etkilemez.
const maxDepth = 200

// maskDoc bir BSON dokümanını özyinelemeli gezer; anahtarı PII kolonuyla eşleşen
// string alanları YERİNDE maskeler.
func (p *Processor) maskDoc(doc []byte) {
	p.maskDocDepth(doc, 0)
}

// maskDocDepth: her BSON tipinin byte uzunluğunu doğru hesaplar; böylece maskeye
// konu olmayan tipleri (decimal128, regex, symbol...) ATLAYIP devam eder — ilk
// bilinmeyen alanda durup arkadaki PII'yi sızdırmaz. Yalnızca gerçekten bozuk bir
// tip byte'ında güvenli durur (fail-open). depth: özyineleme derinliği koruması.
func (p *Processor) maskDocDepth(doc []byte, depth int) {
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
					p.masked++        // L7: maskeleme sayacı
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
			if depth+1 <= maxDepth {
				p.maskDocDepth(doc[off:off+sub], depth+1)
			} else if p.OnFailOpen != nil {
				p.OnFailOpen() // derinlik sınırı: alt ağaç maskelenmeden geçer
			}
			off += sub
		case 0x0D, 0x0E: // javascript, symbol: string-kodlu (maskelenmez, atla)
			if off+4 > len(doc) {
				return
			}
			slen := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			if slen < 1 {
				return
			}
			off += 4 + slen
		case 0x0F: // code_w_scope: ilk int32 = toplam uzunluk (kendisi dahil)
			if off+4 > len(doc) {
				return
			}
			total := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			if total < 4 {
				return
			}
			off += total
		case 0x0C: // dbpointer (deprecated): int32 strlen + str + 12(ObjectId)
			if off+4 > len(doc) {
				return
			}
			slen := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			if slen < 1 {
				return
			}
			off += 4 + slen + 12
		case 0x0B: // regex: iki cstring (pattern + flags)
			z1 := bytes.IndexByte(doc[off:], 0)
			if z1 < 0 {
				return
			}
			off += z1 + 1
			z2 := bytes.IndexByte(doc[off:], 0)
			if z2 < 0 {
				return
			}
			off += z2 + 1
		case 0x01, 0x09, 0x11, 0x12: // double, datetime, timestamp, int64
			off += 8
		case 0x13: // decimal128
			off += 16
		case 0x10: // int32
			off += 4
		case 0x08: // bool
			off++
		case 0x07: // ObjectId
			off += 12
		case 0x0A, 0x06, 0xFF, 0x7F: // null, undefined, minKey, maxKey (0 byte)
			// 0 byte
		case 0x05: // binary: len(4) + subtype(1) + bytes
			if off+4 > len(doc) {
				return
			}
			blen := int(binary.LittleEndian.Uint32(doc[off : off+4]))
			off += 4 + 1 + blen
		default:
			return // gerçekten bilinmeyen/bozuk tip -> güvenli dur
		}
		if off > len(doc) {
			return
		}
	}
}
