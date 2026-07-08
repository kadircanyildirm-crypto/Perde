// Package pgproto — PostgreSQL wire protocol (Backend -> Frontend) mesaj
// çerçeveleyici, parser'ı ve MASKELEYİCİSİ.
//
// FAZ 2: Sunucudan (DB) istemciye (uygulama) dönen akışı mesajlara böler ve
//
//	RowDescription/DataRow parse eder.
//
// FAZ 4: DataRow içindeki hassas değerleri YERİNDE (aynı byte uzunluğunda)
//
//	maskeler ve mesajı öyle iletir. Aynı uzunluk sayesinde mesajın uzunluk
//	alanı değişmez -> paket bozulmaz.
//
// Backend mesaj formatı (startup sonrası tüm mesajlar):
//
//	| tip (1 byte) | uzunluk (4 byte, big-endian, KENDİSİ dahil) | gövde (uzunluk-4) |
package pgproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// maxMsgLen tek bir mesaj için üst sınır (G-06: bellek DoS önleme). Aşılırsa
// bağlantı kapatılır (fail-closed).
const maxMsgLen = 16 << 20

var errMsgTooLarge = errors.New("pgproto: mesaj boyutu sınırı aşıldı")
var errDupUser = errors.New("pgproto: yinelenen 'user' parametresi (rol karışıklığı riski)")

// Backend mesaj tipleri (ilgilendiklerimiz).
const (
	msgRowDescription   = 'T' // kolon metadata'sı (+ format kodu)
	msgDataRow          = 'D' // satır değerleri
	msgCopyOutResponse  = 'H' // COPY ... TO STDOUT başlangıcı
	msgCopyBothResponse = 'W' // çift yönlü COPY (replication)
	msgCopyData         = 'd' // COPY veri paketi (satırlar)
	msgCopyDone         = 'c' // COPY akışı sonu
	msgCommandComplete  = 'C' // komut tamamlandı (akış sıfırlama)
	msgErrorResponse    = 'E' // hata mesajı (alanlarında PII olabilir)
	msgNoticeResponse   = 'N' // uyarı mesajı (alanlarında PII olabilir)
)

// MaskFunc verilen kolon+değer için maskeli değeri döndürür. İkinci dönüş false
// ise değer değiştirilmez. Maskeli değer, orijinalle AYNI byte uzunluğunda
// olmalıdır; değilse Processor güvenlik için maskelemeyi atlar (fail-open).
type MaskFunc func(column, value string) (string, bool)

// Processor bir bağlantının DB->client yönünü işler: mesajları çerçeveler,
// DataRow'ları maskeler ve (değiştirilmiş) byte'ları Out'a yazar.
//
// Şeffaflık/güvenlik: Anlamadığı hiçbir mesaja dokunmaz; parse edemezse veri
// aynen geçer (fail-open). Bağlantı asla bozulmaz.
type Processor struct {
	buf       []byte   // henüz tamamlanmamış mesaj tamponu
	lastCols  []string // en son RowDescription'ın kolon adları
	colTypes  []uint32 // en son RowDescription'ın kolon tip OID'leri (tip-farkında maske)
	binaryRS  bool     // C4: mevcut sonuç seti binary format kodu içeriyor mu (maskelenemez)
	inCopyOut bool     // C3: COPY ... TO STDOUT akışı içinde miyiz (CopyData maskelenemez)

	Out  io.Writer // işlenmiş byte'lar buraya yazılır (client'a)
	Mask MaskFunc  // nil ise maskeleme yok (şeffaf)
	// MaskTyped set edilirse tip-farkında maskeleme için tercih edilir (kolon
	// sayısal mı bilgisiyle) — sayısal kolonlarda type-casting hatasını önler.
	MaskTyped func(column, value string, numeric bool) (string, bool)
	OnRow     func(cols []string, vals []string, maskedCount int)
	// ScanText set edilirse hata/uyarı mesajlarındaki gömülü PII taranıp
	// aynı-uzunlukta maskelenir (H8/M2). nil ise bu mesajlar dokunulmadan geçer.
	ScanText func(string) string

	// G-02: Strict true ise fail-open (parse edilemeyen veri) durumunda bağlantı
	// kapatılır (fail-closed). OnFailOpen, fail-open olayında çağrılır (gözlem).
	Strict     bool
	OnFailOpen func()
}

var errFailClosed = errors.New("pgproto: strict mod — parse edilemedi, bağlantı kapatıldı")

// Feed akıştan okunan yeni byte'ları işler. Tamamlanan her mesaj (gerekiyorsa
// maskelenerek) Out'a yazılır; kısmi mesaj bir sonraki Feed'e kadar bekletilir.
func (p *Processor) Feed(chunk []byte) error {
	p.buf = append(p.buf, chunk...)

	for {
		if len(p.buf) < 5 { // tip(1)+uzunluk(4) başlığı için yetersiz
			return nil
		}
		length := binary.BigEndian.Uint32(p.buf[1:5])

		// Anlamsız kısa uzunluk -> fail-open (veya strict'te fail-closed).
		if length < 4 {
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
		// G-06: aşırı büyük mesaj -> bağlantıyı kapat (bellek DoS önleme).
		if length > maxMsgLen {
			return errMsgTooLarge
		}

		total := 1 + int(length) // tip byte'ı + gövde
		if len(p.buf) < total {  // mesaj henüz tam gelmedi
			return nil
		}

		msg := p.buf[:total]
		// C3/C4: process false dönerse mesaj maskelenemedi (binary DataRow veya
		// COPY verisi) -> fail-open sinyali; strict'te iletmeden kapat.
		if !p.process(msg) {
			if p.OnFailOpen != nil {
				p.OnFailOpen()
			}
			if p.Strict {
				return errFailClosed
			}
		}
		if err := p.write(msg); err != nil {
			return err
		}
		p.buf = p.buf[total:]
	}
}

// Flush tamponda kalan (varsa kısmi) byte'ları iletir. Bağlantı kapanırken
// çağrılır ki hiçbir byte kaybolmasın (şeffaflık).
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

// process bir Backend mesajını işler. Maskelenebilen/ilgisiz mesajlarda true;
// maskelenemeyen (binary DataRow C4, COPY verisi C3) mesajlarda false döner ki
// çağıran fail-open sinyali verip strict'te kapatabilsin.
func (p *Processor) process(msg []byte) bool {
	switch msg[0] {
	case msgRowDescription:
		p.parseRowDescription(msg[5:])
	case msgDataRow:
		if p.binaryRS {
			return false // C4: binary-format değerler metin gibi maskelenemez
		}
		p.maskDataRow(msg[5:])
	case msgCopyOutResponse, msgCopyBothResponse:
		p.inCopyOut = true // C3: COPY akışı başladı
	case msgCopyData:
		if p.inCopyOut {
			return false // C3: COPY satırı maskelenemez (toplu dışa aktarım sızıntısı)
		}
	case msgCopyDone, msgCommandComplete:
		p.inCopyOut = false // akış bitti
	case msgErrorResponse, msgNoticeResponse:
		p.maskErrorFields(msg[5:]) // H8/M2: DETAIL vb. alanlardaki gömülü PII
	}
	return true
}

// maskErrorFields ErrorResponse/NoticeResponse alanlarını gezer ve her alan
// değerindeki (cstring) gömülü PII'yi YERİNDE, aynı uzunlukta maskeler (H8/M2).
// Gövde: [alanTipi(1)][değer\0]...[00]. Aynı-uzunluk → mesaj boyu değişmez.
func (p *Processor) maskErrorFields(body []byte) {
	if p.ScanText == nil {
		return
	}
	off := 0
	for off < len(body) {
		ft := body[off]
		off++
		if ft == 0 { // alanlar sonlandırıcısı
			return
		}
		z := bytes.IndexByte(body[off:], 0) // değer (cstring)
		if z < 0 {
			return
		}
		val := body[off : off+z]
		if masked := p.ScanText(string(val)); len(masked) == len(val) {
			copy(val, masked) // yerinde, aynı uzunluk
		}
		off += z + 1
	}
}

// parseRowDescription kolon adlarını çıkarır.
// Gövde: kolonSayısı(2) + her kolon için: ad(null-terminated) + sabit 18 byte alan.
func (p *Processor) parseRowDescription(body []byte) {
	p.binaryRS = false // C4: her yeni sonuç seti için sıfırla (text varsayımı)
	if len(body) < 2 {
		return
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2
	cols := make([]string, 0, n)
	types := make([]uint32, 0, n)
	for i := 0; i < n; i++ {
		z := bytes.IndexByte(body[off:], 0)
		if z < 0 {
			return
		}
		cols = append(cols, string(body[off:off+z]))
		fieldStart := off + z + 1 // sabit 18 byte alan: tabloOID(4)+kolonNo(2)+
		//   typeOID(4)+tipBoyut(2)+tipDeğiştirici(4)+FORMATKODU(2)
		var typeOID uint32
		if fieldStart+10 <= len(body) {
			typeOID = binary.BigEndian.Uint32(body[fieldStart+6 : fieldStart+10])
		}
		// C4: format kodu (son 2 byte) 1 ise değer binary -> metin gibi maskelenemez.
		if fieldStart+18 <= len(body) {
			if binary.BigEndian.Uint16(body[fieldStart+16:fieldStart+18]) == 1 {
				p.binaryRS = true
			}
		}
		types = append(types, typeOID)
		off = fieldStart + 18
		if off > len(body) {
			return
		}
	}
	p.lastCols = cols
	p.colTypes = types
}

// numericOIDs: PostgreSQL sayısal tip OID'leri (bu tiplerde maske rakamla yapılır).
var numericOIDs = map[uint32]bool{
	20: true, 21: true, 23: true, // int8, int2, int4
	26: true, 700: true, 701: true, // oid, float4, float8
	790: true, 1700: true, // money, numeric
}

func isNumericOID(oid uint32) bool { return numericOIDs[oid] }

// ReadStartupUser, PostgreSQL StartupMessage'ı okur, "user" parametresini çıkarır
// ve mesajın ham byte'larını (upstream'e iletmek için) döndürür. İlk mesaj
// SSLRequest/GSSRequest gibi özel bir istekse ok=false döner (kullanıcı yok, ilet).
//
// StartupMessage: | uzunluk(4) | protokol(4) | key\0value\0... | \0 |
func ReadStartupUser(r io.Reader) (user string, raw []byte, ok bool, err error) {
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return "", nil, false, err
	}
	length := int(binary.BigEndian.Uint32(hdr))
	if length < 8 || length > 1<<20 { // anlamsız -> parse etme, aynen ilet
		return "", hdr, false, nil
	}
	body := make([]byte, length-4)
	if _, err = io.ReadFull(r, body); err != nil {
		return "", nil, false, err
	}
	raw = append(hdr, body...)

	code := binary.BigEndian.Uint32(body[0:4])
	if code == 80877103 || code == 80877104 { // SSLRequest / GSSENCRequest
		return "", raw, false, nil
	}
	// protokol(4) sonrası key\0value\0 çiftleri; "user" ara.
	// M3: yinelenen "user" -> rol karışıklığı riski (proxy ilk'i, DB son'u görebilir
	// -> maskeleme kararı DB'nin gördüğü kullanıcıdan sapabilir). Fail-closed.
	parts := bytes.Split(body[4:], []byte{0})
	found := false
	for i := 0; i+1 < len(parts); i += 2 {
		if string(parts[i]) == "user" {
			if found {
				return "", raw, false, errDupUser
			}
			user = string(parts[i+1])
			found = true
		}
	}
	return user, raw, true, nil // geçerli startup: user boş olsa da ok=true
}

// maskDataRow satırdaki değerleri gezip hassas olanları YERİNDE maskeler.
// Gövde: kolonSayısı(2) + her değer için: uzunluk(4, -1=NULL) + değerByte'ları.
func (p *Processor) maskDataRow(body []byte) {
	if len(body) < 2 {
		return
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2
	vals := make([]string, 0, n)
	maskedCount := 0

	for i := 0; i < n; i++ {
		if off+4 > len(body) {
			return
		}
		l := int32(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if l == -1 { // NULL
			vals = append(vals, "NULL")
			continue
		}
		// G-16: negatif (NULL olmayan) veya taşan uzunluk -> güvenli çık (panik önleme).
		if l < 0 || off+int(l) > len(body) {
			return
		}
		cell := body[off : off+int(l)] // mesajın içindeki değer byte'ları
		col := ""
		if i < len(p.lastCols) {
			col = p.lastCols[i]
		}
		numeric := i < len(p.colTypes) && isNumericOID(p.colTypes[i])
		var masked string
		var ok bool
		if p.MaskTyped != nil {
			masked, ok = p.MaskTyped(col, string(cell), numeric) // tip-farkında
		} else if p.Mask != nil {
			masked, ok = p.Mask(col, string(cell))
		}
		if ok && len(masked) == len(cell) {
			copy(cell, masked) // YERİNDE, aynı uzunluk -> mesaj uzunluğu değişmez
			maskedCount++
		}
		vals = append(vals, string(cell))
		off += int(l)
	}

	if p.OnRow != nil {
		p.OnRow(p.lastCols, vals, maskedCount)
	}
}
