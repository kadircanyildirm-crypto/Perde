// Package pgproto — PostgreSQL wire protocol (Backend -> Frontend) mesaj
// çerçeveleyici ve parser'ı.
//
// FAZ 2: Sunucudan (DB) istemciye (uygulama) dönen byte akışını mesajlara böler
// ve ilgilendiğimiz mesajları (RowDescription, DataRow) parse eder. Henüz
// maskeleme YOK — sadece "görüyoruz".
//
// Backend mesaj formatı (startup sonrası tüm mesajlar):
//
//	| tip (1 byte) | uzunluk (4 byte, big-endian, KENDİSİ dahil) | gövde (uzunluk-4) |
//
// Uzunluk alanı tip byte'ını İÇERMEZ ama kendi 4 byte'ını içerir.
package pgproto

import (
	"encoding/binary"
	"bytes"
)

// Backend mesaj tipleri (bizi ilgilendirenler).
const (
	msgRowDescription = 'T' // kolon metadata'sı
	msgDataRow        = 'D' // satır değerleri
	msgCommandComplete = 'C'
)

// RowHandler, parse edilen bir sonuç satırını alır. cols kolon adları,
// vals aynı sıradaki değerlerdir (NULL değerler için nil).
type RowHandler func(cols []string, vals []*string)

// Framer, gelen byte parçalarını (TCP segmentleri) biriktirir ve tam mesajlar
// oluştukça parse eder. Tek bir bağlantının tek yönü (DB->client) için kullanılır.
//
// Şeffaflık: Framer byte'ları DEĞİŞTİRMEZ; sadece okur/parse eder. İletim
// çağıran tarafın sorumluluğundadır.
type Framer struct {
	buf      []byte   // henüz tamamlanmamış mesaj tamponu
	lastCols []string // en son görülen RowDescription'ın kolon adları
	OnRow    RowHandler
}

// NewFramer verilen satır işleyiciyle bir Framer oluşturur.
func NewFramer(onRow RowHandler) *Framer {
	return &Framer{OnRow: onRow}
}

// Feed, akıştan okunan yeni byte'ları framer'a besler ve o an tamamlanan tüm
// mesajları işler. Bir mesaj birden çok Feed çağrısına yayılabilir; kısmi
// mesajlar bir sonraki Feed'e kadar tamponda bekler.
func (f *Framer) Feed(p []byte) {
	f.buf = append(f.buf, p...)

	for {
		// En az tip(1) + uzunluk(4) = 5 byte olmadan mesaj başlığını okuyamayız.
		if len(f.buf) < 5 {
			return
		}
		// Uzunluk kendi 4 byte'ını içerir; toplam mesaj = 1 (tip) + uzunluk.
		length := binary.BigEndian.Uint32(f.buf[1:5])
		total := 1 + int(length)

		// Bozuk/anlamsız uzunluk -> güvenli tarafta kal, tamponu bırak.
		// (Fail-open: parse edemezsek loglamayız; iletim zaten ayrı akıyor.)
		if length < 4 || total > 64<<20 { // 64 MB üstü mesaj beklemiyoruz
			f.buf = nil
			return
		}
		// Mesaj henüz tam gelmedi -> daha fazla byte bekle.
		if len(f.buf) < total {
			return
		}

		msg := f.buf[:total]
		f.handle(msg[0], msg[5:total]) // tip, gövde
		f.buf = f.buf[total:]
	}
}

// handle tek bir tam mesajı tipine göre işler.
func (f *Framer) handle(typ byte, body []byte) {
	switch typ {
	case msgRowDescription:
		f.parseRowDescription(body)
	case msgDataRow:
		f.parseDataRow(body)
	}
}

// parseRowDescription kolon adlarını çıkarır.
// Gövde: kolonSayısı(2) + her kolon için:
//
//	ad(null-terminated) tabloOID(4) kolonNo(2) tipOID(4) tipBoyutu(2) tipModu(4) format(2)
func (f *Framer) parseRowDescription(body []byte) {
	if len(body) < 2 {
		return
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2
	cols := make([]string, 0, n)

	for i := 0; i < n; i++ {
		// Kolon adı: null ile biten string.
		z := bytes.IndexByte(body[off:], 0)
		if z < 0 {
			return // bozuk; sessizce çık
		}
		name := string(body[off : off+z])
		off += z + 1
		// Ardından sabit 18 byte alan var (4+2+4+2+4+2).
		off += 18
		cols = append(cols, name)
		if off > len(body) {
			return
		}
	}
	f.lastCols = cols
}

// parseDataRow satırdaki değerleri çıkarır ve OnRow'u tetikler.
// Gövde: kolonSayısı(2) + her değer için: uzunluk(4, -1=NULL) + değerByte'ları
func (f *Framer) parseDataRow(body []byte) {
	if len(body) < 2 {
		return
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2
	vals := make([]*string, 0, n)

	for i := 0; i < n; i++ {
		if off+4 > len(body) {
			return
		}
		l := int32(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if l == -1 { // NULL
			vals = append(vals, nil)
			continue
		}
		if off+int(l) > len(body) {
			return
		}
		s := string(body[off : off+int(l)])
		vals = append(vals, &s)
		off += int(l)
	}

	if f.OnRow != nil {
		f.OnRow(f.lastCols, vals)
	}
}
