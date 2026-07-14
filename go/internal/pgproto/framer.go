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

	msgNoData             = 'n' // describe yanıtı: sonuç seti yok (M1)
	msgPortalSuspended    = 's' // Execute yarıda kesildi (maxRows) (M1)
	msgEmptyQueryResponse = 'I' // boş sorgu (M1)
	msgReadyForQuery      = 'Z' // Sync sınırı — izleme yeniden senkronizasyonu (M1)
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
	buf         []byte   // henüz tamamlanmamış mesaj tamponu
	lastCols    []string // en son RowDescription'ın kolon adları
	colTypes    []uint32 // en son RowDescription'ın kolon tip OID'leri (tip-farkında maske)
	lastFormats []int16  // C4: en son RowDescription'ın KOLON BAZINDA format kodları
	inCopyOut   bool     // C3: COPY ... TO STDOUT akışı içinde miyiz (CopyData maskelenemez)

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

	// M1: Ext set edilirse genişletilmiş sorgu protokolü (Parse/Bind/Describe/
	// Execute) istemci tarafından izlenir; DataRow'ların kolon adları ve binary
	// formatı BAYAT RowDescription yerine izlenen durumdan çözülür (bkz. extended.go).
	// nil ise davranış eskisi gibidir (yalnız son RowDescription'a dayanır).
	Ext *ExtState
	// OnDegraded: kolon bağlamı çözülemedi -> kolon-adı kuralları atlandı, yalnız
	// değer taraması yapıldı (gözlem). Veri bütünlüğü korunur, bağlantı sürer.
	OnDegraded func()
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
		return p.handleDataRow(msg[5:])
	case msgCopyOutResponse, msgCopyBothResponse:
		p.inCopyOut = true // C3: COPY akışı başladı
	case msgCopyData:
		if p.inCopyOut {
			return false // C3: COPY satırı maskelenemez (toplu dışa aktarım sızıntısı)
		}
	case msgCopyDone:
		p.inCopyOut = false // akış bitti
	case msgCommandComplete:
		p.inCopyOut = false
		p.ext(func(e *ExtState) { e.NoteExecuteDone() }) // M1: Execute yanıtı bitti
	case msgPortalSuspended, msgEmptyQueryResponse:
		p.ext(func(e *ExtState) { e.NoteExecuteDone() })
	case msgNoData:
		p.ext(func(e *ExtState) { e.NoteNoData() }) // M1: describe -> sonuç seti yok
	case msgReadyForQuery:
		p.ext(func(e *ExtState) { e.NoteReadyForQuery() }) // M1: Sync -> yeniden senkron
	case msgErrorResponse, msgNoticeResponse:
		p.maskErrorFields(msg[5:]) // H8/M2: DETAIL vb. alanlardaki gömülü PII
	}
	return true
}

// ext, Ext set edilmişse fn'i çağırır (M1 izleme kancaları için kısayol).
func (p *Processor) ext(fn func(*ExtState)) {
	if p.Ext != nil {
		fn(p.Ext)
	}
}

// handleDataRow bir DataRow'u kolon bağlamını çözerek maskeler. false dönerse
// satırda metin gibi maskelenemeyen (binary kodlamalı, metin-dışı tipte) bir hücre
// vardı -> çağıran fail-open sinyali verir / strict'te kapatır.
func (p *Processor) handleDataRow(body []byte) bool {
	// Ext yoksa (veya basit sorgudaysak) son RowDescription yetkilidir.
	cols, types, formats := p.lastCols, p.colTypes, p.lastFormats
	unknownCols := false

	if p.Ext != nil {
		info := p.Ext.RowContext()
		if !info.UseLast {
			// M1: kolonlar ve format, Execute edilen portalın Bind/Describe
			// zincirinden gelir — bir önceki sorgunun bayat bilgisinden DEĞİL.
			cols, types, formats = info.Cols, info.Types, info.Formats
			if !info.Exact {
				// Kolon bağlamı bilinmiyor: bayat kolon adına düşmek yanlış kolonu
				// maskeleyebilir. Bunun yerine kolon adı BOŞ geçilir -> kolon-adı
				// kuralları atlanır, checksum'lı PII (TC/kart/IBAN/e-posta) değer
				// taramasıyla yine maskelenir. Degraded.
				cols, types, unknownCols = nil, nil, true
				if p.OnDegraded != nil {
					p.OnDegraded()
				}
			}
		}
	}

	return !p.maskDataRow(body, cols, types, formats, unknownCols)
}

// textLikeOIDs — BINARY formattaki kodlaması metin gösteriminin AYNISI olan
// PostgreSQL tipleri. Bu kolonlar binary sonuç setinde de güvenle, aynı byte
// uzunluğunda maskelenebilir (C4 için istisna; faz_binary bunu doğrular).
//
// Bilerek DIŞARIDA bırakılanlar: jsonb (binary gösterimi 1 byte sürüm öneki
// taşır), uuid (16 ham byte), numeric/int/float/tarih (ikili gösterim metin
// değildir) — bunlar binary geldiğinde metin gibi maskelenemez.
var textLikeOIDs = map[uint32]bool{
	25:   true, // text
	1043: true, // varchar
	1042: true, // bpchar  (CHAR(n))
	18:   true, // char
	19:   true, // name
	114:  true, // json
	142:  true, // xml
}

// formatAt: i. kolonun format kodu. Kod sayısı 0 -> hepsi text; 1 -> tek kod TÜM
// kolonlara uygulanır; N -> kolon başına (PostgreSQL protokol kuralı).
func formatAt(formats []int16, i int) int16 {
	switch {
	case len(formats) == 0:
		return 0
	case len(formats) == 1:
		return formats[0]
	case i < len(formats):
		return formats[i]
	}
	return 0
}

// maskableAsText: i. hücre metin gibi (yerinde, aynı uzunlukta) maskelenebilir mi?
// Text formatta her tip maskelenebilir. Binary formatta yalnız kodlaması metin
// byte'larının aynısı olan tipler; tip bilinmiyorsa (0) güvenli tarafta kalınır.
func maskableAsText(formats []int16, types []uint32, i int) bool {
	if formatAt(formats, i) != 1 {
		return true // text format
	}
	if i < len(types) {
		return textLikeOIDs[types[i]]
	}
	return false // binary ama tip bilinmiyor -> dokunma
}

// zeroableBinaryOIDs: BINARY formatta tümü-sıfır byte dizisinin GEÇERLİ bir değer
// (0 / 0.0) ürettiği tipler. Bu kolonlarda PII, aynı byte genişliğinde sıfırlanarak
// maskelenir — MySQL tarafındaki H2/M4 düzeltmesiyle aynı desen.
// numeric (1700) bilerek HARİÇ: ikili düzeni (ndigits/weight/sign/dscale) daha
// karmaşık olduğundan sıfırlamak güvenli değil -> fail-open sinyali verilir.
var zeroableBinaryOIDs = map[uint32]bool{
	21:  true, // int2
	23:  true, // int4
	20:  true, // int8
	26:  true, // oid
	700: true, // float4  (IEEE754 sıfır = tüm byte'lar 0)
	701: true, // float8
	790: true, // money   (int64 kuruş)
}

// sensitiveCol: kolon, KOLON-ADI kuralıyla PII mi?
//
// Motora BOŞ değerle sorulur: değer-taraması "" için None döndüğünden yalnız
// kolon-adı kuralı (ve rol politikası) etkili olur. myproto.maskNumericCell ile
// aynı idiom. Metrik yan etkisi olmayan ham Mask tercih edilir.
func (p *Processor) sensitiveCol(col string) bool {
	if col == "" || p.Mask == nil {
		return false
	}
	_, ok := p.Mask(col, "")
	return ok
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

// parseRowDescription kolon adlarını çıkarır ve (M1) izleyiciye bildirir.
func (p *Processor) parseRowDescription(body []byte) {
	cols, types, formats, ok := parseRowDesc(body)
	if !ok {
		// A-D1: bozuk RowDescription -> HİÇBİR alanı güncelleme. Eskiden lastFormats
		// KISMİ diziyle yazılırken lastCols/colTypes bayat (uzun) kalıyordu; sonraki
		// basit-sorgu satırında kolon↔format uzunluk uyumsuzluğu doğuyordu. Üçünü de
		// atomik tut: ya hepsi güncel ya hiçbiri (fail-open).
		return
	}
	p.lastCols = cols
	p.colTypes = types
	p.lastFormats = formats // C4: her yeni sonuç seti için tazele

	// M1: Describe('S') yanıtındaki format kodları YANILTICIDIR — gerçek format
	// Bind'da belirlenir, Describe anında bilinmediğinden sunucu hep 0 (text)
	// raporlar. Bu durumda format kararını RowDescription'a dayandırmayız;
	// Execute anında Bind'ın sonuç format kodlarından alınır (bkz. RowContext).
	if p.Ext != nil && !p.Ext.NoteRowDescription(cols, types) {
		p.lastFormats = nil
	}
}

// parseRowDesc RowDescription gövdesini çözümler (saf fonksiyon).
// Gövde: kolonSayısı(2) + her kolon için: ad(null-terminated) + sabit 18 byte alan:
//
//	tabloOID(4)+kolonNo(2)+typeOID(4)+tipBoyut(2)+tipDeğiştirici(4)+FORMATKODU(2)
func parseRowDesc(body []byte) (cols []string, types []uint32, formats []int16, ok bool) {
	if len(body) < 2 {
		return nil, nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2
	cols = make([]string, 0, n)
	types = make([]uint32, 0, n)
	formats = make([]int16, 0, n)
	for i := 0; i < n; i++ {
		z := bytes.IndexByte(body[off:], 0)
		if z < 0 {
			return nil, nil, formats, false
		}
		cols = append(cols, string(body[off:off+z]))
		fieldStart := off + z + 1
		var typeOID uint32
		if fieldStart+10 <= len(body) {
			typeOID = binary.BigEndian.Uint32(body[fieldStart+6 : fieldStart+10])
		}
		// C4: format kodu (son 2 byte) — kolon başına saklanır (0=text, 1=binary).
		var fmtCode int16
		if fieldStart+18 <= len(body) {
			fmtCode = int16(binary.BigEndian.Uint16(body[fieldStart+16 : fieldStart+18]))
		}
		types = append(types, typeOID)
		formats = append(formats, fmtCode)
		off = fieldStart + 18
		if off > len(body) {
			return nil, nil, formats, false
		}
	}
	return cols, types, formats, true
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
//
// cols/types/formats çağıran tarafından çözülür (M1): basit sorguda son
// RowDescription'dan, genişletilmiş protokolde Execute edilen portalın zincirinden.
// Boş cols -> kolon adı bilinmiyor: yalnız değer taraması (checksum'lı PII).
//
// unknownCols true ise (degraded, M1-a) kolon adları HİÇ bilinmiyor: binary
// hücrelerde değer-taraması güvenlik ağı denenir; maskelenemeyen binary hücre
// SESSİZCE geçmez, fail-open sinyali verir (Y2 — kural #5).
//
// Dönüş skipped=true ise en az bir hücre metin gibi maskelenemedi:
// dokunulmadan geçirildi (C4/Y2) -> çağıran fail-open sinyali verir.
func (p *Processor) maskDataRow(body []byte, cols []string, types []uint32, formats []int16, unknownCols bool) (skipped bool) {
	if len(body) < 2 {
		return false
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
		// G-16 / A-D2: negatif veya taşan uzunluk -> güvenli çık (panik önleme).
		// int64 karşılaştırma 32-bit platformda `off+int(l)` sarmasını önler (l int32
		// olduğundan 32-bit int'te toplam negatife taşıp sınır kontrolünü atlayabilirdi).
		if l < 0 || int64(off)+int64(l) > int64(len(body)) {
			return
		}
		cell := body[off : off+int(l)] // mesajın içindeki değer byte'ları
		col := ""
		if i < len(cols) {
			col = cols[i]
		}

		// C4: binary kodlamalı, METİN-DIŞI tipteki hücre metin gibi maskelenemez
		// (ikili gösterimi string değildir). Binary ama METİN tipli kolonlar
		// (varchar/text/char...) aşağıda normal maskelenir — onların binary
		// kodlaması zaten string byte'larının kendisidir.
		if !maskableAsText(formats, types, i) {
			off += int(l)
			sens := p.sensitiveCol(col)
			switch {
			case sens && i < len(types) && zeroableBinaryOIDs[types[i]]:
				// PII + sıfırlanabilir tip -> aynı byte genişliğinde sıfırla.
				// Değer 0 olur: geçerli sayı, sızıntı yok (H2/M4 deseni).
				for j := range cell {
					cell[j] = 0
				}
				maskedCount++
				vals = append(vals, "0")
			case sens:
				// PII ama güvenle maskelenemez (numeric/uuid/jsonb...) -> sinyal.
				skipped = true
				vals = append(vals, "<binary>")
			case unknownCols:
				// Y2: kolon adı bilinmiyor (degraded) + binary. İçerik string PII
				// OLABİLİR (varchar/text binary); değer-taraması dene. Maskeleyemezsek
				// EMİN DEĞİLİZ -> sessiz geçme yerine fail-open sinyali (gözlemlenebilir).
				var masked string
				var ok bool
				if p.Mask != nil {
					masked, ok = p.Mask(col, string(cell))
				}
				if ok && len(masked) == len(cell) {
					copy(cell, masked)
					maskedCount++
					vals = append(vals, string(cell))
				} else {
					skipped = true
					vals = append(vals, "<binary>")
				}
			default:
				// Kolon biliniyor ve PII değil -> maskelenecek bir şey yok. Sinyal
				// VERME: aksi halde her binary `id` kolonu strict'te bağlantıyı düşürürdü.
				vals = append(vals, "<binary>")
			}
			continue
		}

		numeric := i < len(types) && isNumericOID(types[i])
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
		p.OnRow(cols, vals, maskedCount)
	}
	return skipped
}
