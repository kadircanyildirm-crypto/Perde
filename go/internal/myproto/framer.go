// Package myproto — MySQL wire protocol (Server -> Client) paket çerçeveleyici,
// result-set durum makinesi ve MASKELEYİCİSİ.
//
// PostgreSQL'den farkı: MySQL mesajları kendini tanımlamaz; sonuç setinin nerede
// başlayıp bittiğini bir DURUM MAKİNESİ ile takip etmek gerekir. Bu adaptör aynı
// DB-agnostic PII motorunu kullanır — eklenti mimarisinin kanıtı.
//
// MySQL paket formatı:
//
//	| uzunluk (3 byte, LITTLE-endian) | sıra no (1 byte) | gövde (uzunluk byte) |
//
// Text-protocol sonuç seti (COM_QUERY yanıtı):
//
//	[kolon sayısı paketi] [N kolon tanımı] [EOF?] [satırlar...] [EOF/OK]
//
// Değerler length-encoded string'dir; NULL = 0xFB.
package myproto

import (
	"errors"
	"io"
	"strconv"
	"sync/atomic"
)

// maxMsgLen tek bir paket için üst sınır (G-06: bellek DoS önleme).
const maxMsgLen = 16 << 20

var errMsgTooLarge = errors.New("myproto: paket boyutu sınırı aşıldı")

// MaskFunc verilen kolon+değer için maskeli değeri döndürür (aynı byte uzunluğu).
type MaskFunc func(column, value string) (string, bool)

type phase int

const (
	phaseAuth        phase = iota // handshake/auth — aynen geç
	phaseIdle                     // komut fazı, yanıtlar arası
	phaseColumnDefs               // kolon tanımları okunuyor
	phaseRowsFirst                // sonuç setinin İLK satır-fazı paketi (klasik ara-EOF ayrımı)
	phaseRows                     // sonuç satırları okunuyor
	phasePrepareDefs              // COM_STMT_PREPARE yanıtı: param+kolon tanımları atlanıyor (H3)
)

// Processor bir bağlantının Server->Client yönünü işler: paketleri çerçeveler,
// sonuç satırlarını maskeler, byte'ları Out'a yazar. Anlamadığına dokunmaz (fail-open).
type Processor struct {
	buf []byte

	Out   io.Writer
	Mask  MaskFunc
	OnRow func(cols []string, vals []string, maskedCount int)

	// BinaryNext client tarafından (WatchClient) set edilir: bir sonraki sonuç
	// seti prepared-statement (binary) mi? Binary satırlar text sanılıp
	// bozulmasın diye maskelenmez, aynen geçirilir.
	BinaryNext *atomic.Bool

	// PrepareNext client tarafından set edilir: bir sonraki sunucu yanıtı bir
	// COM_STMT_PREPARE yanıtı mı (H3)? Öyleyse yanıt, sonuç seti DEĞİL param+kolon
	// TANIMLARIDIR; bunlar sonuç seti sanılıp durum makinesini kaydırmasın diye
	// atlanır.
	PrepareNext *atomic.Bool

	// FetchNext client tarafından set edilir: bir sonraki yanıt bir COM_STMT_FETCH
	// (server-side cursor) yanıtı mı (D-1)? Cursor yanıtı kolon-sayısı öneki OLMADAN
	// doğrudan binary satırlar döndürür; durum makinesi bunları güvenle çerçeveleyip
	// maskeleyemez. SESSİZ SIZMASIN diye fail-open sinyali verilir (strict'te kapatılır).
	// Tam cursor maskeleme gelecek iştir (kolonları cursor-açan EXECUTE'tan taşımak).
	FetchNext *atomic.Bool

	// ReAuthNext client tarafından set edilir: bir sonraki yanıt akış-ortası yeniden
	// kimlik doğrulama mı (COM_CHANGE_USER, D-2)? Öyleyse sunucu auth-switch (0xFE) +
	// AuthMoreData (0x01) + OK/ERR döndürür; bunlar sonuç seti sanılırsa (0x01 →
	// "1 kolonlu set") durum makinesi kayar ve SONRAKİ gerçek sorgu maskelenemez.
	// Bayrak set edilince Processor auth fazına döner (0x00/0xff'e kadar bekler).
	ReAuthNext *atomic.Bool

	// G-02: Strict true ise binary sonuç setleri (maskelenemeyen) geçirilmez,
	// bağlantı kapatılır. OnFailOpen, binary satır geçişinde çağrılır (gözlem).
	Strict     bool
	OnFailOpen func()

	ph              phase
	colsRemaining   int
	defsRemaining   int // H3: PREPARE yanıtında atlanacak tanım paketi sayısı
	cols            []string
	colTypes        []byte // kolon tiplerini binary çözümü için saklar
	binaryRS        bool   // içinde bulunulan sonuç seti binary mi
	strictViolation bool   // strict modda kapatma sinyali
}

var errFailClosed = errors.New("myproto: strict mod — binary sonuç seti, bağlantı kapatıldı")

func (p *Processor) Feed(chunk []byte) error {
	p.buf = append(p.buf, chunk...)
	for {
		if len(p.buf) < 4 { // 3 (uzunluk) + 1 (sıra no) başlık
			return nil
		}
		plen := int(p.buf[0]) | int(p.buf[1])<<8 | int(p.buf[2])<<16
		total := 4 + plen
		if plen > maxMsgLen { // G-06: aşırı büyük paket -> bağlantıyı kapat
			return errMsgTooLarge
		}
		if len(p.buf) < total {
			return nil // kısmi paket
		}
		pkt := p.buf[:total]
		p.process(pkt)
		if p.strictViolation { // strict mod: sızıntı paketini iletmeden kapat
			return errFailClosed
		}
		if err := p.write(pkt); err != nil {
			return err
		}
		p.buf = p.buf[total:]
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

// stripCompression MySQL initial handshake (greeting) paketinden CLIENT_COMPRESS
// (0x20) ve CLIENT_ZSTD_COMPRESSION_ALGORITHM (1<<26) yetenek bitlerini temizler.
// H4: sunucu sıkıştırmayı desteklemiyor gibi görünür -> uyumlu istemci sıkıştırma
// müzakere etmez. Aksi halde sıkıştırılmış paketler framer'da parse edilemez ve
// tüm sonuç seti maskesiz sızar. Yalnız bit temizleme -> paket uzunluğu değişmez.
func stripCompression(body []byte) {
	if len(body) < 2 || body[0] != 0x0a {
		return
	}
	i := 1
	for i < len(body) && body[i] != 0 { // server_version (null-terminated) atla
		i++
	}
	i++                   // null sonlandırıcı
	i += 13               // connid(4) + auth-data-1(8) + filler(1)
	if i+2 <= len(body) { // düşük yetenek bayrakları (2 byte, LE)
		body[i] &^= 0x20 // CLIENT_COMPRESS = bit 5, düşük byte'ta
	}
	up := i + 2 + 1 + 2 // lower(2) + charset(1) + status(2) -> üst bayraklar
	if up+2 <= len(body) {
		body[up+1] &^= 0x04 // CLIENT_ZSTD (1<<26) = üst 2 byte'ın yüksek byte'ında bit 2
	}
}

func (p *Processor) process(pkt []byte) {
	body := pkt[4:]
	if len(body) == 0 {
		return
	}
	b0 := body[0]

	switch p.ph {
	case phaseAuth:
		// Greeting (0x0a): sunucunun ilan ettiği sıkıştırma yeteneklerini kırp
		// (H4). Auth OK(0x00)/ERR(0xff) -> komut fazı.
		if b0 == 0x0a {
			stripCompression(body)
		}
		if b0 == 0x00 || b0 == 0xff {
			p.ph = phaseIdle
		}

	case phaseIdle:
		// D-2: COM_CHANGE_USER sonrası yeniden-auth başladı. Sunucu auth-switch/
		// AuthMoreData/OK/ERR döndürür; bunları sonuç seti sanmamak için auth fazına
		// dön (phaseAuth 0x00/0xff'e kadar ara paketleri güvenle geçirir).
		if p.ReAuthNext != nil && p.ReAuthNext.Load() {
			p.ReAuthNext.Store(false)
			p.ph = phaseAuth
			break
		}
		// D-1: COM_STMT_FETCH (server-side cursor) yanıtı. Kolon-sayısı öneki YOKtur;
		// doğrudan binary satırlar + sonlandırıcı EOF/OK/ERR gelir. Durum makinesi bu
		// satırları güvenle çerçeveleyip maskeleyemediğinden, her satır için fail-open
		// sinyali verilir (strict'te bağlantı kapatılır) — sessiz sızıntı yerine
		// gözlemlenebilir/kapatılabilir. EOF(0xfe,<9)/ERR(0xff) cursor batch'ini bitirir.
		if p.FetchNext != nil && p.FetchNext.Load() {
			isEnd := (b0 == 0xfe && len(body) < 9) || b0 == 0xff
			if isEnd {
				p.FetchNext.Store(false) // batch bitti; sonraki FETCH yeniden işaretler
			} else if p.OnFailOpen != nil || p.Strict {
				if p.OnFailOpen != nil {
					p.OnFailOpen()
				}
				if p.Strict {
					p.strictViolation = true
				}
			}
			break
		}
		// H3: bir sonraki yanıt COM_STMT_PREPARE yanıtıysa -> sonuç seti DEĞİL,
		// param+kolon tanımlarıdır; kaydırmayı önlemek için özel ele al.
		if p.PrepareNext != nil && p.PrepareNext.Load() {
			p.PrepareNext.Store(false)
			// COM_STMT_PREPARE_OK: 0x00 stmt_id(4) num_cols(2) num_params(2) ...
			if len(body) >= 9 && b0 == 0x00 {
				numCols := int(body[5]) | int(body[6])<<8
				numParams := int(body[7]) | int(body[8])<<8
				p.defsRemaining = numCols + numParams
				if p.defsRemaining > 0 {
					p.ph = phasePrepareDefs
				}
			}
			break // yanıt aynen geçer (metadata, maskeleme yok)
		}
		// Yanıt başlangıcı. OK/LOCAL-INFILE/EOF/ERR -> tek paket, Idle kal.
		// Aksi halde lenenc kolon sayısı -> sonuç seti başlıyor.
		switch b0 {
		case 0x00, 0xfb, 0xfe, 0xff:
			// tek paketlik yanıt
		default:
			if cnt, _, ok := readLenenc(body); ok && cnt > 0 && cnt < 65536 { // L5: sınır 64K kolon
				p.colsRemaining = int(cnt)
				p.cols = p.cols[:0]
				p.colTypes = p.colTypes[:0]
				p.binaryRS = p.BinaryNext != nil && p.BinaryNext.Load()
				p.ph = phaseColumnDefs
			}
		}

	case phasePrepareDefs:
		// H3: PREPARE yanıtının param-def ve kolon-def paketlerini atla (metadata,
		// maskeleme yok). Ara EOF paketleri (klasik protokol, 0xFE/5 byte) sayılmaz.
		if !(b0 == 0xfe && len(body) == 5) {
			p.defsRemaining--
		}
		if p.defsRemaining <= 0 {
			p.ph = phaseIdle
		}

	case phaseColumnDefs:
		name, mtype, ok := parseColumnDef(body)
		if ok {
			p.cols = append(p.cols, name)
			p.colTypes = append(p.colTypes, mtype)
		} else {
			name, _ = parseColumnName(body)
			p.cols = append(p.cols, name)
			p.colTypes = append(p.colTypes, 253) // fallback to MYSQL_TYPE_VAR_STRING
		}
		p.colsRemaining--
		if p.colsRemaining <= 0 {
			p.ph = phaseRowsFirst
		}

	case phaseRowsFirst:
		// Sonuç setinin ilk satır-fazı paketi. Klasik protokolde (deprecate_eof
		// KAPALI) kolon-def'lerden sonra bir ara EOF (0xFE/5 byte) gelir; onu
		// tüketip satırları bekleriz (M5). deprecate_eof'ta ise sıfır-satırlı sonuç
		// setinin sonlandırıcı OK'i (0xFE, ≥7 byte) burada biter (M6).
		switch {
		case b0 == 0xff: // ERR
			p.ph = phaseIdle
			p.binaryRS = false
		case b0 == 0xfe && len(body) == 5: // klasik ara EOF -> satırları bekle
			p.ph = phaseRows
		case b0 == 0xfe && len(body) < 0xffffff: // deprecate_eof: sıfır-satır sonlandırıcı
			p.ph = phaseIdle
			p.binaryRS = false
		default: // ilk gerçek satır
			p.processRow(body)
			p.ph = phaseRows
		}

	case phaseRows:
		// Sonuç seti sonu: 0xFE başlıklı OK/EOF (tam-paket olmayan; session-state
		// taşıyan ≥9-byte OK dahil, M6) veya ERR(0xff). Satırın ilk byte'ı 0xFE
		// olamaz (lenenc 8-byte demek olurdu -> tek pakete sığmaz).
		if (b0 == 0xfe && len(body) < 0xffffff) || b0 == 0xff {
			p.ph = phaseIdle
			p.binaryRS = false
		} else {
			p.processRow(body)
		}
	}
}

// processRow bir sonuç satırını (text ya da binary) maskeler ve fail-open/strict
// sinyalini yönetir.
func (p *Processor) processRow(body []byte) {
	if !p.binaryRS {
		p.maskRow(body) // text satır
		return
	}
	if !p.maskBinaryRow(body) { // binary satır maskelenemedi -> fail-open
		if p.OnFailOpen != nil {
			p.OnFailOpen()
		}
		if p.Strict {
			p.strictViolation = true
		}
	}
}

// maskRow text-protocol bir satırdaki length-encoded değerleri YERİNDE maskeler.
func (p *Processor) maskRow(body []byte) {
	off := 0
	vals := make([]string, 0, len(p.cols))
	maskedCount := 0

	for i := 0; off < len(body); i++ {
		if body[off] == 0xfb { // NULL
			vals = append(vals, "NULL")
			off++
			continue
		}
		n, hdr, ok := readLenenc(body[off:])
		if !ok {
			return
		}
		// G-16: taşan/aşırı uzunluk -> güvenli çık (int taşması & panik önleme).
		if n > uint64(len(body)) {
			return
		}
		vstart := off + hdr
		vend := vstart + int(n)
		if vend > len(body) || vend < vstart {
			return
		}
		cell := body[vstart:vend] // paket içindeki değer byte'ları
		col := ""
		if i < len(p.cols) {
			col = p.cols[i]
		}
		if p.Mask != nil {
			if masked, ok := p.Mask(col, string(cell)); ok && len(masked) == len(cell) {
				copy(cell, masked) // yerinde, aynı uzunluk
				maskedCount++
			}
		}
		vals = append(vals, string(cell))
		off = vend
	}

	if p.OnRow != nil {
		p.OnRow(p.cols, vals, maskedCount)
	}
}

// parseColumnName kolon tanımı paketinden kolon adını çıkarır.
// Alanlar (lenenc string): catalog, schema, table, org_table, NAME, org_name, ...
func parseColumnName(body []byte) (string, bool) {
	off := 0
	for i := 0; i < 4; i++ { // catalog, schema, table, org_table atla
		n, hdr, ok := readLenenc(body[off:])
		if !ok || n > uint64(len(body)) { // G-16: taşma koruması
			return "", false
		}
		off += hdr + int(n)
		if off > len(body) || off < 0 {
			return "", false
		}
	}
	n, hdr, ok := readLenenc(body[off:]) // name
	if !ok || n > uint64(len(body)) {    // G-16: taşma koruması
		return "", false
	}
	s := off + hdr
	e := s + int(n)
	if e > len(body) || e < s {
		return "", false
	}
	return string(body[s:e]), true
}

// readLenenc bir length-encoded integer okur. Döner: (değer, başlık byte sayısı, ok).
//
//	0x00..0xFA -> değerin kendisi (1 byte)
//	0xFC       -> sonraki 2 byte (LE)
//	0xFD       -> sonraki 3 byte (LE)
//	0xFE       -> sonraki 8 byte (LE)
//	0xFB       -> NULL (burada geçersiz; çağıran ayrıca ele alır)
func readLenenc(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfb:
		return 0, 0, false
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8, 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		v := uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16 | uint64(b[4])<<24 |
			uint64(b[5])<<32 | uint64(b[6])<<40 | uint64(b[7])<<48 | uint64(b[8])<<56
		return v, 9, true
	default:
		return uint64(b[0]), 1, true
	}
}

// WatchClient, client->server yönünü ŞEFFAF kopyalar; bu sırada komut paketlerini
// izleyip prepared-statement (binary) sonuç seti beklendiğinde binaryNext'i
// işaretler. Böylece sunucu tarafındaki Processor, binary satırları text sanıp
// bozmaz — onları maskelemeden geçirir.
func WatchClient(dst io.Writer, src io.Reader, binaryNext, prepareNext, fetchNext, reAuthNext *atomic.Bool) (int64, error) {
	var pending []byte
	var skip int64 // D-4: atlanacak büyük-paket gövde byte'ı
	tmp := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := src.Read(tmp)
		if n > 0 {
			if _, werr := dst.Write(tmp[:n]); werr != nil { // önce şeffaf iletim
				return total, werr
			}
			total += int64(n)
			pending, skip = scanCommands(append(pending, tmp[:n]...), skip, binaryNext, prepareNext, fetchNext, reAuthNext)
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

// scanCommands tamamlanan client paketlerini gezer; komut fazı paketlerinde
// (sıra no 0) komut byte'ına göre bayrakları günceller. Kalan kısmi tamponu ve
// atlanacak byte sayısını (skip) döndürür.
//
// D-4: yalnız komut byte'ı (buf[4]) gerektiğinden, büyük komut paketlerinin (INSERT/
// LOAD DATA, 64MB'a kadar) TAMAMI biriktirilmez — komut işlendikten sonra gövdenin
// kalanı `skip` ile atlanır (bellek DoS önleme). Çağıran skip'i sonraki çağrıya taşır.
func scanCommands(buf []byte, skip int64, binaryNext, prepareNext, fetchNext, reAuthNext *atomic.Bool) ([]byte, int64) {
	// Önceki paketten kalan gövde byte'larını at.
	if skip > 0 {
		if int64(len(buf)) <= skip {
			return nil, skip - int64(len(buf))
		}
		buf = buf[skip:]
		skip = 0
	}
	for {
		if len(buf) < 4 {
			return buf, 0
		}
		plen := int(buf[0]) | int(buf[1])<<8 | int(buf[2])<<16
		total := 4 + plen
		if plen > 64<<20 {
			return nil, 0 // anlamsız -> tamponu at
		}
		if buf[3] == 0 && plen >= 1 { // komut fazı: sıra no 0, gövdenin ilk byte'ı komut
			if len(buf) < 5 {
				return buf, 0 // komut byte'ını (buf[4]) bekle
			}
			switch buf[4] {
			case 0x17: // COM_STMT_EXECUTE -> binary sonuç seti
				binaryNext.Store(true)
			case 0x1c: // COM_STMT_FETCH -> server-side cursor batch (D-1)
				if fetchNext != nil {
					fetchNext.Store(true)
				}
			case 0x11: // COM_CHANGE_USER -> akış-ortası yeniden auth (D-2)
				if reAuthNext != nil {
					reAuthNext.Store(true)
				}
				binaryNext.Store(false)
			case 0x16: // COM_STMT_PREPARE -> yanıt param+kolon tanımlarıdır (H3)
				if prepareNext != nil {
					prepareNext.Store(true)
				}
				binaryNext.Store(false)
			default: // COM_QUERY ve diğer tüm komutlar text/tek-paket üretir
				// L4: bayat binaryNext'i sıfırla — yalnız EXECUTE'un HEMEN ardından
				// gelen sonuç seti binary'dir; başka komut geldiğinde bayrak düşer.
				binaryNext.Store(false)
			}
		}
		// Paketi atla; tam gelmediyse kalanı skip'e devret (D-4: biriktirme).
		if len(buf) < total {
			return nil, int64(total - len(buf))
		}
		buf = buf[total:]
	}
}

func parseColumnDef(body []byte) (string, byte, bool) {
	off := 0
	var strings [6]string
	for i := 0; i < 6; i++ {
		if off >= len(body) {
			return "", 0, false
		}
		n, hdr, ok := readLenenc(body[off:])
		if !ok || n > uint64(len(body)) { // G-16: taşma koruması (int taşması & panik önleme)
			return "", 0, false
		}
		end := off + hdr + int(n)
		if end > len(body) || end < off {
			return "", 0, false
		}
		strings[i] = string(body[off+hdr : end])
		off = end
	}
	name := strings[4]

	if off+1 > len(body) {
		return name, 0, false
	}
	fixedLen := body[off]
	off += 1

	if fixedLen == 0x0c {
		if off+7 > len(body) {
			return name, 0, false
		}
		mysqlType := body[off+6]
		return name, mysqlType, true
	}

	return name, 0, false
}

// maskNumericCell H2/M4: binary sonuç setinde sayısal (int) bir PII kolonunu
// maskeler. Değer little-endian tamsayı olarak okunur, ondalık string'e çevrilir;
// kolon bir PII kolonuysa (KOLON-ADI kuralı) hücre 0'lanır — aynı byte genişliği
// korunur, değer 0 olur (geçerli sayı, sızıntı yok). Döndürür: (görüntülenecek
// ondalık/maskeli değer, maskelendi mi).
//
// ÖNEMLİ: sayısal kolonlarda YALNIZ kolon-adı kuralı uygulanır, DEĞER-TARAMASI
// DEĞİL. Her tamsayı "sade sayı" olduğundan değer-taraması ID/tutar/tarih gibi
// meşru sayıları (~%10'u Luhn'dan geçer, 5'le başlayan 10-hane telefon sanılır)
// yanlışlıkla sıfırlardı. Mask(col, "") boş değerle çağrılır: değer-taraması ""
// için None döner, böylece yalnız kolon kuralı (ve rol politikası) etkili olur.
func (p *Processor) maskNumericCell(cell []byte, col string) (string, bool) {
	var v uint64
	for i := len(cell) - 1; i >= 0; i-- {
		v = v<<8 | uint64(cell[i]) // little-endian
	}
	dec := strconv.FormatUint(v, 10)
	if p.Mask != nil {
		if _, ok := p.Mask(col, ""); ok { // yalnız kolon-adı kuralı
			for i := range cell {
				cell[i] = 0
			}
			return "0", true
		}
	}
	return dec, false
}

func (p *Processor) maskBinaryRow(body []byte) bool {
	if len(body) < 1 {
		return false
	}
	if body[0] != 0x00 { // binary row header must be 0x00
		return false
	}
	numCols := len(p.cols)
	if len(p.colTypes) < numCols {
		return false
	}
	bitmapLen := (numCols + 7 + 2) / 8
	if len(body) < 1+bitmapLen {
		return false
	}
	nullBitmap := body[1 : 1+bitmapLen]
	off := 1 + bitmapLen

	vals := make([]string, numCols)
	maskedCount := 0

	for i := 0; i < numCols; i++ {
		bytePos := (i + 2) / 8
		bitPos := (i + 2) % 8
		if nullBitmap[bytePos]&(1<<bitPos) != 0 {
			vals[i] = "NULL"
			continue
		}

		t := p.colTypes[i]
		switch t {
		case 1: // TINY, 1 byte (int)
			if off+1 > len(body) {
				return false
			}
			dec, masked := p.maskNumericCell(body[off:off+1], p.cols[i])
			vals[i] = dec
			if masked {
				maskedCount++
			}
			off += 1
		case 2, 13: // SHORT, YEAR, 2 bytes (int)
			if off+2 > len(body) {
				return false
			}
			dec, masked := p.maskNumericCell(body[off:off+2], p.cols[i])
			vals[i] = dec
			if masked {
				maskedCount++
			}
			off += 2
		case 3, 9: // LONG, INT24, 4 bytes (int)
			if off+4 > len(body) {
				return false
			}
			dec, masked := p.maskNumericCell(body[off:off+4], p.cols[i])
			vals[i] = dec
			if masked {
				maskedCount++
			}
			off += 4
		case 8: // LONGLONG, 8 bytes (int)
			if off+8 > len(body) {
				return false
			}
			dec, masked := p.maskNumericCell(body[off:off+8], p.cols[i])
			vals[i] = dec
			if masked {
				maskedCount++
			}
			off += 8
		case 4: // FLOAT, 4 bytes (kayan nokta -> maskeleme yok, atla)
			if off+4 > len(body) {
				return false
			}
			off += 4
		case 5: // DOUBLE, 8 bytes (kayan nokta -> maskeleme yok, atla)
			if off+8 > len(body) {
				return false
			}
			off += 8
		case 7, 10, 12, 14: // timestamp, date, datetime, newdate (lenenc datetime)
			if off+1 > len(body) {
				return false
			}
			l := int(body[off])
			off += 1
			if off+l > len(body) {
				return false
			}
			off += l
		case 11: // time (lenenc time)
			if off+1 > len(body) {
				return false
			}
			l := int(body[off])
			off += 1
			if off+l > len(body) {
				return false
			}
			off += l
		case 0, 15, 16, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255: // string-like (lenenc)
			if off >= len(body) {
				return false
			}
			n, hdr, ok := readLenenc(body[off:])
			if !ok || n > uint64(len(body)) { // G-16: taşma koruması
				return false
			}
			vstart := off + hdr
			vend := vstart + int(n)
			if vend > len(body) || vend < vstart {
				return false
			}
			cell := body[vstart:vend]
			col := p.cols[i]
			if p.Mask != nil {
				if masked, ok := p.Mask(col, string(cell)); ok && len(masked) == len(cell) {
					copy(cell, masked)
					maskedCount++
				}
			}
			vals[i] = string(cell)
			off = vend
		default:
			// unknown type, fail-open
			return false
		}
	}

	if p.OnRow != nil {
		p.OnRow(p.cols, vals, maskedCount)
	}
	return true
}
