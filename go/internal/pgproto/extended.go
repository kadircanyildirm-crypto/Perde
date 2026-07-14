// extended.go — PostgreSQL GENİŞLETİLMİŞ SORGU protokolünde (Parse/Bind/
// Describe/Execute) istemci tarafını izleyen durum makinesi.
//
// # Neden gerekli (M1)
//
// Genişletilmiş protokolde sunucu RowDescription'ı YALNIZ bir Describe isteğine
// yanıt olarak gönderir. Sürücüler prepared statement'ı bir kere Parse+Describe
// edip önbelleğe alır; sonraki çalıştırmalar sadece Bind+Execute'tur. Yani
// DataRow'lar RowDescription OLMADAN gelir. Processor tek başına "en son gördüğü"
// RowDescription'a dayandığından, o bilgi bir ÖNCEKİ sorgudan kalma (bayat)
// olabilir: yanlış kolona maske uygulanır ya da PII kaçar.
//
// # İkinci sorun: format kodları (C4'ün kör noktası)
//
// Describe('S') (statement) yanıtındaki RowDescription'da format kodları HER ZAMAN
// 0'dır (text) — çünkü gerçek format Bind'da belirlenir ve Describe anında henüz
// bilinmez. Dolayısıyla "RowDescription format kodunu oku" yaklaşımı, Bind'ı
// binary isteyen istemcilerde binary satırı TEXT sanar. Yetkili kaynak Bind
// mesajının sonuç format kodlarıdır — burada onu izliyoruz.
//
// # Çözüm
//
//	Parse(stmt)           -> stmt önbelleği geçersizleşir
//	Describe('S', stmt)   -> yanıt RowDescription => kolonlar stmt adına önbelleklenir
//	Bind(portal, stmt)    -> portal->stmt eşlemesi + SONUÇ FORMAT KODLARI (yetkili)
//	Execute(portal)       -> DataRow'lar bu portala aittir => kolonlar portal->stmt
//	                         zincirinden çözülür (bayat veri KULLANILMAZ)
//
// Çözülemezse bayat kolonlara düşmek yerine kolon adları BOŞ geçilir: kolon-adı
// kuralları atlanır ama checksum'lı PII (TC/kart/IBAN/e-posta) değer taramasıyla
// yine maskelenir (degraded mod, gözlemlenebilir).
package pgproto

import (
	"bytes"
	"encoding/binary"
	"io"
	"sync"
)

// maxCacheEntries: statement/portal önbelleği üst sınırı (bellek DoS önleme).
// Aşılırsa yeni girdi önbelleklenmez -> çözüm başarısız olur -> degraded mod
// (güvenli taraf), bellek büyümez.
const maxCacheEntries = 1024

// maxPending: yanıt bekleyen istek kuyruğu üst sınırı. Aşılırsa izleme sıfırlanır
// (yine degraded moda düşülür, bellek büyümez).
const maxPending = 4096

// opKind — istemci isteğinin, sunucudan beklenen yanıtla eşleştirilmesi için.
type opKind uint8

const (
	opQuery          opKind = iota // 'Q' basit sorgu: sunucu her sonuç seti için RowDescription yollar
	opDescribeStmt                 // 'D'+'S' — yanıt RowDescription; FORMAT kodları yanıltıcı (hep text)
	opDescribePortal               // 'D'+'P' — yanıt RowDescription; format kodları gerçek
	opExecute                      // 'E' — yanıt DataRow*
	opSync                         // 'S' — Sync sınırı: bir ReadyForQuery TÜKETİR (pipeline)
)

// isBoundary: bu op bir ReadyForQuery ('Z') üreten sınır mı? Simple query ('Q')
// ve Sync ('S') her biri KENDİ RFQ'sini üretir. Pipeline'da (Y1) bir RFQ yalnız
// KENDİ sınırına kadarki op'ları temizlemeli — tüm kuyruğu DEĞİL.
func (o opKind) isBoundary() bool { return o == opQuery || o == opSync }

type pendingOp struct {
	kind opKind
	name string // describe: statement/portal adı · execute: portal adı
	// portal: opExecute/opDescribePortal için, isteğin GÖNDERİLDİĞİ ANDAKİ portal
	// anlık görüntüsü (immutable pointer). İsimle (`e.portals[name]`) sonradan
	// çözmek YANLIŞTIR: unnamed portal ("") pipelining ile yeniden Bind edilirse
	// map güncellenir ve bu isteğin satırları YANLIŞ portalı görür (desync).
	portal *portalInfo
}

type stmtInfo struct {
	cols  []string
	types []uint32
}

type portalInfo struct {
	stmt    string
	formats []int16 // Bind'daki sonuç format kodları — binary kararının YETKİLİ kaynağı
}

// RowInfo bir DataRow için çözülen bağlam.
type RowInfo struct {
	Cols    []string // boş olabilir (Exact=false): yalnız değer taraması yapılır
	Types   []uint32
	Formats []int16 // Bind'dan gelen KOLON BAZINDA sonuç format kodları (yetkili)
	UseLast bool    // basit sorgu: Processor'ın son RowDescription'ı yetkilidir
	Exact   bool    // kolon adı/tipi kesin mi
}

// ExtState, client->server yönünü izleyen paylaşımlı durum. İki goroutine
// (izleyici yazar, Processor okur) eriştiğinden mutex korumalıdır.
type ExtState struct {
	mu      sync.Mutex
	stmts   map[string]*stmtInfo
	portals map[string]*portalInfo
	pending []pendingOp
}

func NewExtState() *ExtState {
	return &ExtState{stmts: map[string]*stmtInfo{}, portals: map[string]*portalInfo{}}
}

// WatchClient, client->server yönünü ŞEFFAF kopyalar ve bu sırada genişletilmiş
// protokol mesajlarını izler.
//
// Sıralama kritik: mesaj önce PARSE EDİLİR, sonra sunucuya iletilir. Tersi olsaydı
// sunucu yanıtı, isteği kuyruğa yazmamızdan önce s2c goroutine'ine ulaşabilirdi
// (yarış) — kuyruk boş görünür, gereksiz degraded moda düşerdik. Kısmi mesajın
// byte'ları iletilir ama sunucu tamamlanmadan yanıt üretemez; tamamlayan byte'lar
// gelince yine iletimden ÖNCE parse edilir.
func WatchClient(dst io.Writer, src io.Reader, ext *ExtState) (int64, error) {
	var pending []byte
	tmp := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := src.Read(tmp)
		if n > 0 {
			if ext != nil {
				// Önce durum. Tampon YERİNDE sıkıştırılır (kuyruk dilimine yeniden
				// atama yerine copy): kapasite korunur, okuma başına tahsis olmaz.
				pending = append(pending, tmp[:n]...)
				consumed := ext.scanFrontend(pending)
				pending = pending[:copy(pending, pending[consumed:])]
			}
			if _, werr := dst.Write(tmp[:n]); werr != nil { // sonra şeffaf iletim
				return total, werr
			}
			total += int64(n)
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

// scanFrontend tamamlanan istemci mesajlarını işler ve TÜKETİLEN byte sayısını
// döndürür (çağıran tamponu yerinde sıkıştırır → tahsis olmaz).
// Frontend mesaj formatı backend ile aynı: | tip(1) | uzunluk(4, kendisi dahil) | gövde |
func (e *ExtState) scanFrontend(buf []byte) int {
	off := 0
	for {
		rem := buf[off:]
		if len(rem) < 5 {
			return off
		}
		length := binary.BigEndian.Uint32(rem[1:5])
		if length < 4 || length > maxMsgLen { // anlamsız -> izlemeyi bırak (degraded, güvenli)
			e.reset()
			return len(buf)
		}
		total := 1 + int(length)
		if len(rem) < total {
			return off
		}
		e.onFrontend(rem[0], rem[5:total])
		off += total
	}
}

func (e *ExtState) reset() {
	e.mu.Lock()
	e.pending = nil
	e.mu.Unlock()
}

// cstr null-sonlandırmalı string okur; (değer, tüketilen byte, ok) döndürür.
func cstr(b []byte) (string, int, bool) {
	z := bytes.IndexByte(b, 0)
	if z < 0 {
		return "", 0, false
	}
	return string(b[:z]), z + 1, true
}

func (e *ExtState) onFrontend(typ byte, body []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()

	switch typ {
	case 'Q': // basit sorgu: sunucu RowDescription gönderir (yetkili)
		e.push(pendingOp{kind: opQuery})
	case 'S': // Sync: pipeline'da bir sonraki ReadyForQuery'nin sınırı (Y1)
		e.push(pendingOp{kind: opSync})
	case 'P': // Parse: stmtAdı\0 sorgu\0 ...  -> aynı adın eski kolonları geçersiz
		if name, _, ok := cstr(body); ok {
			delete(e.stmts, name)
		}
	case 'B': // Bind: portal->stmt eşlemesi + sonuç format kodları
		e.onBind(body)
	case 'D': // Describe: ('S'|'P') ad\0
		if len(body) < 1 {
			return
		}
		name, _, ok := cstr(body[1:])
		if !ok {
			return
		}
		if body[0] == 'S' {
			e.push(pendingOp{kind: opDescribeStmt, name: name})
		} else {
			// Portal snapshot'ı ŞİMDİ yakalanır (sonraki Bind reuse'una karşı).
			e.push(pendingOp{kind: opDescribePortal, name: name, portal: e.portals[name]})
		}
	case 'E': // Execute: portalAdı\0 maxRows(4)
		if name, _, ok := cstr(body); ok {
			// Portal snapshot'ı ŞİMDİ yakalanır: unnamed portal ("") pipelining ile
			// yeniden Bind edilirse bu Execute yine DOĞRU portalı görür (desync yok).
			e.push(pendingOp{kind: opExecute, name: name, portal: e.portals[name]})
		}
	case 'C': // Close: ('S'|'P') ad\0
		if len(body) < 1 {
			return
		}
		name, _, ok := cstr(body[1:])
		if !ok {
			return
		}
		if body[0] == 'S' {
			delete(e.stmts, name)
		} else {
			delete(e.portals, name)
		}
	}
}

func (e *ExtState) push(op pendingOp) {
	if len(e.pending) >= maxPending { // anlamsız birikme -> izlemeyi sıfırla
		e.pending = nil
		return
	}
	e.pending = append(e.pending, op)
}

// onBind Bind mesajını parse eder. Gövde:
//
//	portal\0 stmt\0 nParamFmt(2) [fmt(2)]... nParam(2) [uzunluk(4) veri]...
//	nResultFmt(2) [fmt(2)]...
//
// Parse edilemezse portal KAYDEDİLMEZ -> Execute çözülemez -> degraded (güvenli).
func (e *ExtState) onBind(body []byte) {
	portal, off, ok := cstr(body)
	if !ok {
		return
	}
	stmt, n, ok := cstr(body[off:])
	if !ok {
		return
	}
	off += n

	if off+2 > len(body) {
		return
	}
	npf := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + npf*2 // parametre format kodlarını atla

	if off+2 > len(body) {
		return
	}
	np := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	for i := 0; i < np; i++ { // parametre değerlerini atla
		if off+4 > len(body) {
			return
		}
		l := int32(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if l == -1 { // NULL
			continue
		}
		// A-D2: int64 karşılaştırma 32-bit'te off+int(l) sarmasını önler.
		if l < 0 || int64(off)+int64(l) > int64(len(body)) {
			return
		}
		off += int(l)
	}

	if off+2 > len(body) {
		return
	}
	nrf := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	formats := make([]int16, 0, nrf)
	for i := 0; i < nrf; i++ {
		if off+2 > len(body) {
			return
		}
		formats = append(formats, int16(binary.BigEndian.Uint16(body[off:off+2])))
		off += 2
	}

	if _, exists := e.portals[portal]; !exists && len(e.portals) >= maxCacheEntries {
		return // sınır: kaydetme -> degraded (bellek büyümez)
	}
	e.portals[portal] = &portalInfo{stmt: stmt, formats: formats}
}

// NoteRowDescription: sunucudan RowDescription geldi. Sıradaki describe isteğiyle
// eşleştirip kolonları statement önbelleğine yazar.
//
// Dönüş formatAuthoritative=false ise RowDescription'ın FORMAT kodlarına
// GÜVENİLMEMELİDİR: Describe('S') yanıtında formatlar Bind'dan önce bilinmediği
// için sunucu hep 0 (text) raporlar. Binary kararı Execute anında Bind'dan alınır.
func (e *ExtState) NoteRowDescription(cols []string, types []uint32) (formatAuthoritative bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.pending) == 0 {
		return true
	}
	switch op := e.pending[0]; op.kind {
	case opQuery: // basit sorgu: kuyrukta kalır ('Z' temizler), RowDescription yetkili
		return true
	case opDescribeStmt:
		e.pending = e.pending[1:]
		e.cache(op.name, cols, types)
		return false // format kodları yanıltıcı
	case opDescribePortal:
		e.pending = e.pending[1:]
		if op.portal != nil { // Describe anındaki snapshot (reuse'a karşı)
			e.cache(op.portal.stmt, cols, types)
		}
		return true // portal bind edilmiş: formatlar gerçek
	default: // beklenmeyen sıra: kuyruğu bozma, yetkili say
		return true
	}
}

func (e *ExtState) cache(stmt string, cols []string, types []uint32) {
	if _, exists := e.stmts[stmt]; !exists && len(e.stmts) >= maxCacheEntries {
		return // sınır: önbellekleme -> degraded (bellek büyümez)
	}
	e.stmts[stmt] = &stmtInfo{cols: cols, types: types}
}

// NoteNoData: 'n' (NoData) geldi — describe isteği sonuç seti üretmiyor.
func (e *ExtState) NoteNoData() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.pending) > 0 {
		if k := e.pending[0].kind; k == opDescribeStmt || k == opDescribePortal {
			e.pending = e.pending[1:]
		}
	}
}

// NoteExecuteDone: 'C'/'s'/'I' (CommandComplete/PortalSuspended/EmptyQuery) geldi.
// Basit sorgu ('Q') çok sonuç seti üretebildiğinden kuyrukta bırakılır; onu 'Z' temizler.
func (e *ExtState) NoteExecuteDone() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.pending) > 0 && e.pending[0].kind == opExecute {
		e.pending = e.pending[1:]
	}
}

// NoteReadyForQuery: 'Z' — bir yanıt bloğunun sonu. Kuyruğun BAŞINDAN itibaren
// İLK sınıra (opQuery veya opSync) KADAR ve o sınır DAHİL temizler (Y1).
//
// Neden tüm kuyruğu değil: pipeline modunda (libpq PQpipeline, node-postgres...)
// birden çok batch tek seferde kuyruğa girer. İlk batch'in RFQ'si tüm kuyruğu
// silerse SONRAKİ batch'lerin op'ları kaybolur -> onların DataRow'ları degraded
// olur (ve binary formatta sızabilir). Her RFQ yalnız kendi sınırını tüketmeli.
//
// Hata (ErrorResponse) sonrası da doğru: sunucu bir sonraki Sync'e kadar atar ve
// tek RFQ döner; o Sync sınırına kadar olan op'lar temizlenir, kendini onarır.
// Sınır bulunamazsa (desync) tüm kuyruk temizlenir (güvenli fallback).
func (e *ExtState) NoteReadyForQuery() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.pending {
		if e.pending[i].kind.isBoundary() {
			e.pending = e.pending[i+1:]
			return
		}
	}
	e.pending = nil // sınır yok -> güvenli fallback
}

// RowContext o an gelen DataRow'un bağlamını çözer.
// Exact=false -> kolonlar bilinmiyor: BAYAT VERİ KULLANILMAZ, yalnız değer taraması.
func (e *ExtState) RowContext() RowInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.pending) == 0 {
		return RowInfo{} // senkron kaybı -> degraded
	}
	switch op := e.pending[0]; op.kind {
	case opQuery:
		return RowInfo{UseLast: true, Exact: true}
	case opExecute:
		po := op.portal // Execute anındaki snapshot (isimle ÇÖZMEZ — reuse'a karşı)
		if po == nil {
			return RowInfo{} // portal bilinmiyor (Bind kaçtı) -> degraded
		}
		info := RowInfo{Formats: po.formats} // format: Bind'dan (yetkili kaynak)
		if si := e.stmts[po.stmt]; si != nil {
			info.Cols, info.Types, info.Exact = si.cols, si.types, true
		}
		return info // Exact=false: Describe hiç yapılmamış -> yalnız değer taraması
	}
	return RowInfo{}
}
