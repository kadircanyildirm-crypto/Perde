package pgproto

import (
	"bytes"
	"encoding/binary"
	"io"
	"sync"
	"testing"
)

// --- yardımcılar: sentetik FRONTEND (istemci->sunucu) mesajları ---

func feParse(stmt, query string) []byte {
	var body []byte
	body = append(body, stmt...)
	body = append(body, 0)
	body = append(body, query...)
	body = append(body, 0)
	body = append(body, 0, 0) // parametre tipi sayısı = 0
	return frame('P', body)
}

func feDescribe(kind byte, name string) []byte {
	body := []byte{kind} // 'S' = statement, 'P' = portal
	body = append(body, name...)
	body = append(body, 0)
	return frame('D', body)
}

// feBind: parametresiz Bind + verilen sonuç format kodları (nil -> hepsi text).
func feBind(portal, stmt string, resultFormats []int16) []byte {
	var body []byte
	body = append(body, portal...)
	body = append(body, 0)
	body = append(body, stmt...)
	body = append(body, 0)
	body = append(body, 0, 0) // parametre format kodu sayısı = 0
	body = append(body, 0, 0) // parametre sayısı = 0
	var nf [2]byte
	binary.BigEndian.PutUint16(nf[:], uint16(len(resultFormats)))
	body = append(body, nf[:]...)
	for _, f := range resultFormats {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(f))
		body = append(body, b[:]...)
	}
	return frame('B', body)
}

func feExecute(portal string) []byte {
	var body []byte
	body = append(body, portal...)
	body = append(body, 0)
	body = append(body, 0, 0, 0, 0) // maxRows = 0 (sınırsız)
	return frame('E', body)
}

func feClose(kind byte, name string) []byte {
	body := []byte{kind}
	body = append(body, name...)
	body = append(body, 0)
	return frame('C', body)
}

func feQuery(q string) []byte {
	body := append([]byte(q), 0)
	return frame('Q', body)
}

func feSync() []byte { return frame('S', nil) }

// beCommandComplete / beReady: sunucu tarafı akış sınırları.
func beCommandComplete() []byte { return frame('C', []byte("SELECT 1\x00")) }
func beReady() []byte           { return frame('Z', []byte{'I'}) }

// feedFE istemci mesajlarını izleyiciye (WatchClient) besler. Senkron: bytes.Reader
// EOF verince WatchClient tüm mesajları parse etmiş olarak döner.
func feedFE(t *testing.T, ext *ExtState, msgs ...[]byte) {
	t.Helper()
	var all []byte
	for _, m := range msgs {
		all = append(all, m...)
	}
	if _, err := WatchClient(io.Discard, bytes.NewReader(all), ext); err != nil {
		t.Fatal(err)
	}
}

// feedBE sunucu mesajlarını Processor'a besler.
func feedBE(t *testing.T, p *Processor, msgs ...[]byte) {
	t.Helper()
	for _, m := range msgs {
		if err := p.Feed(m); err != nil {
			t.Fatal(err)
		}
	}
}

// buildRowDescTyped: kolon adı + tip OID + format kodu belirtilebilen RowDescription.
// Sabit 18 byte alan: tabloOID(4)+kolonNo(2)+typeOID(4)+tipBoyut(2)+tipDeğiştirici(4)+format(2)
func buildRowDescTyped(cols []string, oids []uint32, format uint16) []byte {
	body := make([]byte, 2)
	binary.BigEndian.PutUint16(body, uint16(len(cols)))
	for i, c := range cols {
		body = append(body, c...)
		body = append(body, 0)
		field := make([]byte, 18)
		binary.BigEndian.PutUint32(field[6:10], oids[i])
		binary.BigEndian.PutUint16(field[16:18], format)
		body = append(body, field...)
	}
	return frame('T', body)
}

// PostgreSQL tip OID'leri (test okunabilirliği için).
const (
	oidInt4    = 23
	oidText    = 25
	oidVarchar = 1043
	oidBpchar  = 1042 // CHAR(n) — seed şemasında tc_kimlik bu tiptedir
)

// --- M1 testleri ---

// M1 ÇEKİRDEK: önbellekli prepared statement yeniden Execute edildiğinde sunucu
// RowDescription GÖNDERMEZ. Bayat kolon adları kullanılırsa YANLIŞ kolon maskelenir.
func TestM1CachedPrepareIgnoresStaleColumns(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Ext: ext}

	// 1) Sürücü "s_note"u hazırlar ve şeklini öğrenir (kolon: note) — sonra önbellekler.
	feedFE(t, ext, feParse("s_note", "select note from t"), feDescribe('S', "s_note"), feSync())
	feedBE(t, p, buildRowDesc([]string{"note"}), beReady())

	// 2) Araya BAŞKA bir sorgu girer (kolon: secret). Processor'ın gördüğü SON
	//    RowDescription artık budur — bayat veri kaynağı.
	feedFE(t, ext, feParse("s_sec", "select secret from t"), feDescribe('S', "s_sec"),
		feBind("", "s_sec", nil), feExecute(""), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}),
		beCommandComplete(), beReady())
	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Fatal("ön koşul: 'secret' kolonu maskelenmeliydi")
	}

	// 3) Önbellekli "s_note" yeniden çalıştırılır: yalnız Bind+Execute, Describe YOK
	//    -> sunucu RowDescription göndermez. Kolon "note" olduğundan maske OLMAMALI.
	out.Reset()
	feedFE(t, ext, feBind("", "s_note", nil), feExecute(""), feSync())
	feedBE(t, p, buildDataRow([]string{"hello"}), beCommandComplete(), beReady())

	if bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("M1: bayat RowDescription kullanıldı — 'note' kolonu 'secret' sanılıp maskelendi")
	}
	if !bytes.Contains(out.Bytes(), []byte("hello")) {
		t.Error("M1: değer bozuldu")
	}
}

// M1: bayat kolonun TERS yönü — önbellekli statement'ın PII kolonu, araya giren
// PII'siz sorgu yüzünden maskesiz kalmamalı (kaçan PII).
func TestM1CachedPrepareStillMasksItsOwnPII(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Ext: ext}

	// "s_sec" hazırlanır (kolon: secret) ve önbelleklenir.
	feedFE(t, ext, feParse("s_sec", "select secret from t"), feDescribe('S', "s_sec"), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), beReady())

	// Araya PII'siz bir sorgu girer -> son RowDescription "note" olur.
	feedFE(t, ext, feParse("s_note", "select note from t"), feDescribe('S', "s_note"),
		feBind("", "s_note", nil), feExecute(""), feSync())
	feedBE(t, p, buildRowDesc([]string{"note"}), buildDataRow([]string{"hello"}),
		beCommandComplete(), beReady())

	// Önbellekli "s_sec" yeniden çalışır — RowDescription yok. PII maskelenmeli.
	out.Reset()
	feedFE(t, ext, feBind("", "s_sec", nil), feExecute(""), feSync())
	feedBE(t, p, buildDataRow([]string{"gizli"}), beCommandComplete(), beReady())

	if bytes.Contains(out.Bytes(), []byte("gizli")) {
		t.Error("M1 SIZINTI: önbellekli statement'ın PII kolonu maskelenmedi (bayat 'note' kullanıldı)")
	}
}

// M1/C4 KÖR NOKTA: Describe('S') yanıtındaki RowDescription format kodları HER ZAMAN
// 0'dır (text) — gerçek format Bind'da belirlenir. Yalnız RowDescription'a bakan
// C4 kontrolü binary satırı text sanardı. Yetkili kaynak Bind'dır.
func TestM1BindBinaryFormatBeatsStaleRowDescription(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

	// Describe('S') -> sunucu format kodunu 0 (text) raporlar (protokol gereği).
	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDescFmt([]string{"secret"}, 0), beReady())

	// Ama Bind BINARY sonuç ister -> gelen satırlar binary kodlanmıştır.
	feedFE(t, ext, feBind("", "s1", []int16{1}), feExecute(""), feSync())
	binRow := buildDataRow([]string{"\x00\x00\x00\x2a"})
	feedBE(t, p, binRow)

	if fired == 0 {
		t.Error("M1/C4: Bind'ın binary sonuç formatı algılanmadı — binary satır text sanılıp bozulabilirdi")
	}
	if !bytes.Contains(out.Bytes(), []byte("\x00\x00\x00\x2a")) {
		t.Error("non-strict: binary satır aynen geçmeliydi (bozulmadan)")
	}
}

// M1: nResultFmt=1 tek kod TÜM kolonlara uygulanır (protokol kuralı).
func TestM1SingleBinaryFormatAppliesToAllColumns(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

	feedFE(t, ext, feParse("s1", "select a, secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDesc([]string{"a", "secret"}), beReady())

	feedFE(t, ext, feBind("", "s1", []int16{1}), feExecute(""), feSync()) // tek kod = 1
	feedBE(t, p, buildDataRow([]string{"x", "yyyyy"}))

	if fired == 0 {
		t.Error("tek binary format kodu tüm kolonlara uygulanmalı -> fail-open beklenirdi")
	}
}

// M1 + yol haritası: BINARY sonuç formatında METİN tipli (varchar/text/char)
// kolonlar kolon-adı kuralıyla maskelenmeli — bu tiplerin binary kodlaması
// string byte'larının AYNISIDIR. tokio-postgres gibi sürücüler sonuçları binary
// bind eder; bu davranış olmazsa gerçek sürücülerde PII sızardı (faz_binary).
func TestM1BinaryTextColumnIsMaskedByColumnName(t *testing.T) {
	for _, tc := range []struct {
		name string
		oid  uint32
	}{
		{"varchar", oidVarchar}, {"text", oidText}, {"bpchar/CHAR(n)", oidBpchar},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ext := NewExtState()
			var out bytes.Buffer
			fired := 0
			p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

			feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
			feedBE(t, p, buildRowDescTyped([]string{"secret"}, []uint32{tc.oid}, 0), beReady())

			// Bind BINARY sonuç ister (gerçek sürücü davranışı).
			feedFE(t, ext, feBind("", "s1", []int16{1}), feExecute(""), feSync())
			feedBE(t, p, buildDataRow([]string{"aaaaa"}), beCommandComplete(), beReady())

			if !bytes.Contains(out.Bytes(), []byte("*****")) {
				t.Error("binary formatta METİN tipli PII kolonu maskelenmeliydi")
			}
			if fired != 0 {
				t.Error("metin tipli binary kolonda fail-open olmamalı")
			}
		})
	}
}

// M1 + C4: KARIŞIK binary satır — metin tipli PII kolonu maskelenir, PII OLMAYAN
// sayısal kolon BOZULMADAN ve SİNYALSİZ geçer. Eski "tümü-veya-hiç" yaklaşımında
// tüm satır maskesiz sızardı.
func TestM1BinaryMixedRowMasksTextLeavesNonPIINumeric(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

	feedFE(t, ext, feParse("s1", "select secret, id from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDescTyped([]string{"secret", "id"}, []uint32{oidVarchar, oidInt4}, 0), beReady())

	feedFE(t, ext, feBind("", "s1", []int16{1, 1}), feExecute(""), feSync())
	idBin := "\x00\x00\x00\x2a" // int4 binary gösterimi (42) — PII değil
	out.Reset()
	feedBE(t, p, buildDataRow([]string{"aaaaa", idBin}))

	want := buildDataRow([]string{"*****", idBin}) // secret maskeli, id aynen
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("karışık binary satır hatalı işlendi:\n aldı: %x\n bekl: %x", out.Bytes(), want)
	}
	if fired != 0 {
		t.Error("PII OLMAYAN binary sayısal kolon fail-open tetiklememeli (strict modu kırardı)")
	}
}

// M1 + H2/M4 (PG karşılığı): binary + SAYISAL + PII kolonu -> metin gibi
// maskelenemez ama SIFIRLANABİLİR: aynı byte genişliği, değer 0 (geçerli sayı).
// Sıfırlanmazsa PII binary yolda sessizce sızardı.
func TestM1BinaryNumericPIIIsZeroed(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDescTyped([]string{"secret"}, []uint32{oidInt4}, 0), beReady())

	feedFE(t, ext, feBind("", "s1", []int16{1}), feExecute(""), feSync())
	out.Reset()
	feedBE(t, p, buildDataRow([]string{"\x00\x00\x00\x2a"}))

	want := buildDataRow([]string{"\x00\x00\x00\x00"}) // aynı genişlik, değer 0
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("binary sayısal PII sıfırlanmalıydı:\n aldı: %x\n bekl: %x", out.Bytes(), want)
	}
	if fired != 0 {
		t.Error("sıfırlanarak maskelenen hücre için fail-open olmamalı")
	}
}

// M1/C4: binary + PII + SIFIRLANAMAZ tip (numeric) -> güvenle maskelenemez.
// Dokunulmaz (bütünlük korunur) ama fail-open sinyali verilir; strict'te kapanır.
func TestM1BinaryUnzeroablePIISignalsFailOpen(t *testing.T) {
	const oidNumeric = 1700
	ext := NewExtState()
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDescTyped([]string{"secret"}, []uint32{oidNumeric}, 0), beReady())

	feedFE(t, ext, feBind("", "s1", []int16{1}), feExecute(""), feSync())
	row := buildDataRow([]string{"\x00\x01\x00\x00\x00\x00\x00\x2a"})
	out.Reset()
	feedBE(t, p, row)

	if fired == 0 {
		t.Error("maskelenemeyen binary PII hücresi için fail-open sinyali verilmeliydi")
	}
	if !bytes.Equal(out.Bytes(), row) {
		t.Error("non-strict: maskelenemeyen hücre bozulmadan geçmeliydi")
	}
}

// M1: Bind text (nResultFmt=0) -> maskeleme normal çalışmalı (regresyon yok).
func TestM1BindTextFormatMasksNormally(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	fired := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnFailOpen: func() { fired++ }}

	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"),
		feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}),
		beCommandComplete(), beReady())

	if fired != 0 {
		t.Error("text formatında fail-open olmamalı")
	}
	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("genişletilmiş protokolde text satır maskelenmeliydi")
	}
}

// M1: Describe('P') (portal) yanıtındaki format kodları GERÇEKTİR (Bind sonrası).
func TestM1DescribePortalCachesColumns(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Ext: ext}

	feedFE(t, ext, feParse("s1", "select secret from t"), feBind("p1", "s1", nil),
		feDescribe('P', "p1"), feExecute("p1"), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}),
		beCommandComplete(), beReady())

	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("portal describe sonrası kolon çözülüp maskelenmeliydi")
	}

	// Portal'ın statement'ı önbelleklendi -> yeniden Bind+Execute (Describe YOK) çalışmalı.
	out.Reset()
	feedFE(t, ext, feBind("p1", "s1", nil), feExecute("p1"), feSync())
	feedBE(t, p, buildDataRow([]string{"bbbbb"}), beCommandComplete(), beReady())
	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("portal describe'dan önbelleklenen kolonlar yeniden Execute'ta kullanılmalıydı")
	}
}

// M1: Describe hiç yapılmazsa kolonlar bilinmez. Bayat kolona düşmek yerine
// kolon adı boş geçilir: kolon-adı kuralları atlanır (degraded sinyali) ama
// checksum'lı PII değer taramasıyla YİNE maskelenir.
func TestM1UnknownColumnsDegradeToValueScan(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	degraded := 0
	// Kolon adına bakmayan, değere bakan maskeleyici (checksum'lı PII benzetimi).
	valueMask := func(col, val string) (string, bool) {
		if val == "kadir@x.com" {
			return "k****@x.com", true
		}
		return val, false
	}
	p := &Processor{Out: &out, Mask: valueMask, Ext: ext, OnDegraded: func() { degraded++ }}

	// Önce "secret" kolonlu bir sorgu -> bayat kaynak oluşsun.
	feedFE(t, ext, feQuery("select secret from t"))
	feedBE(t, p, buildRowDesc([]string{"secret"}), beReady())

	// Describe YOK: Parse+Bind+Execute. Kolonlar bilinemez.
	feedFE(t, ext, feParse("s1", "select email from t"), feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, buildDataRow([]string{"kadir@x.com"}), beCommandComplete(), beReady())

	if degraded == 0 {
		t.Error("kolon bağlamı çözülemediğinde degraded sinyali verilmeliydi")
	}
	if bytes.Contains(out.Bytes(), []byte("kadir@x.com")) {
		t.Error("degraded modda değer taraması PII'yi yine maskelemeliydi")
	}
}

// M1: Ext etkinken BASİT sorgu (simple query) davranışı değişmemeli.
func TestM1SimpleQueryUnaffected(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	degraded := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnDegraded: func() { degraded++ }}

	feedFE(t, ext, feQuery("select secret from t"))
	feedBE(t, p, buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}),
		beCommandComplete(), beReady())

	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("basit sorgu maskelemesi bozuldu (regresyon)")
	}
	if degraded != 0 {
		t.Error("basit sorguda degraded sinyali olmamalı")
	}
}

// M1: basit sorgu ÇOK sonuç seti üretebilir (Q "a; b") — her T/D/C dizisi işlenmeli.
func TestM1SimpleQueryMultipleResultSets(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Ext: ext}

	feedFE(t, ext, feQuery("select note from t; select secret from t"))
	feedBE(t, p, buildRowDesc([]string{"note"}), buildDataRow([]string{"hello"}), beCommandComplete(),
		buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}), beCommandComplete(), beReady())

	if !bytes.Contains(out.Bytes(), []byte("hello")) {
		t.Error("1. sonuç seti bozuldu")
	}
	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("2. sonuç seti maskelenmeliydi (çok sonuç setli basit sorgu)")
	}
}

// M1: Close('S') statement önbelleğini geçersizleştirir -> bayat kolon kalmaz.
func TestM1CloseInvalidatesCache(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	degraded := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnDegraded: func() { degraded++ }}

	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), beReady())

	feedFE(t, ext, feClose('S', "s1"), feSync())
	feedBE(t, p, frame('3', nil), beReady()) // CloseComplete

	// s1 kapandı: kolonları artık bilinmemeli -> degraded.
	feedFE(t, ext, feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, buildDataRow([]string{"aaaaa"}), beCommandComplete(), beReady())
	if degraded == 0 {
		t.Error("Close('S') sonrası önbellek geçersizleşmeli (bayat kolon kullanılmamalı)")
	}
}

// M1: yeniden Parse aynı adı farklı şekille bağlar -> eski kolonlar kullanılmamalı.
func TestM1ReparseInvalidatesCache(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	degraded := 0
	p := &Processor{Out: &out, Mask: starMask, Ext: ext, OnDegraded: func() { degraded++ }}

	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), beReady())

	// Aynı ad, YENİ sorgu (farklı kolonlar) — Describe edilmeden Execute.
	feedFE(t, ext, feParse("s1", "select note from t"), feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, buildDataRow([]string{"hello"}), beCommandComplete(), beReady())

	if degraded == 0 {
		t.Error("yeniden Parse eski kolonları geçersizleştirmeliydi")
	}
	if bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("bayat 'secret' kolonu yeniden Parse sonrası kullanıldı")
	}
}

// M1: ErrorResponse sonrası sunucu Sync'e kadar atar; 'Z' kuyruğu temizleyip
// durum makinesini onarmalı (kendini toparlama).
func TestM1ResyncAfterError(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Ext: ext}

	// Hazırlanmış statement.
	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), beReady())

	// Bind+Execute ama sunucu hata döner -> Describe/Execute yanıtsız kalır.
	feedFE(t, ext, feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, frame('E', []byte("SERROR\x00\x00")), beReady())

	// 'Z' sonrası izleme temiz: yeni Execute doğru çözülmeli.
	feedFE(t, ext, feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, buildDataRow([]string{"aaaaa"}), beCommandComplete(), beReady())

	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("hata sonrası yeniden senkronizasyon başarısız (Execute çözülemedi)")
	}
}

// M1: NoData ('n') describe isteğini tüketmeli — sıradaki Execute kaymamalı.
func TestM1NoDataConsumesDescribe(t *testing.T) {
	ext := NewExtState()
	var out bytes.Buffer
	p := &Processor{Out: &out, Mask: starMask, Ext: ext}

	// INSERT: Describe -> NoData (sonuç seti yok), sonra RETURNING'siz Execute.
	feedFE(t, ext, feParse("s_ins", "insert into t values ($1)"), feDescribe('S', "s_ins"),
		feBind("", "s_ins", nil), feExecute(""), feSync())
	feedBE(t, p, frame('t', []byte{0, 0}), frame('n', nil), beCommandComplete(), beReady())

	// Ardından normal bir hazırlanmış sorgu doğru çözülmeli (kuyruk kaymadıysa).
	feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"),
		feBind("", "s1", nil), feExecute(""), feSync())
	feedBE(t, p, buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}),
		beCommandComplete(), beReady())

	if !bytes.Contains(out.Bytes(), []byte("*****")) {
		t.Error("NoData sonrası kuyruk kaydı — sonraki Execute çözülemedi")
	}
}

// M1: WatchClient istemci akışını BYTE-IDENTİK iletmeli (şeffaflık ilkesi).
func TestM1WatchClientIsTransparent(t *testing.T) {
	ext := NewExtState()
	var fwd bytes.Buffer
	stream := bytes.Join([][]byte{
		feParse("s1", "select secret from t"), feDescribe('S', "s1"),
		feBind("", "s1", []int16{0}), feExecute(""), feSync(), feQuery("select 1"),
	}, nil)

	n, err := WatchClient(&fwd, bytes.NewReader(stream), ext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fwd.Bytes(), stream) {
		t.Error("izleyici istemci akışını değiştirdi (şeffaflık bozuldu)")
	}
	if n != int64(len(stream)) {
		t.Errorf("byte sayacı hatalı: %d != %d", n, len(stream))
	}
}

// M1: bozuk/anlamsız istemci akışı izlemeyi bozmamalı — iletim sürmeli, panik olmamalı.
func TestM1MalformedFrontendIsSafe(t *testing.T) {
	ext := NewExtState()
	var fwd bytes.Buffer
	junk := []byte{'B', 0xff, 0xff, 0xff, 0xff, 1, 2, 3} // anlamsız uzunluk
	if _, err := WatchClient(&fwd, bytes.NewReader(junk), ext); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fwd.Bytes(), junk) {
		t.Error("bozuk akış bile aynen iletilmeliydi (şeffaflık)")
	}

	// Kısa/eksik gövdeli mesajlar da güvenli olmalı.
	for _, m := range [][]byte{
		frame('B', []byte("p")),              // sonlandırıcısız portal
		frame('B', []byte("p\x00s\x00\x00")), // eksik format sayısı
		frame('D', []byte{'S'}),              // adsız describe
		frame('D', nil),                      // boş describe
		frame('E', []byte("p")),              // sonlandırıcısız portal
		frame('P', nil),                      // boş parse
	} {
		if _, err := WatchClient(io.Discard, bytes.NewReader(m), NewExtState()); err != nil {
			t.Fatalf("bozuk mesaj hata döndürdü: %v", err)
		}
	}
}

// M1: izleyici ve Processor AYRI goroutine'lerde çalışır -> paylaşımlı durum
// yarışsız olmalı (`go test -race`).
func TestM1ConcurrentAccessIsRaceFree(t *testing.T) {
	ext := NewExtState()
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			feedFE(t, ext, feParse("s1", "select secret from t"), feDescribe('S', "s1"),
				feBind("", "s1", nil), feExecute(""), feSync())
		}
	}()
	go func() {
		defer wg.Done()
		p := &Processor{Out: io.Discard, Mask: starMask, Ext: ext, OnDegraded: func() {}}
		for i := 0; i < 200; i++ {
			feedBE(t, p, buildRowDesc([]string{"secret"}), buildDataRow([]string{"aaaaa"}),
				beCommandComplete(), beReady())
		}
	}()
	wg.Wait()
}

// M1: önbellek üst sınırı aşılınca bellek büyümemeli, davranış güvenli tarafa
// (degraded) düşmeli — sınırsız statement üreten istemciye karşı DoS koruması.
func TestM1CacheIsBounded(t *testing.T) {
	ext := NewExtState()
	p := &Processor{Out: io.Discard, Mask: starMask, Ext: ext}

	for i := 0; i < maxCacheEntries+50; i++ {
		name := "s" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26))
		feedFE(t, ext, feParse(name, "select secret from t"), feDescribe('S', name), feSync())
		feedBE(t, p, buildRowDesc([]string{"secret"}), beReady())
	}

	ext.mu.Lock()
	n := len(ext.stmts)
	ext.mu.Unlock()
	if n > maxCacheEntries {
		t.Errorf("statement önbelleği sınırı aştı: %d > %d", n, maxCacheEntries)
	}
}
