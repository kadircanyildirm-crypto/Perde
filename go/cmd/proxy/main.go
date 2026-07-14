// VeriKalkanı — Şeffaf L7 Veritabanı Proxy'si (Go implementasyonu)
//
// FAZ 1: Şeffaf geçiş.
// FAZ 2: db->client'ı protokole göre parse et.
// FAZ 4: DataRow/satır içindeki hassas verileri YERİNDE maskele.
// FAZ 5: Protokol-seçmeli — aynı motor, PostgreSQL veya MySQL adaptörü
//
//	(VK_PROTO=postgres|mysql). Eklenti mimarisinin kanıtı.
//
// Çalıştırma:
//
//	go run ./cmd/proxy                                   # PostgreSQL, :6432 -> :5432
//	VK_PROTO=mysql VK_LISTEN=127.0.0.1:6433 VK_UPSTREAM=127.0.0.1:3306 go run ./cmd/proxy
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"verikalkani/internal/engine"
	"verikalkani/internal/metrics"
	"verikalkani/internal/mongo"
	"verikalkani/internal/myproto"
	"verikalkani/internal/pgproto"
)

// quiet true ise satır-başı loglama kapatılır (benchmark için adil ölçüm).
var quiet = os.Getenv("VK_QUIET") != ""

// logValues true ise satır loglarında ham değerler gösterilir. G-12 gereği
// VARSAYILAN KAPALI — loglara PII sızmasını önler; yalnız hata ayıklama için açın.
var logValues = os.Getenv("VK_LOG_VALUES") != ""

// Dayanıklılık ayarları (G-05, G-07).
var maxConns = envInt("VK_MAX_CONNS", 0)                                    // 0 = sınırsız
var idleTimeout = time.Duration(envInt("VK_IDLE_TIMEOUT", 0)) * time.Second // 0 = kapalı

// handshakeTimeout el-sıkışma/başlangıç fazını (TLS + StartupMessage + upstream
// dial) sınırlar. idleTimeout'tan BAĞIMSIZDIR: uzun-ömürlü sorguları öldürmeden
// yalnız kurulum fazındaki slowloris'i kapatır (H9). 0 = kapalı.
var handshakeTimeout = time.Duration(envInt("VK_HANDSHAKE_TIMEOUT", 15)) * time.Second

// drainTimeout graceful shutdown'da uçuştaki bağlantıların tamamlanması için
// beklenen azami süre (M7). Aşılırsa süreç yine de çıkar.
var drainTimeout = time.Duration(envInt("VK_DRAIN_TIMEOUT", 10)) * time.Second

// connWg uçuştaki bağlantı goroutine'lerini izler (graceful drain, M7).
var connWg sync.WaitGroup

// Upstream (proxy→DB) TLS ayarları (G-08). Sadece PostgreSQL.
var upstreamTLS = os.Getenv("VK_UPSTREAM_TLS") != ""
var upstreamInsecure = os.Getenv("VK_UPSTREAM_TLS_INSECURE") != ""

// strict true ise maskelenemeyen (fail-open) veride bağlantı kapatılır (G-02).
var strict = os.Getenv("VK_STRICT") != ""

// tlsRequire true ise (VK_TLS_REQUIRE) TLS modunda düz-metin (SSLRequest'siz)
// bağlantılar reddedilir — downgrade önleme (M10).
var tlsRequire = os.Getenv("VK_TLS_REQUIRE") != ""

// currentPolicy hot-reload için atomik politika işaretçisidir (kullanıcı→rol→motor).
// SIGHUP veya POST /reload ile yeniden yüklenir; yeni bağlantılar yeni politikayı
// kullanır (zero-downtime). Yükleme hatasında eski politika korunur.
var currentPolicy atomic.Pointer[engine.Policy]

func reloadEngine() {
	// Maskeleme politikasını yenile (varsa).
	if cfgPath := os.Getenv("VK_CONFIG"); cfgPath != "" {
		if c, err := engine.LoadConfig(cfgPath); err != nil {
			log.Printf("↻ config yükleme hatası (eski korunuyor): %v", err)
		} else if pol, err := c.Policy(os.Getenv("VK_ROLE")); err != nil {
			log.Printf("↻ politika hatası (eski korunuyor): %v", err)
		} else {
			currentPolicy.Store(pol)
			log.Printf("↻ config yeniden yüklendi: %s", cfgPath)
		}
	}
	// M10: TLS sertifikasını da yenile (dosya-tabanlıysa) — zero-downtime rotation.
	if os.Getenv("VK_TLS") != "" {
		cp, kp := os.Getenv("VK_TLS_CERT"), os.Getenv("VK_TLS_KEY")
		if cp != "" && kp != "" {
			if err := reloadCert(cp, kp); err != nil {
				log.Printf("↻ sertifika yükleme hatası (eski korunuyor): %v", err)
			} else {
				log.Printf("↻ TLS sertifikası yenilendi: %s", cp)
			}
		}
	}
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// idleConn her okuma/yazmadan önce deadline kurar (G-07: slowloris/idle önleme).
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c idleConn) Read(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(b)
}

func (c idleConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(b)
}

func (c idleConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// streamProc, bir DB->client akışını işleyen protokol adaptörünün ortak arayüzü.
// Hem pgproto.Processor hem myproto.Processor bunu sağlar (eklenti noktası).
type streamProc interface {
	Feed([]byte) error
	Flush() error
}

// runHealthcheck, container HEALTHCHECK'i için /healthz'i yoklar (L10). distroless'ta
// kabuk/curl olmadığından binary'nin kendisi sağlık kontrolü yapar. VK_METRICS
// tanımsızsa (panel kapalı) sağlıklı sayılır.
func runHealthcheck() {
	addr := os.Getenv("VK_METRICS")
	if addr == "" {
		os.Exit(0)
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
	os.Exit(0)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		runHealthcheck() // container HEALTHCHECK giriş noktası (L10)
		return
	}

	proto := getenv("VK_PROTO", "postgres")
	listenAddr := getenv("VK_LISTEN", "127.0.0.1:6432")
	upstreamAddr := getenv("VK_UPSTREAM", "127.0.0.1:5432")

	// PII motoru (salt okunur -> tüm bağlantılarda paylaşılabilir).
	// VK_CONFIG verilmişse kurallar dosyadan yüklenir; yoksa varsayılan.
	pol := engine.DefaultPolicy()
	if cfgPath := os.Getenv("VK_CONFIG"); cfgPath != "" {
		c, err := engine.LoadConfig(cfgPath)
		if err != nil {
			log.Fatalf("konfig yükleme hatası (%s): %v", cfgPath, err)
		}
		p, err := c.Policy(os.Getenv("VK_ROLE"))
		if err != nil {
			log.Fatalf("politika hatası: %v", err)
		}
		pol = p
		log.Printf("    konfig: %s · kullanıcı-rol eşlemesi: %d kayıt", cfgPath, len(c.UserRoles))

		// H7: kullanıcı→rol türetme yalnız PostgreSQL'de yapılır (StartupMessage).
		// MySQL/Mongo bağlantıları her zaman varsayılan/fallback rolü alır — bunu
		// sessiz bırakmak sızıntı tuzağıdır, açıkça uyar.
		if len(c.Roles) > 0 && proto != "postgres" {
			log.Printf("⚠ UYARI: rol-tabanlı politika tanımlı ama kullanıcı→rol türetme yalnız PostgreSQL'de; %s bağlantıları '%s' (varsayılan) rolünü alır", proto, c.DefaultRole)
		}
		if len(c.Roles) > 0 && c.RoleMasksNothing(c.DefaultRole) {
			log.Printf("⚠ UYARI: varsayılan rol '%s' hiçbir türü maskelemiyor → eşleşmeyen kullanıcılar için maskeleme YOK (fail-open). Kısıtlayıcı bir default_role seçin.", c.DefaultRole)
		}
	}
	currentPolicy.Store(pol) // hot-reload için atomik işaretçiye al

	// TLS-terminating mod: şifreli (sslmode=require) istemci bağlantılarını da
	// çözüp maskele. VK_TLS_CERT + VK_TLS_KEY verilirse üretim sertifikası
	// dosyadan yüklenir; yoksa kendinden imzalı (geliştirme) üretilir.
	var tlsCfg *tls.Config
	if os.Getenv("VK_TLS") != "" {
		certPath, keyPath := os.Getenv("VK_TLS_CERT"), os.Getenv("VK_TLS_KEY")
		var terr error
		if certPath != "" && keyPath != "" {
			tlsCfg, terr = loadTLS(certPath, keyPath)
			if terr != nil {
				log.Fatalf("TLS sertifika yükleme (%s): %v", certPath, terr)
			}
			log.Printf("    TLS-terminating mod AKTİF (sertifika: %s)", certPath)
		} else {
			tlsCfg, terr = selfSignedTLS()
			if terr != nil {
				log.Fatalf("TLS sertifika üretimi: %v", terr)
			}
			log.Printf("    TLS-terminating mod AKTİF (kendinden imzalı — üretim için VK_TLS_CERT/VK_TLS_KEY verin)")
		}
	}

	// Metrik sayaçları + canlı web izleme paneli (opsiyonel, VK_METRICS).
	var met *metrics.Metrics
	if addr := os.Getenv("VK_METRICS"); addr != "" {
		met = metrics.New()
		if os.Getenv("VK_METRICS_TOKEN") == "" {
			// M9: token yoksa /metrics, /api/stats, / kimlik-doğrulamasız açık.
			log.Printf("⚠ UYARI: VK_METRICS_TOKEN boş → metrik uçları kimlik-doğrulamasız açık; üretimde bir token verin")
		}
		// E-HB: çıplak ListenAndServe yerine timeout'lu sunucu — metrik ucuna karşı
		// Slowloris (yavaş başlık/gövde) DoS'unu önler. Token auth handler seviyesinde
		// olduğundan bağlantı/başlık seviyesindeki tüketimi durduramaz; timeout durdurur.
		srv := &http.Server{
			Addr:              addr,
			Handler:           met.Handler(os.Getenv("VK_METRICS_TOKEN"), reloadEngine),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			log.Printf("    metrik paneli: http://%s", addr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("metrik sunucu hatası: %v", err)
			}
		}()
	}

	// SIGHUP -> config hot-reload (Linux/container; Windows'ta tetiklenmez).
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	go func() {
		for range hupCh {
			reloadEngine()
		}
	}()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("dinleme hatası: %v", err)
	}
	defer ln.Close()

	log.Printf("🛡️  VeriKalkanı (Go, %s) dinliyor: %s -> %s", proto, listenAddr, upstreamAddr)
	log.Printf("    PII maskeleme AKTİF (TC · kart · telefon · e-posta · IBAN)")

	// Graceful shutdown: SIGINT/SIGTERM'de (Ctrl+C, docker stop) dinleyiciyi
	// kapat; açık bağlantılar kendiliğinden tamamlanır.
	var shuttingDown atomic.Bool
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		shuttingDown.Store(true)
		log.Printf("🛑 kapatılıyor (yeni bağlantı alınmıyor)")
		_ = ln.Close()
	}()

	// G-05: eşzamanlı bağlantı limiti (semaphore). 0 = sınırsız.
	var sem chan struct{}
	if maxConns > 0 {
		sem = make(chan struct{}, maxConns)
		log.Printf("    eşzamanlı bağlantı limiti: %d", maxConns)
	}

	// H10: Accept kalıcı hatada tight-loop'a girip CPU yakmasın diye büyüyen backoff.
	acceptDelay := 0
	for {
		client, err := ln.Accept()
		if err != nil {
			if shuttingDown.Load() {
				break // dinleyici kapatıldı -> drain'e geç
			}
			if acceptDelay == 0 {
				acceptDelay = 5
			} else {
				acceptDelay *= 2
			}
			if acceptDelay > 1000 {
				acceptDelay = 1000 // en fazla 1 sn
			}
			log.Printf("accept hatası: %v (%d ms backoff)", err, acceptDelay)
			time.Sleep(time.Duration(acceptDelay) * time.Millisecond)
			continue
		}
		acceptDelay = 0 // başarılı accept -> backoff sıfırla
		if sem != nil {
			select {
			case sem <- struct{}{}: // slot alındı
			default: // limit dolu -> hızlı reddet (DoS önleme)
				log.Printf("⚠ bağlantı reddedildi (limit %d dolu): %s", maxConns, client.RemoteAddr())
				_ = client.Close()
				continue
			}
		}
		connWg.Add(1) // M7: drain için say
		go func(c net.Conn) {
			defer connWg.Done()
			if sem != nil {
				defer func() { <-sem }()
			}
			handleConnection(c, upstreamAddr, proto, tlsCfg, met)
		}(client)
	}

	// M7: graceful drain — uçuştaki bağlantıların tamamlanmasını bekle (timeout'lu).
	log.Printf("⏳ açık bağlantılar tamamlanıyor (en fazla %s)...", drainTimeout)
	done := make(chan struct{})
	go func() { connWg.Wait(); close(done) }()
	select {
	case <-done:
		log.Printf("✓ tüm bağlantılar tamamlandı, çıkılıyor")
	case <-time.After(drainTimeout):
		log.Printf("⚠ drain zaman aşımı (%s) — zorla çıkılıyor", drainTimeout)
	}
}

func handleConnection(client net.Conn, upstreamAddr, proto string, tlsCfg *tls.Config, met *metrics.Metrics) {
	defer func() { _ = client.Close() }()
	peer := client.RemoteAddr().String()

	// Hardening: bir bağlantıdaki panic tüm proxy'yi çökertmesin.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("⚠ bağlantı panic kurtarıldı (%s): %v", peer, r)
		}
	}()

	// E-HF: OnConnClose DEFER ile — her erken return'de (TLS/dial/startup hatası)
	// de çağrılır. Aksi halde ActiveConns göstergesi bu yollarda sızıp sonsuz tırmanır
	// (metrik paneli maskeleme garantilerinin gözlem yüzeyi olduğundan güvenilmez olur).
	// c2s/s2c erken return'de 0'dır (o bağlantıda veri akmadı); veri fazına ulaşılırsa
	// gerçek byte sayılarıyla güncellenip defer onları okur.
	var c2s, s2c int64
	met.OnConnOpen() // aktif bağlantı sayacı
	defer func() {
		met.OnConnClose(c2s, s2c) // nil-güvenli
		log.Printf("↔  %s kapandı (client→db: %d B, db→client: %d B)", peer, c2s, s2c)
	}()
	setNoDelay(client)

	// H9: el-sıkışma/başlangıç fazına deadline — TLS + StartupMessage + dial
	// süresini sınırlar (slowloris). Kurulum bitince temizlenir ki uzun-ömürlü
	// sorgular etkilenmesin.
	if handshakeTimeout > 0 {
		_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
	}

	// PostgreSQL + TLS: SSLRequest'i karşıla, gerekirse bağlantıyı TLS'e yükselt.
	// Yükseltme sonrası akış çözülmüş (decrypted) olur; maskeleme normal işler.
	if tlsCfg != nil && proto == "postgres" {
		up, err := maybeUpgradeTLS(client, tlsCfg, tlsRequire)
		if err != nil {
			log.Printf("✗ TLS/SSLRequest hatası (%s): %v", peer, err)
			return
		}
		client = up
	} else if proto == "postgres" {
		// C5: TLS kapalıyken SSLRequest'i reddet (baypas + deadlock önleme).
		up, err := refuseSSL(client)
		if err != nil {
			log.Printf("✗ SSLRequest reddi (%s): %v", peer, err)
			return
		}
		client = up
	}

	// Hardening: ölü upstream'de sonsuza kadar beklememek için timeout.
	server, err := net.DialTimeout("tcp", upstreamAddr, 10*time.Second)
	if err != nil {
		log.Printf("✗ upstream bağlantı hatası (%s): %v", peer, err)
		return
	}
	defer server.Close()
	setNoDelay(server)

	// G-08: upstream (proxy→DB) TLS — sadece PostgreSQL.
	if upstreamTLS && proto == "postgres" {
		host, _, _ := net.SplitHostPort(upstreamAddr)
		s, terr := upgradeUpstreamTLS(server, host, upstreamInsecure)
		if terr != nil {
			log.Printf("✗ upstream TLS (%s): %v", peer, terr)
			return
		}
		server = s
	}

	// G-07: idle timeout -> her iki yönde okuma/yazma deadline'ı (slowloris önleme).
	if idleTimeout > 0 {
		client = idleConn{Conn: client, idle: idleTimeout}
		server = idleConn{Conn: server, idle: idleTimeout}
	}

	onRow := func(cols []string, vals []string, maskedCount int) {
		met.OnRow(maskedCount) // nil-güvenli
		if quiet {
			return
		}
		tag := "açık"
		if maskedCount > 0 {
			tag = "MASKELENDİ"
		}
		if logValues { // G-12: ham değer loglama yalnız opt-in
			log.Printf("[%s %s] %s «%s»", proto, tag, peer, formatRow(cols, vals))
		} else {
			log.Printf("[%s %s] %s «%d kolon, %d maskelendi»", proto, tag, peer, len(cols), maskedCount)
		}
	}

	// Kullanıcıdan türetilmiş rol (PostgreSQL): StartupMessage'ı oku, "user"ı
	// çıkar, upstream'e ilet; motoru bağlanan kullanıcıya göre seç. Motor
	// hot-reload için atomik politika işaretçisinden okunur.
	pol := currentPolicy.Load()
	var eng *engine.Engine
	if proto == "postgres" {
		user, raw, ok, rerr := pgproto.ReadStartupUser(client)
		if rerr != nil {
			log.Printf("✗ startup okuma (%s): %v", peer, rerr)
			return
		}
		if _, werr := server.Write(raw); werr != nil { // startup'ı DB'ye ilet
			return
		}
		if ok && user != "" {
			eng = pol.EngineForUser(user)
		} else {
			eng = pol.EngineForUser("")
		}
	} else {
		eng = pol.EngineForUser("")
	}
	var binaryNext atomic.Bool  // sadece MySQL: sonraki sonuç seti binary mi?
	var prepareNext atomic.Bool // sadece MySQL: sonraki yanıt COM_STMT_PREPARE mi (H3)?
	var fetchNext atomic.Bool   // sadece MySQL: sonraki yanıt COM_STMT_FETCH cursor mı (D-1)?
	var reAuthNext atomic.Bool  // sadece MySQL: sonraki yanıt COM_CHANGE_USER yeniden-auth mı (D-2)?
	// M1: sadece PostgreSQL — genişletilmiş sorgu (Parse/Bind/Describe/Execute)
	// izleme durumu. İki goroutine paylaşır (izleyici yazar, Processor okur).
	var pgExt *pgproto.ExtState
	if proto == "postgres" {
		pgExt = pgproto.NewExtState()
	}
	onFailOpen := func() { met.OnFailOpen() }
	proc := newProcessor(proto, client, eng, onRow, &binaryNext, &prepareNext, &fetchNext, &reAuthNext, onFailOpen, met, pgExt)

	// H9: kurulum bitti — el-sıkışma deadline'ını kaldır (veri fazı idleTimeout'a
	// veya sınırsıza döner; uzun sorgular kesilmez).
	if handshakeTimeout > 0 {
		_ = client.SetDeadline(time.Time{})
		_ = server.SetDeadline(time.Time{})
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// C1: her iki yön AYRI goroutine'de çalışır; parse/maskeleme panik'i buralarda
	// olur. recover'ı bu goroutine'lere koymak şart — aksi halde tek bozuk yanıt
	// TÜM süreci çökertir. Panik'te iki ucu da kapat ki diğer goroutine unblock olsun.
	guard := func(dir string) {
		if r := recover(); r != nil {
			log.Printf("⚠ goroutine panic kurtarıldı (%s %s): %v", dir, peer, r)
			_ = client.Close()
			_ = server.Close()
		}
	}

	// client -> db: şeffaf kopya. MySQL'de komutları izleyip binary (prepared)
	// sonuç setlerini işaretler; PostgreSQL'de genişletilmiş sorgu akışını izleyip
	// DataRow'ların kolon adlarını/formatını bayat RowDescription'a düşmeden çözer (M1).
	go func() {
		defer wg.Done()
		defer guard("client→db")
		switch proto {
		case "mysql":
			c2s, _ = myproto.WatchClient(server, client, &binaryNext, &prepareNext, &fetchNext, &reAuthNext)
		case "postgres":
			c2s, _ = pgproto.WatchClient(server, client, pgExt)
		default:
			c2s, _ = io.Copy(server, client)
		}
		halfCloseWrite(server)
	}()

	// db -> client: adaptör üzerinden maskeleyerek ilet.
	go func() {
		defer wg.Done()
		defer guard("db→client")
		s2c, _ = pipeThroughProcessor(server, proc, met)
		halfCloseWrite(client)
	}()

	wg.Wait() // c2s/s2c set edildi; kapanış logu + OnConnClose defer'de (E-HF)
}

// newProcessor protokole göre uygun adaptörü kurar.
func newProcessor(proto string, out io.Writer, eng *engine.Engine,
	onRow func(cols []string, vals []string, maskedCount int), binaryNext, prepareNext, fetchNext, reAuthNext *atomic.Bool,
	onFailOpen func(), met *metrics.Metrics, pgExt *pgproto.ExtState) streamProc {

	switch proto {
	case "mysql":
		// MySQL kolon tipini bilmediğimizden değer tüm-rakamsa rakam maskesi (heuristik).
		mysqlMask := func(col, val string) (string, bool) {
			m, ok, k := eng.MaskStyledK(col, val, engine.IsAllDigits(val))
			if ok {
				met.OnKind(string(k))
			}
			return m, ok
		}
		return &myproto.Processor{Out: out, Mask: mysqlMask, OnRow: onRow, BinaryNext: binaryNext, PrepareNext: prepareNext, FetchNext: fetchNext, ReAuthNext: reAuthNext, Strict: strict, OnFailOpen: onFailOpen}
	case "mongo": // PoC: BSON string alanlarını maskeler (hep metin -> tip-güvenli)
		mongoMask := func(col, val string) (string, bool) {
			m, ok, k := eng.MaskStyledK(col, val, false)
			if ok {
				met.OnKind(string(k))
			}
			return m, ok
		}
		return &mongo.Processor{Out: out, Mask: mongoMask, Strict: strict, OnFailOpen: onFailOpen, OnMask: met.OnRow}
	default: // postgres
		// PostgreSQL kolon tip OID'ini bildiğinden tip-farkında maske (kesin).
		pgMaskTyped := func(col, val string, numeric bool) (string, bool) {
			m, ok, k := eng.MaskStyledK(col, val, numeric)
			if ok {
				met.OnKind(string(k))
			}
			return m, ok
		}
		return &pgproto.Processor{Out: out, Mask: eng.Mask, MaskTyped: pgMaskTyped,
			ScanText: eng.ScanText, OnRow: onRow, Strict: strict, OnFailOpen: onFailOpen,
			Ext: pgExt, OnDegraded: met.OnDegraded} // M1
	}
}

// pipeThroughProcessor src'den okur ve her parçayı adaptöre besler; adaptör
// işlenmiş (maskelenmiş) byte'ları kendi Out'una (client) yazar.
func pipeThroughProcessor(src io.Reader, proc streamProc, met *metrics.Metrics) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			t0 := time.Now()
			err := proc.Feed(buf[:n]) // maskeleme işleme süresi -> latency metriği
			met.AddProcessNanos(time.Since(t0).Nanoseconds())
			if err != nil {
				return total, err
			}
		}
		if rerr != nil {
			_ = proc.Flush()
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

func formatRow(cols, vals []string) string {
	parts := make([]string, 0, len(vals))
	for i, v := range vals {
		name := "?"
		if i < len(cols) {
			name = cols[i]
		}
		parts = append(parts, fmt.Sprintf("%s=%s", name, v))
	}
	return strings.Join(parts, "  ")
}

func setNoDelay(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
}

// halfCloseWrite yazma yönünü kapatır. TCP, TLS ve sarmalayıcı bağlantıların
// hepsi CloseWrite() sağlar; arayüzle genel biçimde ele alınır.
func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
