// VeriKalkanı — Şeffaf L7 Veritabanı Proxy'si (Go implementasyonu)
//
// FAZ 1: Şeffaf geçiş.
// FAZ 2: db->client'ı protokole göre parse et.
// FAZ 4: DataRow/satır içindeki hassas verileri YERİNDE maskele.
// FAZ 5: Protokol-seçmeli — aynı motor, PostgreSQL veya MySQL adaptörü
//        (VK_PROTO=postgres|mysql). Eklenti mimarisinin kanıtı.
//
// Çalıştırma:
//
//	go run ./cmd/proxy                                   # PostgreSQL, :6432 -> :5432
//	VK_PROTO=mysql VK_LISTEN=127.0.0.1:6433 VK_UPSTREAM=127.0.0.1:3306 go run ./cmd/proxy
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"verikalkani/internal/engine"
	"verikalkani/internal/myproto"
	"verikalkani/internal/pgproto"
)

// quiet true ise satır-başı loglama kapatılır (benchmark için adil ölçüm).
var quiet = os.Getenv("VK_QUIET") != ""

// streamProc, bir DB->client akışını işleyen protokol adaptörünün ortak arayüzü.
// Hem pgproto.Processor hem myproto.Processor bunu sağlar (eklenti noktası).
type streamProc interface {
	Feed([]byte) error
	Flush() error
}

func main() {
	proto := getenv("VK_PROTO", "postgres")
	listenAddr := getenv("VK_LISTEN", "127.0.0.1:6432")
	upstreamAddr := getenv("VK_UPSTREAM", "127.0.0.1:5432")

	// PII motoru (salt okunur -> tüm bağlantılarda paylaşılabilir).
	// VK_CONFIG verilmişse kurallar dosyadan yüklenir; yoksa varsayılan.
	eng := engine.Default()
	if cfgPath := os.Getenv("VK_CONFIG"); cfgPath != "" {
		e, err := engine.FromFile(cfgPath)
		if err != nil {
			log.Fatalf("konfig yükleme hatası (%s): %v", cfgPath, err)
		}
		eng = e
		log.Printf("    konfig yüklendi: %s", cfgPath)
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("dinleme hatası: %v", err)
	}
	defer ln.Close()

	log.Printf("🛡️  VeriKalkanı (Go, %s) dinliyor: %s -> %s", proto, listenAddr, upstreamAddr)
	log.Printf("    FAZ 5: PII maskeleme AKTİF (TC · kart · telefon · e-posta · IBAN)")

	for {
		client, err := ln.Accept()
		if err != nil {
			log.Printf("accept hatası: %v", err)
			continue
		}
		go handleConnection(client, upstreamAddr, proto, eng)
	}
}

func handleConnection(client net.Conn, upstreamAddr, proto string, eng *engine.Engine) {
	defer client.Close()

	server, err := net.Dial("tcp", upstreamAddr)
	if err != nil {
		log.Printf("✗ upstream bağlantı hatası (%s): %v", client.RemoteAddr(), err)
		return
	}
	defer server.Close()

	setNoDelay(client)
	setNoDelay(server)
	peer := client.RemoteAddr().String()

	onRow := func(cols []string, vals []string, masked bool) {
		tag := "açık"
		if masked {
			tag = "MASKELENDİ"
		}
		log.Printf("[%s %s] %s «%s»", proto, tag, peer, formatRow(cols, vals))
	}

	// db->client yönü için protokole uygun adaptörü seç (aynı PII motoru).
	proc := newProcessor(proto, client, eng, onRow)

	var wg sync.WaitGroup
	wg.Add(2)
	var c2s, s2c int64

	// client -> db: şeffaf kopya (sorguları henüz incelemiyoruz).
	go func() {
		defer wg.Done()
		c2s, _ = io.Copy(server, client)
		halfCloseWrite(server)
	}()

	// db -> client: adaptör üzerinden maskeleyerek ilet.
	go func() {
		defer wg.Done()
		s2c, _ = pipeThroughProcessor(server, proc)
		halfCloseWrite(client)
	}()

	wg.Wait()
	log.Printf("↔  %s kapandı (client→db: %d B, db→client: %d B)", peer, c2s, s2c)
}

// newProcessor protokole göre uygun adaptörü kurar.
func newProcessor(proto string, out io.Writer, eng *engine.Engine,
	onRow func(cols []string, vals []string, masked bool)) streamProc {

	switch proto {
	case "mysql":
		mp := &myproto.Processor{Out: out, Mask: eng.Mask}
		if !quiet {
			mp.OnRow = onRow
		}
		return mp
	default: // postgres
		pp := &pgproto.Processor{Out: out, Mask: eng.Mask}
		if !quiet {
			pp.OnRow = onRow
		}
		return pp
	}
}

// pipeThroughProcessor src'den okur ve her parçayı adaptöre besler; adaptör
// işlenmiş (maskelenmiş) byte'ları kendi Out'una (client) yazar.
func pipeThroughProcessor(src io.Reader, proc streamProc) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			if err := proc.Feed(buf[:n]); err != nil {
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

func halfCloseWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
