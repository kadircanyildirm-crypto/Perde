// VeriKalkanı — Şeffaf L7 Veritabanı Proxy'si (Go implementasyonu)
//
// FAZ 1: Şeffaf geçiş (byte'ları iki yönde aynen kopyala).
// FAZ 2: db->client yönünü PostgreSQL protokolüne göre parse et.
// FAZ 4: DataRow içindeki hassas verileri YERİNDE maskele (TC, kart, telefon,
//        e-posta, IBAN) ve öyle ilet. Uygulama açık veri çektiğini sanır ama
//        eline maskelenmiş veri geçer.
//
// Çalıştırma:
//
//	go run ./cmd/proxy
//	VK_LISTEN=127.0.0.1:6432 VK_UPSTREAM=127.0.0.1:5432 go run ./cmd/proxy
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
	"verikalkani/internal/pgproto"
)

// quiet true ise satır-başı loglama kapatılır (benchmark için adil ölçüm).
var quiet = os.Getenv("VK_QUIET") != ""

func main() {
	listenAddr := getenv("VK_LISTEN", "127.0.0.1:6432")
	upstreamAddr := getenv("VK_UPSTREAM", "127.0.0.1:5432")

	// PII motoru (salt okunur -> tüm bağlantılarda paylaşılabilir).
	eng := engine.Default()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("dinleme hatası: %v", err)
	}
	defer ln.Close()

	log.Printf("🛡️  VeriKalkanı (Go) dinliyor: %s -> %s", listenAddr, upstreamAddr)
	log.Printf("    FAZ 4: PII maskeleme AKTİF (TC · kart · telefon · e-posta · IBAN)")

	for {
		client, err := ln.Accept()
		if err != nil {
			log.Printf("accept hatası: %v", err)
			continue
		}
		go handleConnection(client, upstreamAddr, eng)
	}
}

// handleConnection tek bir client bağlantısını yönetir.
func handleConnection(client net.Conn, upstreamAddr string, eng *engine.Engine) {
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

	// db->client yönü: parse + maskele + ilet.
	proc := &pgproto.Processor{
		Out:  client,
		Mask: eng.Mask,
	}
	if !quiet {
		proc.OnRow = func(cols []string, vals []string, masked bool) {
			tag := "açık"
			if masked {
				tag = "MASKELENDİ"
			}
			log.Printf("[pg %s] %s «%s»", tag, peer, formatRow(cols, vals))
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	var c2s, s2c int64

	// client -> db: şeffaf kopya (sorguları henüz incelemiyoruz).
	go func() {
		defer wg.Done()
		c2s, _ = io.Copy(server, client)
		halfCloseWrite(server)
	}()

	// db -> client: Processor üzerinden maskeleyerek ilet.
	go func() {
		defer wg.Done()
		s2c, _ = pipeThroughProcessor(server, proc)
		halfCloseWrite(client)
	}()

	wg.Wait()
	log.Printf("↔  %s kapandı (client→db: %d B, db→client: %d B)", peer, c2s, s2c)
}

// pipeThroughProcessor src'den okur ve her parçayı Processor'a besler. Processor
// işlenmiş (maskelenmiş) byte'ları kendi Out'una (client) yazar.
func pipeThroughProcessor(src io.Reader, proc *pgproto.Processor) (int64, error) {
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

// formatRow kolon adlarıyla değerleri "ad=değer" biçiminde birleştirir.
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

// halfCloseWrite yazma yönünü kapatır (bir yön bittiğinde karşı tarafa EOF iletir).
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
