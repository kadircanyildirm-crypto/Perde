// VeriKalkanı — Şeffaf L7 Veritabanı Proxy'si (Go implementasyonu)
//
// FAZ 1: Şeffaf geçiş (byte'ları iki yönde aynen kopyala).
// FAZ 2: db->client yönünü PostgreSQL protokolüne göre PARSE ET ve sonuç
//        satırlarını logla — byte'ları yine AYNEN ileterek (henüz maskeleme yok).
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

	"verikalkani/internal/pgproto"
)

func main() {
	listenAddr := getenv("VK_LISTEN", "127.0.0.1:6432")
	upstreamAddr := getenv("VK_UPSTREAM", "127.0.0.1:5432")

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("dinleme hatası: %v", err)
	}
	defer ln.Close()

	log.Printf("🛡️  VeriKalkanı (Go) dinliyor: %s -> %s", listenAddr, upstreamAddr)
	log.Printf("    (FAZ 2: sonuç satırları parse edilip loglanıyor, maskeleme yok)")

	for {
		client, err := ln.Accept()
		if err != nil {
			log.Printf("accept hatası: %v", err)
			continue
		}
		go handleConnection(client, upstreamAddr)
	}
}

// handleConnection tek bir client bağlantısını yönetir.
func handleConnection(client net.Conn, upstreamAddr string) {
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

	// db->client yönü için PostgreSQL parser'ı: her sonuç satırını logla.
	framer := pgproto.NewFramer(func(cols []string, vals []*string) {
		log.Printf("[pg satır] %s  «%s»", peer, formatRow(cols, vals))
	})

	var wg sync.WaitGroup
	wg.Add(2)
	var c2s, s2c int64

	// client -> db: şeffaf kopya (sorguları henüz incelemiyoruz).
	go func() {
		defer wg.Done()
		c2s, _ = io.Copy(server, client)
		halfCloseWrite(server)
	}()

	// db -> client: parse ederek ilet (byte'lar aynen geçer).
	go func() {
		defer wg.Done()
		s2c, _ = pipeWithParse(client, server, framer)
		halfCloseWrite(client)
	}()

	wg.Wait()
	log.Printf("↔  %s kapandı (client→db: %d B, db→client: %d B)", peer, c2s, s2c)
}

// pipeWithParse src'den okur, dst'ye AYNEN yazar (şeffaflık) ve aynı byte'ları
// parse için framer'a besler. Okuma/yazma döngüsü ile kısmi paketleri doğal
// olarak ele alır; framer tam mesajları kendi tamponunda birleştirir.
func pipeWithParse(dst io.Writer, src io.Reader, framer *pgproto.Framer) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			// Önce şeffaf iletim — latency'yi bozmamak için.
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
			// Sonra loglama için parse (iletimi etkilemez).
			framer.Feed(buf[:n])
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

// formatRow kolon adlarıyla değerleri "ad=değer" biçiminde birleştirir.
func formatRow(cols []string, vals []*string) string {
	parts := make([]string, 0, len(vals))
	for i, v := range vals {
		name := "?"
		if i < len(cols) {
			name = cols[i]
		}
		val := "NULL"
		if v != nil {
			val = *v
		}
		parts = append(parts, fmt.Sprintf("%s=%s", name, val))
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
