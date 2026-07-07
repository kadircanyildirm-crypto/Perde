package main

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"

	"verikalkani/internal/certs"
)

// PostgreSQL SSLRequest sihirli kodu (protocol.h).
const pgSSLRequestCode = 80877103

// selfSignedTLS bellek içi kendinden imzalı bir sertifikayla TLS yapılandırması
// üretir (VK_TLS_CERT/VK_TLS_KEY verilmediğinde). İstemci sslmode=require ile
// (doğrulamadan) bağlanır.
func selfSignedTLS() (*tls.Config, error) {
	certPEM, keyPEM, err := certs.GenerateSelfSigned()
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// loadTLS, dosyadan PEM sertifika + anahtar yükler (üretim sertifika yönetimi).
func loadTLS(certPath, keyPath string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// maybeUpgradeTLS, PostgreSQL SSLRequest'i ele alır. İstemci SSLRequest gönderdiyse
// 'S' (SSL destekleniyor) yanıtı verir ve bağlantıyı TLS'e yükseltir. Aksi halde
// okunan baytları geri koyup düz bağlantıyı döndürür (geriye dönük uyumluluk).
func maybeUpgradeTLS(client net.Conn, cfg *tls.Config) (net.Conn, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(client, hdr); err != nil {
		return client, err
	}
	length := binary.BigEndian.Uint32(hdr[0:4])
	code := binary.BigEndian.Uint32(hdr[4:8])
	if length == 8 && code == pgSSLRequestCode {
		if _, err := client.Write([]byte{'S'}); err != nil {
			return client, err
		}
		tlsConn := tls.Server(client, cfg)
		if err := tlsConn.Handshake(); err != nil {
			return client, err
		}
		return tlsConn, nil
	}
	// SSLRequest değil -> okunan 8 baytı geri koy.
	return &prefixConn{Conn: client, prefix: hdr}, nil
}

// prefixConn, önceden okunmuş baytları ilk Read'lerde geri veren bir net.Conn
// sarmalayıcısıdır.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
