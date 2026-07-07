package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"time"
)

// PostgreSQL SSLRequest sihirli kodu (protocol.h).
const pgSSLRequestCode = 80877103

// selfSignedTLS, bellek içi kendinden imzalı bir sertifikayla TLS yapılandırması
// üretir. Demo/geliştirme içindir; istemci sslmode=require ile (sertifika
// doğrulamadan) bağlanır.
func selfSignedTLS() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "verikalkani-proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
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
// sarmalayıcısıdır (SSLRequest olmayan bağlantıda tüketilen baytları kurtarır).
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
