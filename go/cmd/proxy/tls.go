package main

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"

	"verikalkani/internal/certs"
)

// currentCert, dinleyici (client-facing) TLS sertifikasının atomik işaretçisidir.
// M10: hot-reload (SIGHUP / POST /reload) ile yenilenir; GetCertificate callback'i
// her el-sıkışmada buradan okur -> sertifika rotasyonu için yeniden başlatma gerekmez.
var currentCert atomic.Pointer[tls.Certificate]

// reloadCert dosyadan PEM sertifika+anahtar yükleyip atomik işaretçiye koyar (M10).
func reloadCert(certPath, keyPath string) error {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	currentCert.Store(&cert)
	return nil
}

// tlsConfigReloadable, sertifikayı her el-sıkışmada atomik işaretçiden okuyan
// (canlı-yenilenebilir) bir Config döndürür.
func tlsConfigReloadable() *tls.Config {
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return currentCert.Load(), nil
		},
		MinVersion: tls.VersionTLS12,
	}
}

// PostgreSQL SSLRequest / GSSENCRequest sihirli kodları (protocol.h).
const pgSSLRequestCode = 80877103
const pgGSSEncRequestCode = 80877104

// refuseSSL, TLS KAPALI PostgreSQL modunda istemcinin SSLRequest/GSSENCRequest'ini
// karşılar ve tek-byte 'N' (desteklenmiyor) yanıtı verir; bu istekleri upstream'e
// İLETMEZ. C5: aksi halde istemci ile DB, proxy'nin çerçeveleyemediği bir TLS
// tüneli kurar (maskeleme tümüyle baypas) VE DB'nin tek-byte 'S'/'N' yanıtı
// framer'da tamponlanıp asla iletilmediğinden bağlantı deadlock olur. SSLRequest
// olmayan ilk mesajın 8 baytını prefixConn ile geri koyar (gerçek StartupMessage).
func refuseSSL(client net.Conn) (net.Conn, error) {
	for {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(client, hdr); err != nil {
			return client, err
		}
		length := binary.BigEndian.Uint32(hdr[0:4])
		code := binary.BigEndian.Uint32(hdr[4:8])
		if length == 8 && (code == pgSSLRequestCode || code == pgGSSEncRequestCode) {
			if _, err := client.Write([]byte{'N'}); err != nil { // SSL/GSS desteklenmiyor
				return client, err
			}
			continue // sıradaki mesajı bekle (gerçek StartupMessage veya tekrar istek)
		}
		return &prefixConn{Conn: client, prefix: hdr}, nil // SSLRequest değil -> geri koy
	}
}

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
	currentCert.Store(&cert)
	return tlsConfigReloadable(), nil
}

// upgradeUpstreamTLS, PostgreSQL upstream bağlantısını TLS'e yükseltir (G-08:
// proxy→DB şifreleme). PG SSLRequest gönderir; DB 'S' derse TLS handshake yapar.
// insecure=true sunucu sertifikasını doğrulamaz (kendinden imzalı DB için).
func upgradeUpstreamTLS(conn net.Conn, serverName string, insecure bool) (net.Conn, error) {
	req := make([]byte, 8)
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], pgSSLRequestCode)
	if _, err := conn.Write(req); err != nil {
		return conn, err
	}
	resp := make([]byte, 1)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return conn, err
	}
	if resp[0] != 'S' {
		return conn, fmt.Errorf("upstream TLS'i reddetti (yanıt %q)", resp[0])
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure, //nolint (kendinden imzalı DB için opsiyonel)
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return conn, err
	}
	return tlsConn, nil
}

// loadTLS, dosyadan PEM sertifika + anahtar yükler ve canlı-yenilenebilir bir
// Config döndürür (M10: hot-reload için GetCertificate + atomik işaretçi).
func loadTLS(certPath, keyPath string) (*tls.Config, error) {
	if err := reloadCert(certPath, keyPath); err != nil {
		return nil, err
	}
	return tlsConfigReloadable(), nil
}

var errTLSRequired = fmt.Errorf("VK_TLS_REQUIRE: düz-metin bağlantı reddedildi (TLS zorunlu)")

// maybeUpgradeTLS, PostgreSQL SSLRequest'i ele alır. İstemci SSLRequest gönderdiyse
// 'S' (SSL destekleniyor) yanıtı verir ve bağlantıyı TLS'e yükseltir. Aksi halde:
// require=true ise bağlantıyı REDDEDER (M10: downgrade önleme), değilse okunan
// baytları geri koyup düz bağlantıyı döndürür (geriye dönük uyumluluk).
func maybeUpgradeTLS(client net.Conn, cfg *tls.Config, require bool) (net.Conn, error) {
	for {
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
		// E-HA: GSSENCRequest de bir şifreleme müzakeresidir. Ele alınmazsa,
		// require=false yolunda 8 baytı geri koyup upstream'e iletirdik → istemci ile
		// DB proxy'nin ÇERÇEVELEYEMEDİĞİ bir GSSAPI-şifreli tünel kurar (maskeleme
		// tümüyle baypas, C5'in TLS-yolu karşılığı). 'N' ile reddet; istemci sıradaki
		// mesajda SSLRequest veya düz StartupMessage'a düşer (döngü ile beklenir —
		// özyineleme değil: kötü niyetli çok-GSSENCRequest'te stack taşmasını önler).
		if length == 8 && code == pgGSSEncRequestCode {
			if _, err := client.Write([]byte{'N'}); err != nil {
				return client, err
			}
			continue
		}
		if require {
			// M10: TLS zorunlu — düz StartupMessage ile downgrade'e izin verme.
			return client, errTLSRequired
		}
		// SSLRequest/GSSENCRequest değil -> okunan 8 baytı geri koy.
		return &prefixConn{Conn: client, prefix: hdr}, nil
	}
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
