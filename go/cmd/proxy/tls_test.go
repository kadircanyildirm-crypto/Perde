package main

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"verikalkani/internal/certs"
)

// M10: reloadCert dosyadan sertifika yükleyip atomik işaretçiye koymalı; sonraki
// yükleme (rotation) işaretçiyi güncellemeli.
func TestReloadCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	certPEM, keyPEM, err := certs.GenerateSelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := reloadCert(certPath, keyPath); err != nil {
		t.Fatalf("reloadCert: %v", err)
	}
	first := currentCert.Load()
	if first == nil {
		t.Fatal("sertifika yüklenmedi")
	}

	// İkinci (yeni) sertifikayla rotation -> işaretçi değişmeli.
	certPEM2, keyPEM2, _ := certs.GenerateSelfSigned()
	_ = os.WriteFile(certPath, certPEM2, 0o644)
	_ = os.WriteFile(keyPath, keyPEM2, 0o600)
	if err := reloadCert(certPath, keyPath); err != nil {
		t.Fatalf("reloadCert (rotation): %v", err)
	}
	if currentCert.Load() == first {
		t.Error("rotation sonrası sertifika işaretçisi güncellenmedi")
	}

	// Bozuk dosya -> hata (eski korunur).
	_ = os.WriteFile(certPath, []byte("bozuk"), 0o644)
	if err := reloadCert(certPath, keyPath); err == nil {
		t.Error("bozuk sertifika için hata bekleniyordu")
	}
}

// M10: VK_TLS_REQUIRE (require=true) iken SSLRequest'siz düz StartupMessage
// REDDEDİLMELİ (downgrade önleme).
func TestTLSRequireRejectsPlaintext(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// SSLRequest DEĞİL: length=8, code=196608 (protokol 3.0 StartupMessage başı).
		hdr := make([]byte, 8)
		binary.BigEndian.PutUint32(hdr[0:4], 8)
		binary.BigEndian.PutUint32(hdr[4:8], 196608)
		_, _ = c1.Write(hdr)
	}()

	_, err := maybeUpgradeTLS(c2, tlsConfigReloadable(), true)
	if !errors.Is(err, errTLSRequired) {
		t.Errorf("düz-metin reddedilmeliydi; err=%v", err)
	}
}
