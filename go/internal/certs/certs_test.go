package certs

import (
	"crypto/tls"
	"testing"
)

func TestGenerateSelfSigned(t *testing.T) {
	c, k, err := GenerateSelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(c, k); err != nil {
		t.Fatalf("üretilen sertifika/anahtar yüklenemedi: %v", err)
	}
}
