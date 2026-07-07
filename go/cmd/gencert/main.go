// gencert — VeriKalkanı için kendinden imzalı TLS sertifika + anahtar üretir.
//
// Kullanım:
//
//	go run ./cmd/gencert [dizin]   # varsayılan: geçerli dizin -> cert.pem, key.pem
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"verikalkani/internal/certs"
)

func main() {
	dir := "."
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}

	certPEM, keyPEM, err := certs.GenerateSelfSigned()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sertifika üretim hatası:", err)
		os.Exit(1)
	}

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "yazma hatası:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "yazma hatası:", err)
		os.Exit(1)
	}

	fmt.Printf("üretildi:\n  %s\n  %s\n\n", certPath, keyPath)
	fmt.Printf("kullanım:\n  VK_TLS=1 VK_TLS_CERT=%s VK_TLS_KEY=%s ./go/bin/proxy.exe\n", certPath, keyPath)
}
