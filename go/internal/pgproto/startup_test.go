package pgproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// startupMsg StartupMessage kurar: uzunluk(4) + protokol(4) + key\0value\0... + \0
func startupMsg(pairs ...string) []byte {
	body := []byte{0x00, 0x03, 0x00, 0x00} // protokol 3.0
	for _, s := range pairs {
		body = append(body, s...)
		body = append(body, 0)
	}
	body = append(body, 0) // sonlandırıcı
	msg := make([]byte, 4)
	binary.BigEndian.PutUint32(msg, uint32(len(body)+4))
	return append(msg, body...)
}

func sslRequest(code uint32) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[0:4], 8)
	binary.BigEndian.PutUint32(b[4:8], code)
	return b
}

func TestReadStartupUser(t *testing.T) {
	t.Run("normal user", func(t *testing.T) {
		u, raw, ok, err := ReadStartupUser(bytes.NewReader(startupMsg("user", "kadir", "database", "test")))
		if err != nil || !ok || u != "kadir" {
			t.Fatalf("u=%q ok=%v err=%v; \"kadir\",true,nil bekleniyordu", u, ok, err)
		}
		if len(raw) == 0 {
			t.Error("raw boş — upstream'e iletim için gerekli")
		}
	})

	t.Run("kullanicisiz startup ok=true", func(t *testing.T) {
		u, _, ok, err := ReadStartupUser(bytes.NewReader(startupMsg("database", "test")))
		if err != nil || !ok || u != "" {
			t.Fatalf("u=%q ok=%v err=%v; \"\",true,nil bekleniyordu", u, ok, err)
		}
	})

	t.Run("M3: yinelenen user fail-closed", func(t *testing.T) {
		_, _, ok, err := ReadStartupUser(bytes.NewReader(startupMsg("user", "admin", "user", "lowpriv")))
		if !errors.Is(err, errDupUser) {
			t.Fatalf("errDupUser bekleniyordu, err=%v", err)
		}
		if ok {
			t.Error("yinelenen user'da ok=false olmalı (bağlantı reddedilir)")
		}
	})

	t.Run("SSLRequest ok=false, ham iletilir", func(t *testing.T) {
		u, raw, ok, err := ReadStartupUser(bytes.NewReader(sslRequest(80877103)))
		if err != nil || ok || u != "" || len(raw) != 8 {
			t.Fatalf("SSLRequest: u=%q ok=%v err=%v len(raw)=%d", u, ok, err, len(raw))
		}
	})

	t.Run("GSSENCRequest ok=false", func(t *testing.T) {
		_, _, ok, err := ReadStartupUser(bytes.NewReader(sslRequest(80877104)))
		if err != nil || ok {
			t.Fatalf("GSSENCRequest: ok=%v err=%v; false,nil bekleniyordu", ok, err)
		}
	})

	t.Run("kısa/anlamsız uzunluk aynen iletilir", func(t *testing.T) {
		short := []byte{0, 0, 0, 4} // length=4 (<8) -> parse etme
		_, _, ok, err := ReadStartupUser(bytes.NewReader(short))
		if err != nil || ok {
			t.Fatalf("kısa mesaj: ok=%v err=%v; false,nil bekleniyordu", ok, err)
		}
	})
}
