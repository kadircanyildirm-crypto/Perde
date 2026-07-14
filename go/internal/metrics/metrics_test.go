package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// E-HC: /reload durum-değiştiren yönetim ucudur; token BOŞ olsa bile
// kimlik-doğrulamasız tetiklenmemeli (okuma uçları token boşken açık olabilir).
func TestReloadRequiresTokenEvenWhenEmpty(t *testing.T) {
	m := New()
	reloaded := 0
	h := m.Handler("", func() { reloaded++ }) // token BOŞ

	// Okuma ucu (token boş) -> açık olmalı.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("/metrics token boşken açık olmalı, kod: %d", rec.Code)
	}

	// /reload (token boş) -> REDDEDİLMELİ.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/reload", nil))
	if rec.Code == http.StatusOK || reloaded != 0 {
		t.Errorf("E-HC: /reload token boşken reddedilmeliydi (kod: %d, reloaded: %d)", rec.Code, reloaded)
	}
}

// E-HC: token varsa /reload doğru token'la çalışmalı, yanlış token'la reddedilmeli.
func TestReloadWithToken(t *testing.T) {
	m := New()
	reloaded := 0
	h := m.Handler("gizli", func() { reloaded++ })

	// Yanlış token -> reddedilmeli.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/reload", nil)
	req.Header.Set("Authorization", "Bearer yanlis")
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK || reloaded != 0 {
		t.Error("yanlış token'la /reload reddedilmeliydi")
	}

	// Doğru token -> çalışmalı.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/reload?token=gizli", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || reloaded != 1 {
		t.Errorf("doğru token'la /reload çalışmalıydı (kod: %d, reloaded: %d)", rec.Code, reloaded)
	}
}

// /healthz her zaman açık (token'sız).
func TestHealthzAlwaysOpen(t *testing.T) {
	m := New()
	h := m.Handler("gizli", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("/healthz token'sız açık olmalı, kod: %d", rec.Code)
	}
}
