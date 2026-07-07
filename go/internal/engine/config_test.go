package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFromFile(t *testing.T) {
	dir := t.TempDir()

	good := filepath.Join(dir, "cfg.json")
	mustWrite(t, good, `{"column_rules":{"ssn":"tc_kimlik"},"value_scan":false}`)

	e, err := FromFile(good)
	if err != nil {
		t.Fatalf("FromFile: %v", err)
	}
	// Özel kolon adı "ssn" -> TC gibi maskelenmeli.
	if m, ok := e.Mask("ssn", "12345678901"); !ok || len(m) != 11 || m == "12345678901" {
		t.Errorf("ssn maskelenmedi: %q ok=%v", m, ok)
	}
	// value_scan kapalı ve email kuralı yok -> maskelenmemeli.
	if _, ok := e.Mask("email", "a@b.com"); ok {
		t.Error("value_scan kapalıyken kuralsız kolon maskelenmemeliydi")
	}

	// Bilinmeyen tür -> hata.
	bad := filepath.Join(dir, "bad.json")
	mustWrite(t, bad, `{"column_rules":{"x":"bilinmeyen"}}`)
	if _, err := FromFile(bad); err == nil {
		t.Error("bilinmeyen tür için hata bekleniyordu")
	}

	// Olmayan dosya -> hata.
	if _, err := FromFile(filepath.Join(dir, "yok.json")); err == nil {
		t.Error("olmayan dosya için hata bekleniyordu")
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestRolesYAML YAML ayrıştırmayı ve rol-tabanlı maskelemeyi doğrular.
func TestRolesYAML(t *testing.T) {
	dir := t.TempDir()
	yml := filepath.Join(dir, "cfg.yaml")
	mustWrite(t, yml, `
value_scan: true
column_rules:
  tc_kimlik: tc_kimlik
  phone: phone
roles:
  analyst:
    mask: [tc_kimlik]
  admin:
    mask: []
default_role: analyst
`)

	c, err := LoadConfig(yml)
	if err != nil {
		t.Fatalf("LoadConfig(yaml): %v", err)
	}

	// analyst: TC maskeli, telefon açık.
	a, err := c.EngineForRole("analyst")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Mask("tc_kimlik", "12345678901"); !ok {
		t.Error("analyst TC'yi maskelemeli")
	}
	if _, ok := a.Mask("phone", "5551234567"); ok {
		t.Error("analyst telefonu maskelememeli")
	}

	// admin: hiçbir şey maskelenmez.
	ad, err := c.EngineForRole("admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ad.Mask("tc_kimlik", "12345678901"); ok {
		t.Error("admin hiçbir şeyi maskelememeli")
	}

	// Boş rol -> default_role (analyst).
	d, _ := c.EngineForRole("")
	if _, ok := d.Mask("phone", "5551234567"); ok {
		t.Error("default(analyst) telefonu maskelememeli")
	}

	// Bilinmeyen rol -> hata.
	if _, err := c.EngineForRole("hacker"); err == nil {
		t.Error("bilinmeyen rol hata vermeliydi")
	}
}
