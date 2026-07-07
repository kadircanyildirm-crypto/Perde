package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Config, maskeleme kurallarının harici (JSON) gösterimidir. Böylece kurallar
// koddan çıkarılır ve yeniden derlemeden değiştirilebilir.
type Config struct {
	// ColumnRules: kolon adı -> PII türü ("tc_kimlik","credit_card","phone",
	// "email","iban").
	ColumnRules map[string]string `json:"column_rules"`
	// ValueScan: kolon kuralı olmayan değerlerde heuristik tarama açık mı?
	ValueScan bool `json:"value_scan"`
}

// FromFile bir JSON konfig dosyasından motor kurar.
func FromFile(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("konfig ayrıştırma: %w", err)
	}
	rules := make(map[string]Kind, len(c.ColumnRules))
	for col, kindStr := range c.ColumnRules {
		k, err := parseKind(kindStr)
		if err != nil {
			return nil, fmt.Errorf("kolon %q: %w", col, err)
		}
		rules[strings.ToLower(strings.TrimSpace(col))] = k
	}
	return &Engine{columnRules: rules, valueScan: c.ValueScan}, nil
}

func parseKind(s string) (Kind, error) {
	k := Kind(strings.ToLower(strings.TrimSpace(s)))
	switch k {
	case KindTC, KindCard, KindPhone, KindEmail, KindIBAN:
		return k, nil
	default:
		return KindNone, fmt.Errorf("bilinmeyen PII türü: %q (geçerli: tc_kimlik, credit_card, phone, email, iban)", s)
	}
}
