package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config, maskeleme kurallarının harici (JSON veya YAML) gösterimidir.
type Config struct {
	// ColumnRules: kolon adı -> PII türü. Yerleşik kurallara EKLENİR/onları geçersiz
	// kılar (L2: silmez) — böylece kısmi config yerleşik PII kapsamını kaybetmez.
	ColumnRules map[string]string `json:"column_rules" yaml:"column_rules"`
	// ValueScan: kolon kuralı olmayan değerlerde heuristik tarama açık mı?
	// L2: belirtilmezse (nil) VARSAYILAN AÇIK — config unutulunca sessizce
	// kapanıp sızıntı olmasın. Açıkça false verilirse kapanır.
	ValueScan *bool `json:"value_scan" yaml:"value_scan"`
	// Roles: rol adı -> politika. Boşsa rol-tabanlı maskeleme kapalıdır
	// (tüm tespit edilenler maskelenir).
	Roles map[string]RolePolicy `json:"roles" yaml:"roles"`
	// DefaultRole: VK_ROLE verilmediğinde kullanılacak rol.
	DefaultRole string `json:"default_role" yaml:"default_role"`
	// UserRoles: veritabanı kullanıcı adı -> rol. Bağlanan kullanıcıya göre
	// politika seçmek için (StartupMessage'dan türetilir).
	UserRoles map[string]string `json:"user_roles" yaml:"user_roles"`
}

// Policy, kullanıcı→rol→motor eşlemesini önceden kurulmuş motorlarla tutar.
// EngineForUser eşzamanlı güvenle çağrılabilir (salt okunur).
type Policy struct {
	userRoles map[string]string
	engines   map[string]*Engine // rol -> motor
	fallback  *Engine            // kullanıcı eşleşmezse
}

// DefaultPolicy, kullanıcı/rol ayrımı olmayan (her tespiti maskeleyen) politika.
func DefaultPolicy() *Policy {
	return &Policy{fallback: Default()}
}

// Policy, config'den kullanıcı-farkında bir politika kurar. fallbackRole boşsa
// DefaultRole kullanılır.
func (c *Config) Policy(fallbackRole string) (*Policy, error) {
	p := &Policy{userRoles: c.UserRoles, engines: make(map[string]*Engine, len(c.Roles))}
	for role := range c.Roles {
		e, err := c.EngineForRole(role)
		if err != nil {
			return nil, err
		}
		p.engines[role] = e
	}
	f, err := c.EngineForRole(fallbackRole)
	if err != nil {
		return nil, err
	}
	p.fallback = f

	// E-HD: user_roles'taki her rol, roles'ta TANIMLI olmalı. Aksi halde EngineForUser
	// o kullanıcıyı sessizce fallback'e düşürür; fallback izin-verici (ör. admin) ise
	// bir yazım hatası (`analyst` yerine tanımsız `analyt`) SESSİZ PII sızıntısı olur.
	// M3 gibi fail-closed: yükleme zamanında reddet.
	for user, role := range c.UserRoles {
		if _, ok := p.engines[role]; !ok {
			return nil, fmt.Errorf("user_roles: '%s' kullanıcısı tanımsız rol %q'e işaret ediyor (roles bölümünde yok)", user, role)
		}
	}
	return p, nil
}

// EngineForUser, kullanıcıya karşılık gelen motoru döndürür (yoksa fallback).
func (p *Policy) EngineForUser(user string) *Engine {
	if p == nil {
		return Default()
	}
	if role, ok := p.userRoles[user]; ok {
		if e, ok := p.engines[role]; ok {
			return e
		}
	}
	return p.fallback
}

// RolePolicy bir rolün hangi PII türlerini maskeleyeceğini belirtir.
// Boş liste -> hiçbir şey maskelenmez (ör. admin).
type RolePolicy struct {
	Mask []string `json:"mask" yaml:"mask"`
}

// LoadConfig bir JSON veya YAML konfig dosyasını okur (uzantıya göre).
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		err = yaml.Unmarshal(data, &c)
	} else {
		err = json.Unmarshal(data, &c)
	}
	if err != nil {
		return nil, fmt.Errorf("konfig ayrıştırma: %w", err)
	}
	return &c, nil
}

// EngineForRole, verilen rol için bir motor kurar. Rol boşsa DefaultRole
// kullanılır. Config'de hiç rol tanımlı değilse rol yok sayılır ve tüm tespit
// edilen türler maskelenir.
func (c *Config) EngineForRole(role string) (*Engine, error) {
	rules, err := c.buildRules()
	if err != nil {
		return nil, err
	}
	e := &Engine{columnRules: rules, valueScan: c.valueScanEnabled()}

	if len(c.Roles) == 0 {
		return e, nil // rol-tabanlı politika yok -> hepsini maskele
	}
	if role == "" {
		role = c.DefaultRole
	}
	pol, ok := c.Roles[role]
	if !ok {
		return nil, fmt.Errorf("bilinmeyen rol: %q", role)
	}
	allowed := make(map[Kind]bool) // boş -> hiçbir şey maskelenmez (admin)
	for _, ks := range pol.Mask {
		k, err := parseKind(ks)
		if err != nil {
			return nil, fmt.Errorf("rol %q: %w", role, err)
		}
		allowed[k] = true
	}
	e.allowedMask = allowed
	return e, nil
}

// valueScanEnabled L2: value_scan belirtilmemişse (nil) varsayılan AÇIK.
func (c *Config) valueScanEnabled() bool {
	return c.ValueScan == nil || *c.ValueScan
}

// RoleMasksNothing H7: verilen rol (boşsa DefaultRole) tanımlı ama maske listesi
// boş mu — yani o rol HİÇBİR şeyi maskelemiyor mu? Böyle bir varsayılan rol
// eşleşmeyen kullanıcılar için fail-open (maskeleme yok) demektir; çağıran uyarır.
func (c *Config) RoleMasksNothing(role string) bool {
	if role == "" {
		role = c.DefaultRole
	}
	p, ok := c.Roles[role]
	return ok && len(p.Mask) == 0
}

// buildRules yerleşik kuralların ÜZERİNE config kurallarını ekler (L2: merge,
// replace değil). Böylece kısmi bir config (ör. yalnız "ssn") yerleşik
// tc_kimlik/email/phone/... kapsamını kaybetmez.
func (c *Config) buildRules() (map[string]Kind, error) {
	rules := defaultColumnRules() // yerleşik kapsamla başla
	for col, kindStr := range c.ColumnRules {
		k, err := parseKind(kindStr)
		if err != nil {
			return nil, fmt.Errorf("kolon %q: %w", col, err)
		}
		rules[strings.ToLower(strings.TrimSpace(col))] = k // ekle/geçersiz kıl
	}
	return rules, nil
}

// FromFile bir konfig dosyasından (varsayılan rolle) motor kurar. Geriye dönük
// uyumluluk için korunur.
func FromFile(path string) (*Engine, error) {
	c, err := LoadConfig(path)
	if err != nil {
		return nil, err
	}
	return c.EngineForRole("")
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
