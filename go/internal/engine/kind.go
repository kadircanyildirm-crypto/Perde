// Package engine — veritabanından BAĞIMSIZ PII tespit ve maskeleme çekirdeği.
//
// Bu paket ağ, protokol veya veritabanı hakkında hiçbir şey bilmez. Girdi olarak
// (kolon adı, değer) alır; çıktı olarak (maskeli değer, maskelendi mi?) verir.
// Böylece hem Go proxy'si hem de (ileride) Rust portu aynı mantığı paylaşabilir
// ve saf birim testleriyle doğrulanabilir.
package engine

// Kind bir PII (kişisel veri) türünü belirtir.
type Kind string

const (
	KindNone     Kind = ""
	KindTC       Kind = "tc_kimlik"   // T.C. Kimlik Numarası
	KindCard     Kind = "credit_card" // kredi kartı
	KindPhone    Kind = "phone"       // telefon numarası
	KindEmail    Kind = "email"       // e-posta
	KindIBAN     Kind = "iban"        // IBAN (TR)
	KindEmbedded Kind = "embedded"    // C-HA: hücre İÇİNDE gömülü PII (JSON/dizi/metin)
)
