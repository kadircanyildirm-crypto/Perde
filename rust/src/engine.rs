//! DB-BAĞIMSIZ PII tespit + maskeleme çekirdeği (Go `internal/engine` portu).
//!
//! Ağ/protokol/DB bilmez. `mask(kolon, değer)` -> maskeli değer (aynı byte
//! uzunluğunda) veya None. Saf `std`, ekstra bağımlılık yok.

use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Tc,
    Card,
    Phone,
    Email,
    Iban,
}

pub struct Engine {
    column_rules: HashMap<&'static str, Kind>,
    value_scan: bool,
}

impl Engine {
    /// Varsayılan kolon kuralları + değer taraması açık motor.
    pub fn new() -> Self {
        let mut m = HashMap::new();
        let rules: &[(&'static str, Kind)] = &[
            ("tc_kimlik", Kind::Tc),
            ("tckn", Kind::Tc),
            ("tc", Kind::Tc),
            ("kimlik_no", Kind::Tc),
            ("credit_card", Kind::Card),
            ("card", Kind::Card),
            ("kart", Kind::Card),
            ("kart_no", Kind::Card),
            ("kredi_karti", Kind::Card),
            ("phone", Kind::Phone),
            ("telefon", Kind::Phone),
            ("gsm", Kind::Phone),
            ("tel", Kind::Phone),
            ("email", Kind::Email),
            ("e_posta", Kind::Email),
            ("eposta", Kind::Email),
            ("mail", Kind::Email),
            ("iban", Kind::Iban),
        ];
        for (k, v) in rules {
            m.insert(*k, *v);
        }
        Engine {
            column_rules: m,
            value_scan: true,
        }
    }

    fn classify(&self, column: &str, value: &str) -> Option<Kind> {
        let c = column.trim().to_ascii_lowercase();
        if let Some(k) = self.column_rules.get(c.as_str()) {
            return Some(*k);
        }
        if self.value_scan {
            return scan_value(value.trim());
        }
        None
    }

    /// Maskeli değeri döndürür (orijinalle AYNI byte uzunluğunda). Maskeleme
    /// yapılmadıysa veya uzunluk korunamıyorsa None (fail-open). Go `Mask`
    /// paritesi; testlerde kullanılır (binary yolda mask_styled tercih edilir).
    #[allow(dead_code)]
    pub fn mask(&self, column: &str, value: &str) -> Option<String> {
        self.mask_styled(column, value, false)
    }

    /// H11: tip-farkında maskeleme. numeric_safe true ise (kolon int/numeric)
    /// maske '0' ile yapılır → maskeli değer geçerli bir sayı kalır ve istemci
    /// sürücüsü type-casting hatası vermez (Go MaskStyled paritesi). Aksi halde '*'.
    pub fn mask_styled(&self, column: &str, value: &str, numeric_safe: bool) -> Option<String> {
        if let Some(k) = self.classify(column, value) {
            let mb = if numeric_safe { b'0' } else { b'*' };
            let masked = mask_for(k, value, mb);
            return if masked.len() == value.len() {
                Some(masked)
            } else {
                None
            };
        }
        // C-HA: değerin TAMAMI PII değil ama İÇİNDE gömülü PII olabilir (jsonb, dizi,
        // composite). Yalnız YAPISAL değerlerde — düz serbest metin H6 kapsamında.
        // Sayısal kolonda anlamsız (atla). Go MaskStyledK paritesi.
        if self.value_scan && !numeric_safe && looks_structured(value) {
            return scan_embedded(value);
        }
        None
    }
}

/// Değer JSON/dizi/composite gibi YAPISAL mı (gömülü PII taraması yalnız bunlarda;
/// serbest metin H6 kapsamında). Go `looksStructured` paritesi.
fn looks_structured(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'{' | b'[' | b'(' | b'"'))
}

impl Engine {
    /// H8/M2 (C-HB paritesi): metin İÇİNDEKİ gömülü PII'yi maskeler. Hata mesajı
    /// (ErrorResponse) alanları için — yapısal ön-filtre YOK (sistem mesajıdır, veri
    /// değil; `Key (email)=(x@y.com)` gibi serbest metinde de PII maskelenir).
    /// Go `Engine.ScanText` paritesi. Değişiklik yoksa None.
    pub fn scan_text(&self, s: &str) -> Option<String> {
        scan_embedded(s)
    }
}

/// Metin İÇİNDEKİ gömülü PII'yi (e-posta, IBAN, TC, kart) bulup her birini AYNI
/// byte uzunluğunda maskeler; değişiklik yoksa None. Go `ScanText` paritesi
/// (telefon YOK — serbest metinde yalancı-pozitif). Token = boşluksuz PII-karakter
/// dizisi (jsonb/dizi değerleri boşluksuzdur).
fn scan_embedded(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = bytes.to_vec();
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if !is_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        let token = &s[start..i];
        if let Some(k) = classify_embedded(token) {
            let masked = mask_for(k, token, b'*');
            if masked.len() == token.len() {
                out[start..i].copy_from_slice(masked.as_bytes());
                changed = true;
            }
        }
    }
    if changed {
        String::from_utf8(out).ok()
    } else {
        None
    }
}

fn is_token_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'%' | b'+' | b'-' | b'@')
}

/// Gömülü bir token'ı sınıflandırır (checksum'lı — yalancı-pozitif düşük).
fn classify_embedded(token: &str) -> Option<Kind> {
    if token.contains('@') {
        return if valid_email(token) {
            Some(Kind::Email)
        } else {
            None
        };
    }
    if (token.starts_with("TR") || token.starts_with("tr")) && valid_iban_tr(token) {
        return Some(Kind::Iban);
    }
    if token.bytes().all(|b| b.is_ascii_digit()) {
        if token.len() == 11 && valid_tc(token) {
            return Some(Kind::Tc);
        }
        if (13..=19).contains(&token.len()) && valid_luhn(token) && looks_like_card_iin(token) {
            return Some(Kind::Card); // C-ME: kart IIN öneki şartı
        }
    }
    None
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

fn scan_value(v: &str) -> Option<Kind> {
    if valid_tc(v) {
        Some(Kind::Tc)
    } else if valid_iban_tr(v) {
        Some(Kind::Iban)
    } else if valid_email(v) {
        Some(Kind::Email)
    } else if is_bare_numeric(v) && valid_tc(&only_digits(v)) {
        // C-MC: biçimli TC (`100 00000146`) — ayraçlı ama sade sayı (checksum güçlü).
        Some(Kind::Tc)
    } else if is_bare_numeric(v) && valid_luhn(v) && looks_like_card_iin(v) {
        // C-ME: yalnız bilinen kart IIN öneki (3-6). Luhn-geçen sipariş/hesap no'ları
        // (1,2,7,8,9 ile başlayan) kart sanılıp bozulmaz.
        Some(Kind::Card)
    } else if is_bare_numeric(v) && looks_phone_tr(v) {
        // H6: değerin TAMAMI sade bir telefon ise maskele; serbest metindeki
        // gömülü rakamlar (harf içeren) kapsam dışı -> veri bozulmaz (Go paritesi).
        Some(Kind::Phone)
    } else {
        None
    }
}

/// C-ME: Luhn-geçen bir sayının GERÇEKTEN kart olma olasılığını artırır. Gerçek
/// kartlar bilinen IIN ile başlar: 3 (Amex/Diners/JCB), 4 (Visa), 5 (Mastercard),
/// 6 (Discover/UnionPay). Rastgele sipariş/hesap no'ları (1,2,7,8,9) kart sayılmaz.
fn looks_like_card_iin(s: &str) -> bool {
    matches!(only_digits(s).bytes().next(), Some(b'3'..=b'6'))
}

/// H6: değer yalnızca rakam ve sayı-ayraçlarından mı oluşuyor (harf yok)?
/// Kart/telefon değer-taramasında serbest-metin yanlış-pozitifini önler.
fn is_bare_numeric(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() {
        return false;
    }
    let mut has_digit = false;
    for c in s.bytes() {
        match c {
            b'0'..=b'9' => has_digit = true,
            b' ' | b'-' | b'.' | b'+' | b'(' | b')' | b'/' => {}
            _ => return false,
        }
    }
    has_digit
}

// ---- Doğrulayıcılar ----

fn only_digits(s: &str) -> String {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b as char)
        .collect()
}

/// T.C. Kimlik No doğrular (11 hane + checksum).
pub fn valid_tc(s: &str) -> bool {
    if s.len() != 11 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let d: Vec<i32> = s.bytes().map(|b| (b - b'0') as i32).collect();
    if d[0] == 0 {
        return false;
    }
    let odd = d[0] + d[2] + d[4] + d[6] + d[8];
    let even = d[1] + d[3] + d[5] + d[7];
    let mut c10 = ((odd * 7) - even) % 10;
    if c10 < 0 {
        c10 += 10;
    }
    if c10 != d[9] {
        return false;
    }
    let sum: i32 = d[..10].iter().sum();
    sum % 10 == d[10]
}

/// Kredi kartı Luhn doğrulaması (13-19 hane).
pub fn valid_luhn(s: &str) -> bool {
    let digits = only_digits(s);
    let n = digits.len();
    if !(13..=19).contains(&n) {
        return false;
    }
    let mut sum = 0i32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut x = (b - b'0') as i32;
        if double {
            x *= 2;
            if x > 9 {
                x -= 9;
            }
        }
        sum += x;
        double = !double;
    }
    sum % 10 == 0
}

/// Basit ama pratik e-posta doğrulaması (regex'siz).
pub fn valid_email(s: &str) -> bool {
    let s = s.trim();
    if s.contains(' ') {
        return false;
    }
    let at = match s.find('@') {
        Some(i) => i,
        None => return false,
    };
    let (local, domain) = (&s[..at], &s[at + 1..]);
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let dot = match domain.rfind('.') {
        Some(i) => i,
        None => return false,
    };
    let tld = &domain[dot + 1..];
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    !domain[..dot].is_empty()
}

/// TR IBAN doğrular (26 karakter, TR ön eki, mod-97 == 1).
pub fn valid_iban_tr(s: &str) -> bool {
    let s: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    if s.len() != 26 {
        return false;
    }
    let b = s.as_bytes();
    if b[0] != b'T' || b[1] != b'R' {
        return false;
    }
    // İlk 4 karakteri sona taşı, harfleri sayıya çevir (A=10..Z=35), mod 97.
    let rearranged = format!("{}{}", &s[4..], &s[..4]);
    let mut rem: u64 = 0;
    for c in rearranged.bytes() {
        if c.is_ascii_digit() {
            rem = (rem * 10 + (c - b'0') as u64) % 97;
        } else if c.is_ascii_uppercase() {
            rem = (rem * 100 + (c - b'A') as u64 + 10) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Değerin bir TR telefon numarasına benzeyip benzemediği. Değer taramasında da
/// kullanılır (G-01/G-03): değerin tamamı telefon ise maskelenir.
pub fn looks_phone_tr(s: &str) -> bool {
    let d = only_digits(s);
    let b = d.as_bytes();
    match d.len() {
        10 if b[0] == b'5' => true,
        11 if b[0] == b'0' && b[1] == b'5' => true,
        12 if b[0] == b'9' && b[1] == b'0' && b[2] == b'5' => true,
        _ => false,
    }
}

// ---- Maskeleme (hep aynı byte uzunluğu) ----

fn mask_middle(s: &str, front: usize, back: usize, mb: u8) -> String {
    let mut b = s.as_bytes().to_vec();
    let len = b.len();
    if front + back >= len {
        for x in b.iter_mut() {
            *x = mb;
        }
    } else {
        for x in b.iter_mut().take(len - back).skip(front) {
            *x = mb;
        }
    }
    String::from_utf8(b).unwrap_or_else(|_| s.to_string())
}

fn mask_email(s: &str, mb: u8) -> String {
    match s.find('@') {
        Some(at) if at > 1 => {
            let mut b = s.as_bytes().to_vec();
            for x in b.iter_mut().take(at).skip(1) {
                *x = mb;
            }
            String::from_utf8(b).unwrap_or_else(|_| s.to_string())
        }
        _ => mask_middle(s, 1, 0, mb),
    }
}

fn mask_for(k: Kind, s: &str, mb: u8) -> String {
    match k {
        Kind::Tc => mask_middle(s, 3, 2, mb),
        Kind::Card => mask_middle(s, 0, 4, mb),
        Kind::Phone => mask_middle(s, 3, 0, mb),
        Kind::Email => mask_email(s, mb),
        Kind::Iban => mask_middle(s, 4, 4, mb),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc() {
        for s in ["10000000146", "19191919190"] {
            assert!(valid_tc(s), "{s} geçerli olmalı");
        }
        for s in [
            "00000000000",
            "12345678901",
            "11111111111",
            "1234567890",
            "29292929292",
        ] {
            assert!(!valid_tc(s), "{s} geçersiz olmalı");
        }
    }

    #[test]
    fn luhn() {
        for s in ["4111111111111111", "5500005555555559", "4000000000000002"] {
            assert!(valid_luhn(s));
        }
        for s in ["4111111111111112", "0000000000000001", "1234"] {
            assert!(!valid_luhn(s));
        }
    }

    #[test]
    fn iban() {
        assert!(valid_iban_tr("TR330006100519786457841326"));
        assert!(valid_iban_tr("TR33 0006 1005 1978 6457 8413 26"));
        for s in [
            "TR330006100519786457841327",
            "DE89370400440532013000",
            "XX330006100519786457841326",
        ] {
            assert!(!valid_iban_tr(s));
        }
    }

    #[test]
    fn email() {
        for s in ["ahmet@example.com", "a.b+c@sub.domain.co", "x_y@a-b.io"] {
            assert!(valid_email(s), "{s}");
        }
        for s in ["abc", "a@b", "@x.com", "a@b.", "a b@c.com"] {
            assert!(!valid_email(s), "{s}");
        }
    }

    #[test]
    fn phone() {
        for s in ["5551234567", "05551234567", "905551234567"] {
            assert!(looks_phone_tr(s), "{s}");
        }
        for s in ["1234567890", "555", "5551234567890", "4441234567"] {
            assert!(!looks_phone_tr(s), "{s}");
        }
    }

    #[test]
    fn mask_len_and_content() {
        let e = Engine::new();
        assert_eq!(
            e.mask("credit_card", "4111111111111111").as_deref(),
            Some("************1111")
        );
        assert_eq!(
            e.mask("email", "ahmet@example.com").as_deref(),
            Some("a****@example.com")
        );
        assert_eq!(e.mask("phone", "5551234567").as_deref(), Some("555*******"));
        assert_eq!(
            e.mask("tc_kimlik", "10000000146").as_deref(),
            Some("100******46")
        );
        // hassas olmayan -> None
        assert_eq!(e.mask("full_name", "Ahmet Yılmaz"), None);
        assert_eq!(e.mask("city", "İstanbul"), None);
        // değer taraması (beklenmedik kolon)
        assert!(e.mask("notlar", "10000000146").is_some());
    }

    #[test]
    fn mask_styled_numeric() {
        // H11: sayısal-güvenli maske '0' ile yapılır -> maskeli değer geçerli
        // sayı kalır (istemci type-cast çökmesi önlenir). Orta '0', ilk3+son2 korunur.
        let e = Engine::new();
        assert_eq!(
            e.mask_styled("tc_kimlik", "10000000146", true).as_deref(),
            Some("10000000046")
        );
        assert_eq!(
            e.mask_styled("tc_kimlik", "10000000146", false).as_deref(),
            Some("100******46")
        );
    }

    #[test]
    fn h6_no_false_positive_on_free_text() {
        // H6: harf içeren serbest metin kart/telefon sanılıp maskelenmemeli.
        let e = Engine::new();
        assert_eq!(e.mask("aciklama", "siparis 321234567 numarali"), None);
        assert_eq!(
            e.mask("aciklama", "Fatura No 4111111111111111 odendi"),
            None
        );
        // sade numaralar hâlâ yakalanmalı
        assert!(e.mask("aciklama", "4111 1111 1111 1111").is_some());
        assert!(e.mask("aciklama", "5551234567").is_some());
        assert!(is_bare_numeric("+90 (555) 123-45-67"));
        assert!(!is_bare_numeric("abc123"));
    }

    // C-HB: gömülü PII (jsonb/dizi/composite) maskelenmeli — Go C-HA paritesi.
    #[test]
    fn embedded_pii_in_structured_cells() {
        let e = Engine::new();
        let cases = [
            (
                r#"{"tc_kimlik":"10000000146","sehir":"Ankara"}"#,
                "10000000146",
            ),
            (r#"{"mail":"kadir@example.com"}"#, "kadir@example.com"),
            (
                r#"{"iban":"TR330006100519786457841326"}"#,
                "TR330006100519786457841326",
            ),
            (r#"{"card":"4111111111111111"}"#, "4111111111111111"),
            ("{10000000146,aktif}", "10000000146"),
        ];
        for (val, leaked) in cases {
            let masked = e
                .mask("data", val)
                .unwrap_or_else(|| panic!("maskelenmedi: {val}"));
            assert_eq!(masked.len(), val.len(), "uzunluk değişti: {val}");
            assert!(!masked.contains(leaked), "SIZINTI: {leaked} -> {masked}");
        }
    }

    // C-HB + H6: düz serbest metin YAPISAL değildir; maskelenMEMELİ (Go paritesi).
    #[test]
    fn embedded_skips_free_text() {
        let e = Engine::new();
        assert_eq!(
            e.mask("aciklama", "Fatura No 4111111111111111 odendi"),
            None
        );
        assert_eq!(e.mask("aciklama", "Musteri 10000000146 kayitli"), None);
    }

    // C-MC: biçimli TC değer taramasında yakalanmalı; C-ME: IIN'siz Luhn-sayısı değil.
    #[test]
    fn formatted_tc_and_card_iin() {
        let e = Engine::new();
        // C-MC: ayraçlı TC
        assert!(
            e.mask("x", "100 00000146").is_some(),
            "biçimli TC yakalanmalı"
        );
        assert!(e.mask("x", "100-00000-146").is_some());
        // C-ME: Luhn geçen ama IIN yok (1 ile başlar) -> kart değil
        assert!(valid_luhn("1234567890123452"), "ön koşul");
        assert_eq!(
            e.mask("siparis", "1234567890123452"),
            None,
            "C-ME: sipariş no bozulmamalı"
        );
        // gerçek kartlar (3-6) yakalanmalı
        for c in ["4111111111111111", "5500005555555559", "340000000000009"] {
            assert!(e.mask("x", c).is_some(), "gerçek kart: {c}");
        }
    }

    // C-HB: numeric_safe kolonda gömülü tarama atlanmalı.
    #[test]
    fn embedded_skipped_for_numeric() {
        let e = Engine::new();
        assert_eq!(
            e.mask_styled("bakiye", r#"{"card":"4111111111111111"}"#, true),
            None
        );
        assert!(e
            .mask_styled("data", r#"{"card":"4111111111111111"}"#, false)
            .is_some());
    }

    // C-HB: scan_text (ErrorResponse yolu) gömülü PII'yi maskeler, aynı uzunluk.
    #[test]
    fn scan_text_masks_embedded() {
        let e = Engine::new();
        let m = e
            .scan_text("Key (email)=(kadir@example.com) already exists")
            .unwrap();
        assert!(!m.contains("kadir@example.com"), "e-posta sızdı: {m}");
        assert!(m.contains("already exists"), "bağlam bozuldu: {m}");
        assert_eq!(
            m.len(),
            "Key (email)=(kadir@example.com) already exists".len()
        );
        // PII yoksa None.
        assert!(e.scan_text("duplicate key value").is_none());
    }
}
