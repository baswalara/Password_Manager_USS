//! Strict field validation. Every value that enters the vault – from the UI,
//! a CSV import, a backup or the browser bridge – passes through here.
//! Errors carry the field name only, never the rejected value.

use url::Url;

use crate::VaultError;

/// Maximum title length (characters).
pub const MAX_TITLE: usize = 200;
/// Maximum username length.
pub const MAX_USERNAME: usize = 512;
/// Maximum password length.
pub const MAX_PASSWORD: usize = 4096;
/// Maximum URL length.
pub const MAX_URL: usize = 2048;
/// Maximum notes length.
pub const MAX_NOTES: usize = 10_000;
/// Maximum number of tags per credential.
pub const MAX_TAGS: usize = 16;
/// Maximum tag length.
pub const MAX_TAG: usize = 32;

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Invisible formatting characters that can visually spoof displayed text
/// ("Trojan Source"-style attacks): bidi embeddings/overrides/isolates,
/// zero-width space, line/paragraph separators and the BOM.
///
/// This is the original (BUG-009) set and is what *stored* data is checked
/// against, so vaults written by earlier versions keep opening. New input is
/// checked against the complete set in [`is_format_char`] (BUG-033).
pub fn is_spoofing_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Every Unicode *format* character (general category Cf, Unicode 16) plus
/// the line/paragraph separators: invisible characters that change how
/// neighbouring text is displayed – bidi marks (LRM/RLM/ALM), joiners,
/// soft hyphen, word joiner, invisible operators, tag characters …
pub fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Strict check for *new* displayed text (titles, usernames, tags, labels):
/// no control characters and no invisible format characters (BUG-033).
pub fn display_text(s: &str, field: &'static str) -> Result<(), VaultError> {
    if s.chars().any(|c| c.is_control() || is_format_char(c)) {
        Err(VaultError::Invalid(field))
    } else {
        Ok(())
    }
}

fn has_unsafe_display_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_spoofing_char(c))
}

fn check_len(s: &str, max: usize, field: &'static str) -> Result<(), VaultError> {
    // Cheap byte-length pre-check before counting characters.
    if s.len() > max * 4 || s.chars().count() > max {
        return Err(VaultError::Invalid(field));
    }
    Ok(())
}

/// Credential id: 32 lowercase hex characters.
pub fn id(s: &str) -> Result<(), VaultError> {
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(VaultError::Invalid("credential id"))
    }
}

/// Title: 1–200 characters, no control characters.
pub fn title(s: &str) -> Result<(), VaultError> {
    check_len(s, MAX_TITLE, "title")?;
    if s.trim().is_empty() || has_unsafe_display_chars(s) {
        return Err(VaultError::Invalid("title"));
    }
    Ok(())
}

/// Username: up to 512 characters, no control characters.
pub fn username(s: &str) -> Result<(), VaultError> {
    check_len(s, MAX_USERNAME, "username")?;
    if has_unsafe_display_chars(s) {
        return Err(VaultError::Invalid("username"));
    }
    Ok(())
}

/// Password: up to 4096 characters, no control characters (they are never
/// part of real passwords and cause paste/injection problems).
pub fn password(s: &str) -> Result<(), VaultError> {
    check_len(s, MAX_PASSWORD, "password")?;
    if has_control(s) {
        return Err(VaultError::Invalid("password"));
    }
    Ok(())
}

/// Notes: up to 10 000 characters; newlines and tabs allowed.
pub fn notes(s: &str) -> Result<(), VaultError> {
    check_len(s, MAX_NOTES, "notes")?;
    if s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Err(VaultError::Invalid("notes"));
    }
    Ok(())
}

/// Tags: at most 16, each 1–32 characters without control characters.
pub fn tags(t: &[String]) -> Result<(), VaultError> {
    if t.len() > MAX_TAGS {
        return Err(VaultError::Invalid("tags"));
    }
    for tag in t {
        check_len(tag, MAX_TAG, "tags")?;
        if tag.trim().is_empty() || has_unsafe_display_chars(tag) {
            return Err(VaultError::Invalid("tags"));
        }
    }
    Ok(())
}

/// Normalises user-supplied tags: trims, drops empties, de-duplicates
/// case-insensitively, then validates.
pub fn normalize_tags(input: &[String]) -> Result<Vec<String>, VaultError> {
    let mut out: Vec<String> = Vec::new();
    for t in input {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        if !out.iter().any(|e| e.eq_ignore_ascii_case(t)) {
            out.push(t.to_owned());
        }
    }
    tags(&out)?;
    Ok(out)
}

/// Normalises a user-entered URL. Empty stays empty. A missing scheme
/// defaults to `https://`. Only `http`/`https` are accepted (no
/// `javascript:`, `file:`, `data:` …), embedded credentials (`user:pass@`)
/// are rejected, and a host is required.
pub fn normalize_url(input: &str) -> Result<String, VaultError> {
    let s = input.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    check_len(s, MAX_URL, "URL")?;
    // Stored URLs are normalised ASCII, so the strict set is safe here too.
    if s.chars().any(|c| c.is_control() || is_format_char(c) || c.is_whitespace()) {
        return Err(VaultError::Invalid("URL"));
    }
    let candidate = if s.contains("://") { s.to_owned() } else { format!("https://{s}") };
    let parsed = Url::parse(&candidate).map_err(|_| VaultError::Invalid("URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VaultError::Invalid("URL"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VaultError::Invalid("URL"));
    }
    match parsed.host_str() {
        Some(h) if !h.is_empty() => {}
        _ => return Err(VaultError::Invalid("URL")),
    }
    let normalized = parsed.to_string();
    check_len(&normalized, MAX_URL, "URL")?;
    Ok(normalized)
}

/// Validates an already-normalised stored URL.
pub fn url(s: &str) -> Result<(), VaultError> {
    if s.is_empty() {
        return Ok(());
    }
    let n = normalize_url(s)?;
    if n == s {
        Ok(())
    } else {
        Err(VaultError::Invalid("URL"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles() {
        assert!(title("GitHub").is_ok());
        assert!(title("  ").is_err());
        assert!(title("a\u{0}b").is_err());
        assert!(title(&"x".repeat(MAX_TITLE)).is_ok());
        assert!(title(&"x".repeat(MAX_TITLE + 1)).is_err());
    }

    #[test]
    fn display_fields_reject_spoofing_characters() {
        // U+202E would render "user\u{202e}gpj.exe" as "userexe.jpg".
        assert!(username("user\u{202e}gpj.exe").is_err());
        assert!(title("Pay\u{200b}Pal").is_err());
        assert!(title("A\u{2066}B").is_err());
        assert!(normalize_tags(&["x\u{feff}".into()]).is_err());
        // Legitimate non-Latin text is fine.
        assert!(title(
            "\u{05e9}\u{05dc}\u{05d5}\u{05dd} \u{0645}\u{0631}\u{062d}\u{0628}\u{0627} \u{4f60}\u{597d} \u{1f510}"
        )
        .is_ok());
    }

    /// BUG-033: the original filter missed LRM/RLM, joiners, soft hyphen,
    /// word joiner, Arabic letter mark, Mongolian vowel separator, tags …
    #[test]
    fn new_display_text_rejects_every_invisible_format_char() {
        for c in [
            '\u{200E}',
            '\u{200F}',
            '\u{200C}',
            '\u{200D}',
            '\u{00AD}',
            '\u{2060}',
            '\u{2064}',
            '\u{061C}',
            '\u{180E}',
            '\u{E0041}',
            '\u{202E}',
            '\u{2067}',
            '\u{FEFF}',
        ] {
            assert!(display_text(&format!("pay{c}pal"), "title").is_err(), "U+{:04X} accepted", u32::from(c));
            assert!(normalize_url(&format!("https://exa{c}mple.com/")).is_err(), "U+{:04X} in URL", u32::from(c));
        }
        assert!(display_text("PayPal – Konto ✓ 日本語", "title").is_ok());
        // Stored data written by older versions still validates (compatibility).
        assert!(title("legacy\u{200E}title").is_ok());
    }

    #[test]
    fn passwords_reject_control_chars() {
        assert!(password("correct horse battery staple").is_ok());
        assert!(password("ok\npw").is_err());
        assert!(password("nul\u{0}").is_err());
        assert!(password(&"p".repeat(MAX_PASSWORD + 1)).is_err());
    }

    #[test]
    fn notes_allow_newlines_only() {
        assert!(notes("line1\nline2\ttabbed").is_ok());
        assert!(notes("bell\u{7}").is_err());
    }

    #[test]
    fn url_normalisation_and_rejections() {
        assert_eq!(normalize_url("github.com").unwrap(), "https://github.com/");
        assert_eq!(normalize_url(" HTTPS://GitHub.com/login ").unwrap(), "https://github.com/login");
        assert_eq!(normalize_url("").unwrap(), "");
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "https://user:pass@example.com",
            "https://exa mple.com",
            "ftp://example.com",
            "https://",
        ] {
            assert!(normalize_url(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn tag_normalisation() {
        let t = normalize_tags(&[" Work ".into(), "work".into(), "".into(), "Bank".into()]).unwrap();
        assert_eq!(t, vec!["Work".to_string(), "Bank".to_string()]);
        let too_many: Vec<String> = (0..17).map(|i| format!("t{i}")).collect();
        assert!(normalize_tags(&too_many).is_err());
    }

    #[test]
    fn ids() {
        assert!(id("0123456789abcdef0123456789abcdef").is_ok());
        assert!(id("0123456789ABCDEF0123456789ABCDEF").is_err());
        assert!(id("../../etc/passwd").is_err());
    }
}
