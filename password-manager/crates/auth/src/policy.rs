//! Master-password policy.

use aegis_crypto::Zeroizing;
use aegis_password::{estimate, StrengthReport};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Minimum master-password length (characters).
pub const MIN_MASTER_CHARS: usize = 12;
/// Maximum master-password length (characters).
pub const MAX_MASTER_CHARS: usize = 1024;
/// Minimum zxcvbn score (0–4) for a master password.
pub const MIN_MASTER_SCORE: u8 = 3;

const CONTEXT_WORDS: &[&str] = &["aegis", "vault", "aegisvault", "master", "password", "passwort"];

/// Why a proposed master password was rejected.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum PolicyError {
    /// The confirmation does not match.
    #[error("the two passwords do not match")]
    Mismatch,
    /// Too short.
    #[error("use at least 12 characters")]
    TooShort,
    /// Too long.
    #[error("use at most 1024 characters")]
    TooLong,
    /// Contains control characters.
    #[error("the password contains invisible control characters")]
    InvalidCharacters,
    /// Too easy to guess.
    #[error("this password is too easy to guess")]
    TooWeak(StrengthReport),
}

/// Unicode NFC normalisation, so the same password typed through different
/// keyboards / input methods (composed vs decomposed accents) always derives
/// the same key.
pub fn normalize_secret_input(input: &str) -> Zeroizing<String> {
    Zeroizing::new(input.nfc().collect())
}

/// Checks a new master password against the policy. Returns the strength
/// report on success so the UI can show it.
pub fn check_master_password(password: &str, confirm: &str) -> Result<StrengthReport, PolicyError> {
    let password = normalize_secret_input(password);
    let confirm = normalize_secret_input(confirm);
    if !aegis_crypto::ct_eq(password.as_bytes(), confirm.as_bytes()) {
        return Err(PolicyError::Mismatch);
    }
    let chars = password.chars().count();
    if chars < MIN_MASTER_CHARS {
        return Err(PolicyError::TooShort);
    }
    if chars > MAX_MASTER_CHARS {
        return Err(PolicyError::TooLong);
    }
    if password.chars().any(char::is_control) {
        return Err(PolicyError::InvalidCharacters);
    }
    let report = estimate(&password, CONTEXT_WORDS);
    if report.score < MIN_MASTER_SCORE {
        return Err(PolicyError::TooWeak(report));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_strong_passphrase() {
        let pw = "orbit-velvet-candle-harbor-quietly";
        assert!(check_master_password(pw, pw).is_ok());
    }

    #[test]
    fn rejections() {
        assert_eq!(check_master_password("abc", "abd"), Err(PolicyError::Mismatch));
        assert_eq!(check_master_password("Short1!", "Short1!"), Err(PolicyError::TooShort));
        let long = "a".repeat(MAX_MASTER_CHARS + 1);
        assert_eq!(check_master_password(&long, &long), Err(PolicyError::TooLong));
        let ctl = "orbit-velvet-candle\u{7}harbor";
        assert_eq!(check_master_password(ctl, ctl), Err(PolicyError::InvalidCharacters));
        for weak in ["password1234", "aegisvault2024", "qwertyuiop123"] {
            assert!(matches!(check_master_password(weak, weak), Err(PolicyError::TooWeak(_))), "{weak}");
        }
    }

    #[test]
    fn nfc_normalisation_makes_equivalent_inputs_equal() {
        let composed = "caf\u{e9}";
        let decomposed = "cafe\u{301}";
        assert_eq!(*normalize_secret_input(composed), *normalize_secret_input(decomposed));
    }
}
