//! Recovery keys.
//!
//! A recovery key is 160 bits from the OS CSPRNG, shown to the user exactly
//! once. It is encoded in Crockford base32 (no I/L/O/U, case-insensitive) with
//! a 20-bit checksum so typos are caught *before* an unlock attempt is spent:
//!
//! ```text
//! XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-CCCC     (32 data + 4 check chars)
//! ```
//!
//! Because the key has 160 bits of entropy, it is stretched with HKDF rather
//! than a slow KDF: brute-forcing 2^160 possibilities is infeasible.

use std::fmt;

use aegis_crypto::{random, CryptoError, Zeroizing};
use aegis_vault::RECOVERY_SECRET_LEN;
use sha2::{Digest, Sha256};
use thiserror::Error;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const DATA_CHARS: usize = 32;
const CHECK_CHARS: usize = 4;
/// Number of significant characters in a recovery key.
pub const RECOVERY_KEY_CHARS: usize = DATA_CHARS + CHECK_CHARS;

/// Recovery-key parsing errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RecoveryKeyError {
    /// Wrong number of characters.
    #[error("a recovery key has 36 characters (9 groups of 4)")]
    WrongLength,
    /// Contains characters outside the alphabet.
    #[error("the recovery key contains characters that are not used in recovery keys")]
    InvalidCharacter,
    /// Checksum mismatch – almost certainly a typo.
    #[error("the recovery key has a typo; please check it carefully")]
    Checksum,
}

/// A decoded recovery key (zeroized on drop, never printed).
pub struct RecoveryKey {
    secret: Zeroizing<[u8; RECOVERY_SECRET_LEN]>,
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

fn checksum(secret: &[u8; RECOVERY_SECRET_LEN]) -> u32 {
    let mut h = Sha256::new();
    h.update(b"aegis-vault/v1/recovery-checksum");
    h.update(secret);
    let d = h.finalize();
    (u32::from(d[0]) << 12) | (u32::from(d[1]) << 4) | (u32::from(d[2]) >> 4)
}

fn decode_char(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    ALPHABET.iter().position(|&a| char::from(a) == c).and_then(|p| u8::try_from(p).ok())
}

impl RecoveryKey {
    /// Generates a new random recovery key.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut secret = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
        random::fill(secret.as_mut_slice())?;
        Ok(Self { secret })
    }

    /// The raw 160-bit secret.
    pub fn secret(&self) -> &[u8; RECOVERY_SECRET_LEN] {
        &self.secret
    }

    /// Formats the key for display, e.g. `7K3M-…-Q2ZD`.
    pub fn display(&self) -> Zeroizing<String> {
        let mut symbols: Vec<u8> = Vec::with_capacity(RECOVERY_KEY_CHARS);
        // 160 bits -> 32 symbols of 5 bits, most significant bits first.
        let mut acc: u32 = 0;
        let mut bits = 0;
        for &byte in self.secret.iter() {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                symbols.push(((acc >> bits) & 0x1f) as u8);
            }
            acc &= (1 << bits) - 1;
        }
        let check = checksum(&self.secret);
        for shift in [15, 10, 5, 0] {
            symbols.push(((check >> shift) & 0x1f) as u8);
        }
        let mut out = Zeroizing::new(String::with_capacity(RECOVERY_KEY_CHARS + 8));
        for (i, s) in symbols.iter().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(ALPHABET[usize::from(*s)]));
        }
        aegis_crypto::Zeroize::zeroize(&mut symbols);
        out
    }

    /// Parses user input. Spaces, hyphens and case are ignored and the
    /// commonly confused letters O/I/L are mapped to 0/1/1.
    pub fn parse(input: &str) -> Result<Self, RecoveryKeyError> {
        if input.len() > 256 {
            return Err(RecoveryKeyError::WrongLength);
        }
        let mut symbols: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_CHARS));
        for c in input.chars() {
            if matches!(c, '-' | ' ' | '\t' | '\n' | '\r') {
                continue;
            }
            symbols.push(decode_char(c).ok_or(RecoveryKeyError::InvalidCharacter)?);
        }
        if symbols.len() != RECOVERY_KEY_CHARS {
            return Err(RecoveryKeyError::WrongLength);
        }
        let mut secret = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
        let mut acc: u32 = 0;
        let mut bits = 0;
        let mut idx = 0;
        for &s in symbols.iter().take(DATA_CHARS) {
            acc = (acc << 5) | u32::from(s);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                secret[idx] = ((acc >> bits) & 0xff) as u8;
                idx += 1;
            }
            acc &= (1 << bits) - 1;
        }
        let mut check: u32 = 0;
        for &s in symbols.iter().skip(DATA_CHARS) {
            check = (check << 5) | u32::from(s);
        }
        if check != checksum(&secret) {
            return Err(RecoveryKeyError::Checksum);
        }
        Ok(Self { secret })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parse_roundtrip() {
        for _ in 0..100 {
            let k = RecoveryKey::generate().unwrap();
            let shown = k.display();
            assert_eq!(shown.len(), 36 + 8);
            let parsed = RecoveryKey::parse(&shown).unwrap();
            assert_eq!(parsed.secret(), k.secret());
            // Lowercase, no dashes, spaces – still accepted.
            let relaxed = shown.replace('-', " ").to_lowercase();
            assert_eq!(RecoveryKey::parse(&relaxed).unwrap().secret(), k.secret());
        }
    }

    #[test]
    fn single_character_typos_are_detected() {
        let k = RecoveryKey::generate().unwrap();
        let shown: Vec<char> = k.display().chars().collect();
        let mut detected = 0;
        let mut total = 0;
        for i in 0..shown.len() {
            if shown[i] == '-' {
                continue;
            }
            for &a in ALPHABET {
                let a = char::from(a);
                if a == shown[i] {
                    continue;
                }
                let mut typo = shown.clone();
                typo[i] = a;
                let s: String = typo.into_iter().collect();
                total += 1;
                if RecoveryKey::parse(&s).is_err() {
                    detected += 1;
                }
            }
        }
        // A 20-bit checksum misses a random corruption with probability 2^-20.
        assert!(detected * 1000 >= total * 999, "{detected}/{total}");
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(RecoveryKey::parse("ABCD").unwrap_err(), RecoveryKeyError::WrongLength);
        assert_eq!(RecoveryKey::parse(&"U".repeat(36)).unwrap_err(), RecoveryKeyError::InvalidCharacter);
        assert!(RecoveryKey::parse(&"A".repeat(5000)).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let k = RecoveryKey::generate().unwrap();
        assert_eq!(format!("{k:?}"), "RecoveryKey([REDACTED])");
    }
}
