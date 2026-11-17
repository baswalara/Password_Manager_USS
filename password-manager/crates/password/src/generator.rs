use aegis_crypto::{random, SecretString};
use serde::{Deserialize, Serialize};

use crate::{Generated, GeneratorError};

/// Shortest password the generator will produce.
pub const MIN_PASSWORD_LENGTH: u32 = 8;
/// Longest password the generator will produce.
pub const MAX_PASSWORD_LENGTH: u32 = 128;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
// No quotes, backslash or space: those break many sites and shell pastes.
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
// Characters that are easy to misread when a password must be typed by hand.
const AMBIGUOUS: &str = "Il1O0o|";

/// Random-password policy (validated before use).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicy {
    /// Number of characters.
    pub length: u32,
    /// Include a–z.
    pub lowercase: bool,
    /// Include A–Z.
    pub uppercase: bool,
    /// Include 0–9.
    pub digits: bool,
    /// Include symbols.
    pub symbols: bool,
    /// Exclude look-alike characters such as `l`, `1`, `O`, `0`.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: false }
    }
}

fn class(chars: &str, avoid_ambiguous: bool) -> Vec<char> {
    chars.chars().filter(|c| !avoid_ambiguous || !AMBIGUOUS.contains(*c)).collect()
}

/// Generates a random password satisfying `policy`.
///
/// Every selected character class is guaranteed to appear. This is achieved by
/// rejection sampling (regenerating the whole password) rather than by
/// forcing characters into fixed positions, so the output stays uniformly
/// distributed over all passwords that satisfy the policy.
pub fn generate_password(policy: &PasswordPolicy) -> Result<Generated, GeneratorError> {
    if !(MIN_PASSWORD_LENGTH..=MAX_PASSWORD_LENGTH).contains(&policy.length) {
        return Err(GeneratorError::InvalidPolicy("length must be between 8 and 128"));
    }
    let mut classes: Vec<Vec<char>> = Vec::new();
    if policy.lowercase {
        classes.push(class(LOWER, policy.avoid_ambiguous));
    }
    if policy.uppercase {
        classes.push(class(UPPER, policy.avoid_ambiguous));
    }
    if policy.digits {
        classes.push(class(DIGITS, policy.avoid_ambiguous));
    }
    if policy.symbols {
        classes.push(class(SYMBOLS, policy.avoid_ambiguous));
    }
    if classes.is_empty() {
        return Err(GeneratorError::InvalidPolicy("select at least one character type"));
    }
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    let alphabet_len = u32::try_from(alphabet.len()).map_err(|_| GeneratorError::Randomness)?;

    // P(missing a class) < 0.5 even at length 8, so 200 attempts fail with
    // probability < 2^-200. The loop is bounded regardless.
    for _ in 0..200 {
        let mut candidate = String::with_capacity(policy.length as usize * 4);
        for _ in 0..policy.length {
            candidate.push(alphabet[random::below(alphabet_len)? as usize]);
        }
        let candidate = SecretString::new(candidate);
        let satisfies_all = classes.iter().all(|cls| candidate.expose().chars().any(|c| cls.contains(&c)));
        if satisfies_all {
            let entropy_bits = f64::from(policy.length) * f64::from(alphabet_len).log2();
            return Ok(Generated { value: candidate, entropy_bits });
        }
    }
    Err(GeneratorError::Randomness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_length_and_classes() {
        for length in [8, 12, 20, 64, 128] {
            let p = PasswordPolicy { length, ..Default::default() };
            let g = generate_password(&p).unwrap();
            let s = g.value.expose();
            assert_eq!(s.chars().count() as u32, length);
            assert!(s.chars().any(|c| c.is_ascii_lowercase()));
            assert!(s.chars().any(|c| c.is_ascii_uppercase()));
            assert!(s.chars().any(|c| c.is_ascii_digit()));
            assert!(s.chars().any(|c| SYMBOLS.contains(c)));
        }
    }

    #[test]
    fn honours_disabled_classes_and_ambiguity() {
        let p = PasswordPolicy {
            length: 64,
            lowercase: true,
            uppercase: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: true,
        };
        for _ in 0..50 {
            let g = generate_password(&p).unwrap();
            for c in g.value.expose().chars() {
                assert!(c.is_ascii_lowercase() || c.is_ascii_digit());
                assert!(!AMBIGUOUS.contains(c));
            }
        }
    }

    #[test]
    fn rejects_invalid_policies() {
        assert!(generate_password(&PasswordPolicy { length: 7, ..Default::default() }).is_err());
        assert!(generate_password(&PasswordPolicy { length: 129, ..Default::default() }).is_err());
        let none = PasswordPolicy {
            length: 20,
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            avoid_ambiguous: false,
        };
        assert!(generate_password(&none).is_err());
    }

    #[test]
    fn outputs_are_unique() {
        let p = PasswordPolicy::default();
        let a = generate_password(&p).unwrap();
        let b = generate_password(&p).unwrap();
        assert_ne!(a.value, b.value);
        assert!(a.entropy_bits > 120.0);
    }

    #[test]
    fn character_distribution_is_not_skewed() {
        // Digits-only, 20k characters: each digit should appear ~2000 times.
        let p = PasswordPolicy {
            length: 100,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: false,
        };
        let mut counts = [0u32; 10];
        for _ in 0..200 {
            for c in generate_password(&p).unwrap().value.expose().chars() {
                counts[c.to_digit(10).unwrap() as usize] += 1;
            }
        }
        for c in counts {
            assert!((1_700..=2_300).contains(&c), "digit count {c} is implausible");
        }
    }
}
