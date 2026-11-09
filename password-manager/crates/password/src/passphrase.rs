use aegis_crypto::{random, SecretString};
use serde::{Deserialize, Serialize};

use crate::{Generated, GeneratorError};

/// Fewest words accepted (4 words ≈ 51.7 bits).
pub const MIN_WORDS: u32 = 4;
/// Most words accepted.
pub const MAX_WORDS: u32 = 16;

/// Word separator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Separator {
    /// `-`
    Hyphen,
    /// ` `
    Space,
    /// `.`
    Period,
    /// `_`
    Underscore,
}

impl Separator {
    fn as_str(self) -> &'static str {
        match self {
            Separator::Hyphen => "-",
            Separator::Space => " ",
            Separator::Period => ".",
            Separator::Underscore => "_",
        }
    }
}

/// Passphrase policy (validated before use).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassphrasePolicy {
    /// Number of words.
    pub words: u32,
    /// Separator between words.
    pub separator: Separator,
    /// Capitalise the first letter of every word.
    pub capitalize: bool,
    /// Append one random digit to one random word.
    pub include_number: bool,
}

impl Default for PassphrasePolicy {
    fn default() -> Self {
        Self { words: 6, separator: Separator::Hyphen, capitalize: false, include_number: false }
    }
}

/// The EFF Large Wordlist (CC BY 3.0 US, see `EFF-WORDLIST-NOTICE.md`),
/// embedded unmodified: one `dice-number<TAB>word` entry per line.
const EFF_LARGE_WORDLIST: &str = include_str!("eff_large_wordlist.txt");
/// Number of words in the list (6⁵ dice combinations).
const EFF_WORDS: usize = 7776;

fn wordlist() -> &'static [&'static str] {
    static WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    WORDS.get_or_init(|| {
        let mut words = Vec::with_capacity(EFF_WORDS);
        words.extend(EFF_LARGE_WORDLIST.lines().filter_map(|line| line.split('\t').nth(1)));
        words
    })
}

/// Generates a diceware-style passphrase from the EFF large wordlist.
pub fn generate_passphrase(policy: &PassphrasePolicy) -> Result<Generated, GeneratorError> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&policy.words) {
        return Err(GeneratorError::InvalidPolicy("word count must be between 4 and 16"));
    }
    let list = wordlist();
    let list_len = u32::try_from(list.len()).map_err(|_| GeneratorError::Randomness)?;

    let mut words: Vec<String> = Vec::with_capacity(policy.words as usize);
    for _ in 0..policy.words {
        let word = list[random::below(list_len)? as usize];
        let word = if policy.capitalize {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        } else {
            word.to_owned()
        };
        words.push(word);
    }
    let mut entropy_bits = f64::from(policy.words) * f64::from(list_len).log2();
    if policy.include_number {
        let idx = random::below(policy.words)? as usize;
        let digit = random::below(10)?;
        words[idx].push(char::from_digit(digit, 10).unwrap_or('0'));
        entropy_bits += 10f64.log2() + f64::from(policy.words).log2();
    }
    let value = SecretString::new(words.join(policy.separator.as_str()));
    // Wipe the intermediate copies.
    for w in &mut words {
        aegis_crypto::Zeroize::zeroize(w);
    }
    Ok(Generated { value, entropy_bits })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_the_full_eff_large_list() {
        let list = wordlist();
        assert_eq!(list.len(), EFF_WORDS);
        assert_eq!((list[0], list[EFF_WORDS - 1]), ("abacus", "zoom"));
        let unique: std::collections::HashSet<_> = list.iter().collect();
        assert_eq!(unique.len(), EFF_WORDS, "duplicate words");
        assert!(list.iter().all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
    }

    #[test]
    fn word_count_and_separator() {
        let p = PassphrasePolicy { words: 7, separator: Separator::Period, ..Default::default() };
        let g = generate_passphrase(&p).unwrap();
        assert_eq!(g.value.expose().split('.').count(), 7);
        assert!((g.entropy_bits - 7.0 * 7776f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn capitalize_and_number() {
        let p = PassphrasePolicy { words: 5, separator: Separator::Hyphen, capitalize: true, include_number: true };
        let g = generate_passphrase(&p).unwrap();
        let s = g.value.expose();
        assert!(s.split('-').all(|w| w.chars().next().unwrap().is_uppercase()));
        assert_eq!(s.chars().filter(char::is_ascii_digit).count(), 1);
    }

    #[test]
    fn rejects_bad_word_counts() {
        assert!(generate_passphrase(&PassphrasePolicy { words: 3, ..Default::default() }).is_err());
        assert!(generate_passphrase(&PassphrasePolicy { words: 17, ..Default::default() }).is_err());
    }
}
