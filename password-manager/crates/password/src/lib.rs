//! Password generation and strength estimation.
//!
//! * All randomness comes from the OS CSPRNG via [`aegis_crypto::random`],
//!   using unbiased rejection sampling (no `Math.random`, no modulo bias).
//! * Passphrases use the EFF large wordlist (7 776 words, ≈12.9 bits/word).
//! * Strength estimation uses zxcvbn, which models dictionary words, keyboard
//!   patterns, dates, repeats and l33t substitutions instead of naive
//!   "character class" rules.

#![forbid(unsafe_code)]

mod generator;
mod passphrase;
mod strength;

pub use generator::{generate_password, PasswordPolicy, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH};
pub use passphrase::{generate_passphrase, PassphrasePolicy, Separator, MAX_WORDS, MIN_WORDS};
pub use strength::{estimate, StrengthReport, MAX_ESTIMATE_CHARS};

use aegis_crypto::{CryptoError, SecretString};
use serde::Serialize;
use thiserror::Error;

/// A generated secret together with its theoretical entropy.
#[derive(Debug, Serialize)]
pub struct Generated {
    /// The generated password or passphrase.
    pub value: SecretString,
    /// Entropy in bits assuming the attacker knows the generation policy.
    pub entropy_bits: f64,
}

/// Generator errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GeneratorError {
    /// The requested policy is outside the accepted range.
    #[error("{0}")]
    InvalidPolicy(&'static str),
    /// The OS random number generator failed.
    #[error("secure randomness is unavailable")]
    Randomness,
}

impl From<CryptoError> for GeneratorError {
    fn from(_: CryptoError) -> Self {
        GeneratorError::Randomness
    }
}
