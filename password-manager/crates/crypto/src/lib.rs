//! Aegis Vault cryptographic core.
//!
//! This crate is the only place in the project that touches cryptographic
//! primitives. It deliberately exposes a tiny API surface:
//!
//! * [`kdf`]   – Argon2id password hashing with *bounded* parameters, and HKDF-SHA256
//!   for key separation.
//! * [`aead`]  – XChaCha20-Poly1305 authenticated encryption and key wrapping.
//! * [`random`] – OS CSPRNG access (never `Math.random`, never time-based seeds).
//! * [`SecretKey`] / [`SecretString`] – secret containers that are zeroized on
//!   drop and can never be printed through `Debug`; keys live in memory that
//!   is locked into RAM ([`memory_locking_active`]).
//!
//! No custom cryptography is implemented here: every primitive comes from the
//! audited RustCrypto implementations.

// `unsafe` is denied everywhere except the audited `locked` module.
#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod aead;
pub mod encoding;
mod error;
pub mod kdf;
mod keys;
mod locked;
pub mod random;
mod secret;

pub use error::CryptoError;
pub use keys::{SecretKey, KEY_LEN};
pub use locked::memory_locking_active;
pub use secret::SecretString;

/// Re-export so dependants can name zeroizing buffers without a direct dependency.
pub use zeroize::{Zeroize, Zeroizing};

/// Constant-time equality for byte slices of equal length.
///
/// Returns `false` immediately when lengths differ (the length is not secret in
/// any of our call sites).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // `black_box` prevents the optimiser from turning the fold into an early exit.
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::ct_eq;

    #[test]
    fn ct_eq_behaves_like_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}
