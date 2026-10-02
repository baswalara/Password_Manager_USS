use thiserror::Error;

/// Errors produced by the cryptographic core.
///
/// Messages are intentionally generic: they never contain key material,
/// plaintext, or details that would help an attacker distinguish failure modes
/// beyond what the caller already knows.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// KDF parameters are outside the accepted security/DoS bounds.
    #[error("key derivation parameters are outside the accepted range")]
    InvalidKdfParams,
    /// The KDF itself failed (e.g. allocation failure).
    #[error("key derivation failed")]
    KdfFailed,
    /// AEAD authentication failed: wrong key or modified ciphertext/associated data.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// Encryption failed (input too large for the AEAD).
    #[error("encryption failed")]
    EncryptionFailed,
    /// The operating-system CSPRNG was unavailable. We never fall back to a weaker source.
    #[error("the operating system random number generator is unavailable")]
    RandomnessUnavailable,
    /// A key, nonce or encoded value had the wrong length or encoding.
    #[error("invalid length or encoding")]
    InvalidEncoding,
}
