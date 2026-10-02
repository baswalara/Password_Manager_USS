//! Authenticated encryption (XChaCha20-Poly1305) and key wrapping.
//!
//! XChaCha20-Poly1305 has a 192-bit nonce, so random nonces from the OS CSPRNG
//! are safe to use without any counter state. Every call to [`seal`] uses a
//! fresh random nonce. Associated data (AAD) is authenticated but not
//! encrypted; we use it to bind ciphertexts to their context (vault id,
//! format version, KDF parameters, slot purpose) so that ciphertexts cannot be
//! swapped between contexts.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{random, CryptoError, SecretKey, KEY_LEN};

/// XChaCha20-Poly1305 nonce length (192 bits).
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Length of a wrapped 256-bit key (key + tag).
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

/// Returns a fresh random nonce.
pub fn random_nonce() -> Result<[u8; NONCE_LEN], CryptoError> {
    random::bytes::<NONCE_LEN>()
}

fn cipher(key: &SecretKey) -> Result<XChaCha20Poly1305, CryptoError> {
    XChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| CryptoError::InvalidEncoding)
}

/// Encrypts and authenticates `plaintext`, authenticating `aad` as well.
pub fn seal(key: &SecretKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let nonce = XNonce::from(*nonce);
    cipher(key)?.encrypt(&nonce, Payload { msg: plaintext, aad }).map_err(|_| CryptoError::EncryptionFailed)
}

/// Verifies and decrypts `ciphertext`. Any modification of the ciphertext,
/// nonce or associated data – or a wrong key – yields
/// [`CryptoError::AuthenticationFailed`] and no plaintext at all.
pub fn open(
    key: &SecretKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let nonce = XNonce::from(*nonce);
    cipher(key)?
        .decrypt(&nonce, Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// A key encrypted ("wrapped") under a key-encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    /// Random nonce used for this wrap.
    pub nonce: [u8; NONCE_LEN],
    /// Encrypted key followed by the authentication tag.
    pub ciphertext: [u8; WRAPPED_KEY_LEN],
}

/// Wraps `key` under `kek`, binding the result to `aad`.
pub fn wrap_key(kek: &SecretKey, key: &SecretKey, aad: &[u8]) -> Result<WrappedKey, CryptoError> {
    let nonce = random_nonce()?;
    let ct = seal(kek, &nonce, aad, key.expose())?;
    let ciphertext: [u8; WRAPPED_KEY_LEN] = ct.try_into().map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(WrappedKey { nonce, ciphertext })
}

/// Unwraps a key previously wrapped with [`wrap_key`] under the same KEK and AAD.
pub fn unwrap_key(kek: &SecretKey, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretKey, CryptoError> {
    let pt = open(kek, &wrapped.nonce, aad, &wrapped.ciphertext)?;
    SecretKey::from_slice(&pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = SecretKey::generate().unwrap();
        let nonce = random_nonce().unwrap();
        let ct = seal(&key, &nonce, b"aad", b"hello vault").unwrap();
        assert_eq!(ct.len(), b"hello vault".len() + TAG_LEN);
        let pt = open(&key, &nonce, b"aad", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"hello vault");
    }

    #[test]
    fn every_single_bit_flip_is_detected() {
        let key = SecretKey::generate().unwrap();
        let nonce = random_nonce().unwrap();
        let ct = seal(&key, &nonce, b"aad", b"credential data").unwrap();
        for byte in 0..ct.len() {
            for bit in 0..8 {
                let mut tampered = ct.clone();
                tampered[byte] ^= 1 << bit;
                assert_eq!(open(&key, &nonce, b"aad", &tampered).unwrap_err(), CryptoError::AuthenticationFailed);
            }
        }
    }

    #[test]
    fn wrong_key_nonce_or_aad_fails() {
        let key = SecretKey::generate().unwrap();
        let other = SecretKey::generate().unwrap();
        let nonce = random_nonce().unwrap();
        let ct = seal(&key, &nonce, b"aad", b"secret").unwrap();
        assert!(open(&other, &nonce, b"aad", &ct).is_err());
        assert!(open(&key, &random_nonce().unwrap(), b"aad", &ct).is_err());
        assert!(open(&key, &nonce, b"aaD", &ct).is_err());
        assert!(open(&key, &nonce, b"aad", &ct[..ct.len() - 1]).is_err());
        assert!(open(&key, &nonce, b"aad", &[]).is_err());
    }

    #[test]
    fn nonces_are_fresh() {
        assert_ne!(random_nonce().unwrap(), random_nonce().unwrap());
    }

    #[test]
    fn key_wrap_roundtrip_and_context_binding() {
        let kek = SecretKey::generate().unwrap();
        let dek = SecretKey::generate().unwrap();
        let w = wrap_key(&kek, &dek, b"slot:password").unwrap();
        let unwrapped = unwrap_key(&kek, &w, b"slot:password").unwrap();
        assert_eq!(unwrapped.expose(), dek.expose());
        // A wrapped key cannot be replayed into another slot/context.
        assert!(unwrap_key(&kek, &w, b"slot:recovery").is_err());
        // Wrapped key bytes never contain the plaintext key.
        assert_ne!(&w.ciphertext[..KEY_LEN], dek.expose().as_slice());
    }
}
