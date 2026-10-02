use std::fmt;

use zeroize::Zeroize;

use crate::{random, CryptoError};

/// Length in bytes of every symmetric key used by Aegis Vault (256 bits).
pub const KEY_LEN: usize = 32;

/// A 256-bit secret key.
///
/// * Heap-allocated (boxed) so that moving the value never leaves stray copies
///   of the key on the stack.
/// * Zeroized when dropped.
/// * Not `Clone`, not `Copy`, and its `Debug` output is redacted, so a key can
///   never end up in a log line or panic message by accident.
pub struct SecretKey(Box<[u8; KEY_LEN]>);

impl SecretKey {
    /// Generates a fresh random key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self::zeroed();
        random::fill(key.0.as_mut_slice())?;
        Ok(key)
    }

    /// Creates a key by copying exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut key = Self::zeroed();
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    pub(crate) fn zeroed() -> Self {
        SecretKey(Box::new([0u8; KEY_LEN]))
    }

    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }

    /// Borrows the raw key bytes. Callers must not copy them into
    /// long-lived, non-zeroizing storage.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_are_unique_and_full_length() {
        let a = SecretKey::generate().unwrap();
        let b = SecretKey::generate().unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), &[0u8; KEY_LEN]);
    }

    #[test]
    fn debug_output_is_redacted() {
        let k = SecretKey::from_slice(&[0x41; KEY_LEN]).unwrap();
        let s = format!("{k:?}");
        assert!(s.contains("REDACTED"));
        assert!(!s.contains("65"));
        assert!(!s.contains("41"));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(SecretKey::from_slice(&[0u8; 31]).is_err());
        assert!(SecretKey::from_slice(&[0u8; 33]).is_err());
    }
}
