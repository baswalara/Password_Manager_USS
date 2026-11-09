use std::fmt;

use zeroize::Zeroize;

use crate::locked::LockedSlot;
use crate::{random, CryptoError};

/// Length in bytes of every symmetric key used by Aegis Vault (256 bits).
pub const KEY_LEN: usize = 32;

/// A 256-bit secret key.
///
/// * Stored in the memory-locked key pool ([`crate::memory_locking_active`]):
///   never swapped to disk, excluded from core dumps. Falls back to a boxed
///   heap allocation only if the pool is unavailable or full.
/// * Zeroized when dropped; moving the value never copies the key bytes.
/// * Not `Clone`, not `Copy`, and its `Debug` output is redacted, so a key can
///   never end up in a log line or panic message by accident.
pub struct SecretKey(Storage);

enum Storage {
    Locked(LockedSlot),
    Heap(Box<[u8; KEY_LEN]>),
}

impl SecretKey {
    /// Generates a fresh random key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self::zeroed();
        random::fill(key.as_mut_bytes().as_mut_slice())?;
        Ok(key)
    }

    /// Creates a key by copying exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut key = Self::zeroed();
        key.as_mut_bytes().copy_from_slice(bytes);
        Ok(key)
    }

    pub(crate) fn zeroed() -> Self {
        match LockedSlot::alloc() {
            Some(slot) => SecretKey(Storage::Locked(slot)),
            None => SecretKey(Storage::Heap(Box::new([0u8; KEY_LEN]))),
        }
    }

    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; KEY_LEN] {
        match &mut self.0 {
            Storage::Locked(slot) => slot.as_mut(),
            Storage::Heap(b) => b,
        }
    }

    /// Borrows the raw key bytes. Callers must not copy them into
    /// long-lived, non-zeroizing storage.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        match &self.0 {
            Storage::Locked(slot) => slot.as_ref(),
            Storage::Heap(b) => b,
        }
    }

    /// True if this key lives in memory-locked storage.
    pub fn is_memory_locked(&self) -> bool {
        matches!(self.0, Storage::Locked(_))
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        // Locked slots wipe themselves when released.
        if let Storage::Heap(b) = &mut self.0 {
            b.zeroize();
        }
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
    fn keys_live_in_locked_memory() {
        let k = SecretKey::generate().unwrap();
        assert!(k.is_memory_locked());
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(SecretKey::from_slice(&[0u8; 31]).is_err());
        assert!(SecretKey::from_slice(&[0u8; 33]).is_err());
    }
}
