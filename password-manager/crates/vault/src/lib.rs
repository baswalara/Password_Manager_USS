//! The Aegis Vault on-disk format, data model and crash-safe storage.
//!
//! * [`format`]   – versioned, authenticated, padded single-file format.
//! * [`model`]    – the decrypted payload (credentials, settings, audit events).
//! * [`validate`] – strict bounds/character validation for every field.
//! * [`storage`]  – atomic writes, previous-generation retention, private
//!   file permissions and single-instance locking.

#![forbid(unsafe_code)]

mod error;
pub mod format;
pub mod model;
pub mod storage;
pub mod validate;

pub use error::VaultError;
pub use format::{ParsedVault, RecoverySecret, VaultKeySlots, RECOVERY_SECRET_LEN};
pub use model::{
    Credential, EventKind, PasswordHistoryEntry, PasswordUnlockRecord, SecurityEvent, Settings, VaultData,
};
pub use storage::{InstanceLock, VaultStore};

/// Current UNIX time in seconds (0 if the clock is before 1970).
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
