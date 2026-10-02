//! Encrypted backups.
//!
//! A backup is a byte-for-byte copy of the current encrypted vault, so it has
//! exactly the same protection: Argon2id-protected password slot, recovery
//! slot, authenticated header and payload. Backups never contain plaintext.

use std::path::{Path, PathBuf};

use aegis_vault::format::{ParsedVault, MAX_FILE_LEN};
use aegis_vault::storage::{read_bounded, write_atomic, FailPoint};
use aegis_vault::VaultError;
use thiserror::Error;

/// File extension used for backups.
pub const BACKUP_EXTENSION: &str = "aegisbackup";

/// Backup errors.
#[derive(Debug, Error)]
pub enum BackupError {
    /// Refused to overwrite the live vault with a backup.
    #[error("choose a location outside the Aegis Vault data folder")]
    WouldOverwriteVault,
    /// The backup is damaged, not a vault, or from an unsupported version.
    #[error("{0}")]
    Vault(#[from] VaultError),
}

fn canonical_target(p: &Path) -> Option<PathBuf> {
    let parent = p.parent()?.canonicalize().ok()?;
    Some(parent.join(p.file_name()?))
}

/// Writes `vault_bytes` to `dest` atomically with owner-only permissions.
/// Refuses to write into the vault's own data directory.
pub fn export_backup(vault_bytes: &[u8], dest: &Path, data_dir: &Path) -> Result<(), BackupError> {
    // Never export something we could not restore.
    ParsedVault::parse(vault_bytes)?;
    let target = canonical_target(dest).ok_or(VaultError::Io(std::io::ErrorKind::NotFound))?;
    if let Ok(data_dir) = data_dir.canonicalize() {
        if target.starts_with(&data_dir) {
            return Err(BackupError::WouldOverwriteVault);
        }
    }
    write_atomic(&target, vault_bytes, FailPoint::None)?;
    Ok(())
}

/// Reads and structurally validates a backup file (no decryption yet).
pub fn read_backup(src: &Path) -> Result<ParsedVault, BackupError> {
    let bytes = read_bounded(src, MAX_FILE_LEN)?;
    Ok(ParsedVault::parse(&bytes)?)
}
