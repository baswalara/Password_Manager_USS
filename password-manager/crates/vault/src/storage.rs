//! Crash-safe vault storage.
//!
//! Write protocol (`write_atomic`):
//! 1. Serialise + encrypt the complete new vault in memory.
//! 2. Create a uniquely named temp file *in the same directory* with
//!    `O_CREAT|O_EXCL` and mode `0600`.
//! 3. Write everything, `fsync` the file.
//! 4. `rename()` over the target (atomic on POSIX and NTFS).
//! 5. `fsync` the directory so the rename itself is durable.
//!
//! On failure the temp file is removed and the old vault is untouched. A crash
//! at any point leaves either the old or the new vault – never a mix. Stale
//! temp files from a crash are deleted on the next start. Before each save the
//! last *structurally valid* vault is kept as `vault.prev.enc`, so even a
//! logically bad save can be rolled back by the user.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aegis_crypto::random;

use crate::format::{ParsedVault, MAX_FILE_LEN};
use crate::VaultError;

const VAULT_FILE: &str = "vault.enc";
const PREV_FILE: &str = "vault.prev.enc";
const GUARD_FILE: &str = "unlock-guard.json";
const LOCK_FILE: &str = "instance.lock";
const TMP_PREFIX: &str = ".aegis-";
const TMP_SUFFIX: &str = ".tmp";

/// Test-only fault injection points for the atomic write protocol.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailPoint {
    /// No fault.
    None,
    /// Fail after the data was written to the temp file, before fsync/rename.
    AfterTempWrite,
    /// Fail right before the rename.
    BeforeRename,
}

/// Handle to the vault directory.
#[derive(Debug, Clone)]
pub struct VaultStore {
    dir: PathBuf,
}

/// Exclusive lock preventing two app instances from writing the same vault
/// concurrently (which would silently lose updates). Released on drop.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

impl VaultStore {
    /// Opens (creating if needed) the vault directory with owner-only
    /// permissions and removes temp files left behind by a crash.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        restrict_dir_permissions(&dir)?;
        let store = Self { dir };
        store.cleanup_stale_temps();
        Ok(store)
    }

    /// The directory holding the vault.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of the main vault file.
    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE)
    }

    /// Path of the previous-generation copy.
    pub fn prev_path(&self) -> PathBuf {
        self.dir.join(PREV_FILE)
    }

    /// Path of the unlock-throttling state file.
    pub fn guard_path(&self) -> PathBuf {
        self.dir.join(GUARD_FILE)
    }

    /// True if a vault file exists.
    pub fn vault_exists(&self) -> bool {
        self.vault_path().is_file()
    }

    /// True if a previous-generation copy exists.
    pub fn prev_exists(&self) -> bool {
        self.prev_path().is_file()
    }

    /// Takes the single-instance lock (non-blocking).
    pub fn acquire_instance_lock(&self) -> Result<InstanceLock, VaultError> {
        let file = lock_file_options().open(self.dir.join(LOCK_FILE))?;
        match file.try_lock() {
            Ok(()) => Ok(InstanceLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(VaultError::Busy),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Reads the vault file (size-bounded).
    pub fn read_vault(&self) -> Result<Vec<u8>, VaultError> {
        read_bounded(&self.vault_path(), MAX_FILE_LEN)
    }

    /// Reads the previous-generation file (size-bounded).
    pub fn read_prev(&self) -> Result<Vec<u8>, VaultError> {
        read_bounded(&self.prev_path(), MAX_FILE_LEN)
    }

    /// Saves a new vault: snapshots the current (valid) vault as the previous
    /// generation, then atomically replaces the vault file.
    pub fn write_vault(&self, bytes: &[u8]) -> Result<(), VaultError> {
        self.write_vault_with(bytes, FailPoint::None)
    }

    #[doc(hidden)]
    pub fn write_vault_with(&self, bytes: &[u8], fail: FailPoint) -> Result<(), VaultError> {
        if bytes.len() > MAX_FILE_LEN {
            return Err(VaultError::TooLarge);
        }
        if self.vault_exists() {
            // Only keep a "previous" copy that is at least structurally valid,
            // so a damaged file never overwrites a good fallback.
            if let Ok(current) = self.read_vault() {
                if ParsedVault::parse(&current).is_ok() {
                    write_atomic(&self.prev_path(), &current, FailPoint::None)?;
                }
            }
        }
        write_atomic(&self.vault_path(), bytes, fail)
    }

    /// Replaces the damaged main vault with the previous generation.
    pub fn restore_previous(&self) -> Result<(), VaultError> {
        let prev = self.read_prev()?;
        ParsedVault::parse(&prev)?;
        write_atomic(&self.vault_path(), &prev, FailPoint::None)
    }

    fn cleanup_stale_temps(&self) {
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with(TMP_PREFIX) && name.ends_with(TMP_SUFFIX) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

/// Reads at most `max` bytes; larger files are rejected without being read.
pub fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, VaultError> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    if len > max as u64 {
        return Err(VaultError::TooLarge);
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(max as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(VaultError::TooLarge);
    }
    Ok(buf)
}

/// Atomically replaces `path` with `bytes` (see module docs).
pub fn write_atomic(path: &Path, bytes: &[u8], fail: FailPoint) -> Result<(), VaultError> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".to_owned());
    let suffix = random::id_hex().map_err(VaultError::Crypto)?;
    let tmp = dir.join(format!("{TMP_PREFIX}{file_name}.{}{TMP_SUFFIX}", &suffix[..12]));

    let result = (|| -> Result<(), VaultError> {
        let mut file = create_private_file(&tmp)?;
        file.write_all(bytes)?;
        if fail == FailPoint::AfterTempWrite {
            return Err(VaultError::Io(io::ErrorKind::Interrupted));
        }
        file.sync_all()?;
        drop(file);
        if fail == FailPoint::BeforeRename {
            return Err(VaultError::Io(io::ErrorKind::Interrupted));
        }
        fs::rename(&tmp, path)?;
        sync_dir(dir);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn lock_file_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = OpenOptions::new();
    o.create(true).truncate(false).write(true).mode(0o600);
    o
}

#[cfg(not(unix))]
fn lock_file_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.create(true).truncate(false).write(true);
    o
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn restrict_dir_permissions(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(dir)?;
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_dir_permissions(dir: &Path) -> io::Result<()> {
    // Protected owner + SYSTEM ACL, inherited by the vault files; does not rely
    // on whatever ACL the profile folder happens to have.
    aegis_winsys::restrict_to_owner(dir)
}

#[cfg(not(any(unix, windows)))]
fn restrict_dir_permissions(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.bin");
        write_atomic(&p, b"one", FailPoint::None).unwrap();
        write_atomic(&p, b"two", FailPoint::None).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_write_keeps_old_content() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.bin");
        write_atomic(&p, b"old", FailPoint::None).unwrap();
        for fp in [FailPoint::AfterTempWrite, FailPoint::BeforeRename] {
            assert!(write_atomic(&p, b"new", fp).is_err());
            assert_eq!(fs::read(&p).unwrap(), b"old");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "temp file left behind");
        }
    }

    #[cfg(unix)]
    #[test]
    fn files_and_dir_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let vdir = base.path().join("vault");
        fs::create_dir(&vdir).unwrap();
        fs::set_permissions(&vdir, fs::Permissions::from_mode(0o755)).unwrap();
        let store = VaultStore::open(&vdir).unwrap();
        assert_eq!(fs::metadata(&vdir).unwrap().permissions().mode() & 0o777, 0o700);
        write_atomic(&store.vault_path(), b"x", FailPoint::None).unwrap();
        assert_eq!(fs::metadata(store.vault_path()).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn stale_temp_files_are_removed_on_open() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".aegis-vault.enc.123456789abc.tmp"), b"partial").unwrap();
        fs::write(dir.path().join("keep.txt"), b"x").unwrap();
        VaultStore::open(dir.path()).unwrap();
        let names: Vec<_> =
            fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["keep.txt".to_string()]);
    }

    #[test]
    fn oversized_files_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big");
        fs::write(&p, vec![0u8; 2048]).unwrap();
        assert!(matches!(read_bounded(&p, 1024), Err(VaultError::TooLarge)));
    }

    #[test]
    fn second_instance_lock_fails() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::open(dir.path()).unwrap();
        let _first = store.acquire_instance_lock().unwrap();
        assert!(matches!(store.acquire_instance_lock(), Err(VaultError::Busy)));
    }
}
