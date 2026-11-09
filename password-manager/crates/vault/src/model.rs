//! Decrypted vault payload. Lives in memory only while the vault is unlocked
//! and is zeroized when dropped.

use std::fmt;

use aegis_crypto::SecretString;
use aegis_totp::TotpConfig;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::validate;
use crate::VaultError;

/// Payload schema version (independent of the container format version).
pub const PAYLOAD_SCHEMA: u32 = 1;
/// Maximum number of credentials in one vault.
pub const MAX_CREDENTIALS: usize = 10_000;
/// Maximum number of retained security events.
pub const MAX_EVENTS: usize = 200;
/// Settings changes within this many seconds are merged into one event.
pub const ROUTINE_MERGE_SECS: i64 = 60;
/// Retired passwords kept per credential.
pub const MAX_PASSWORD_HISTORY: usize = 5;

/// The complete decrypted vault.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultData {
    /// Payload schema version.
    pub schema: u32,
    /// Stored logins.
    pub credentials: Vec<Credential>,
    /// User settings (integrity-protected because they live in the payload).
    pub settings: Settings,
    /// Non-secret security audit trail.
    pub events: Vec<SecurityEvent>,
    /// When the master password (or recovery key) last unlocked this vault.
    /// Kept inside the authenticated payload so the device-unlock rules
    /// (72 h, restart) cannot be bypassed by editing the unlock-guard file
    /// (BUG-028). Absent in older vaults (= no recent password unlock).
    #[serde(default)]
    pub password_unlock: PasswordUnlockRecord,
    /// Set once a rollback witness outside the vault folder has been written
    /// for this vault; a later missing witness is then reported (BUG-032).
    #[serde(default)]
    pub witness_expected: bool,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            schema: PAYLOAD_SCHEMA,
            credentials: Vec::new(),
            settings: Settings::default(),
            events: Vec::new(),
            password_unlock: PasswordUnlockRecord::default(),
            witness_expected: false,
        }
    }
}

/// Authenticated record of the last master-password / recovery-key unlock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct PasswordUnlockRecord {
    /// UNIX time of the unlock (0 = never).
    pub at: i64,
    /// UNIX time at which the computer had booted then (0 = unknown).
    pub boot_epoch: i64,
}

impl fmt::Debug for VaultData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultData")
            .field("schema", &self.schema)
            .field("credentials", &self.credentials.len())
            .finish_non_exhaustive()
    }
}

impl VaultData {
    /// Defence-in-depth validation of a decrypted payload. The payload is
    /// already authenticated, so this only fails on bugs or on data written by
    /// an incompatible build – but it guarantees every invariant the rest of
    /// the code relies on.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.schema != PAYLOAD_SCHEMA {
            return Err(VaultError::UnsupportedVersion);
        }
        if self.credentials.len() > MAX_CREDENTIALS || self.events.len() > MAX_EVENTS {
            return Err(VaultError::TooLarge);
        }
        self.settings.validate()?;
        let mut ids = std::collections::HashSet::new();
        for c in &self.credentials {
            validate::id(&c.id)?;
            if !ids.insert(c.id.as_str()) {
                return Err(VaultError::Format("duplicate credential id"));
            }
            validate::title(&c.title)?;
            validate::username(&c.username)?;
            validate::password(c.password.expose())?;
            validate::url(&c.url)?;
            validate::notes(c.notes.expose())?;
            validate::tags(&c.tags)?;
            if c.password_history.len() > MAX_PASSWORD_HISTORY {
                return Err(VaultError::TooLarge);
            }
        }
        Ok(())
    }

    /// Appends an audit event, keeping at most [`MAX_EVENTS`].
    ///
    /// The log cannot be flushed with cheap events (BUG-030): repeated
    /// settings changes within [`ROUTINE_MERGE_SECS`] replace each other
    /// instead of piling up, and when the log is full the oldest *routine*
    /// event (settings changes, plain unlocks) is dropped first, so reveals,
    /// copies, approvals and failed attempts survive.
    pub fn record(&mut self, kind: EventKind, detail: impl Into<String>) {
        let mut detail: String = detail.into();
        if detail.chars().count() > 200 {
            detail = detail.chars().take(200).collect();
        }
        let at = crate::now_unix();
        if kind == EventKind::SettingsChanged {
            if let Some(last) = self.events.last_mut() {
                if last.kind == kind && at.saturating_sub(last.at) < ROUTINE_MERGE_SECS {
                    *last = SecurityEvent { at, kind, detail };
                    return;
                }
            }
        }
        self.events.push(SecurityEvent { at, kind, detail });
        while self.events.len() > MAX_EVENTS {
            let index = self.events.iter().position(|e| e.kind.is_routine()).unwrap_or(0);
            self.events.remove(index);
        }
    }

    /// Finds a credential by id.
    pub fn find(&self, id: &str) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.id == id)
    }

    /// Finds a credential by id, mutably.
    pub fn find_mut(&mut self, id: &str) -> Option<&mut Credential> {
        self.credentials.iter_mut().find(|c| c.id == id)
    }
}

/// One stored login.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    /// Random 128-bit id (hex).
    pub id: String,
    /// Display name, e.g. "GitHub".
    pub title: String,
    /// Username or e-mail.
    pub username: String,
    /// The password.
    pub password: SecretString,
    /// Normalised http(s) URL or empty.
    pub url: String,
    /// Free-form secure notes.
    pub notes: SecretString,
    /// Tags / folders.
    pub tags: Vec<String>,
    /// Optional TOTP configuration.
    pub totp: Option<TotpConfig>,
    /// Pinned to the top of the list.
    pub favorite: bool,
    /// Creation time (UNIX seconds).
    pub created_at: i64,
    /// Last modification time.
    pub updated_at: i64,
    /// When the password last changed (for "old password" warnings).
    pub password_changed_at: i64,
    /// Previously used passwords (most recent last).
    pub password_history: Vec<PasswordHistoryEntry>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Only the opaque id: titles, usernames and URLs are personal data.
        f.debug_struct("Credential").field("id", &self.id).finish_non_exhaustive()
    }
}

/// A retired password.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistoryEntry {
    /// The old password.
    pub password: SecretString,
    /// When it was replaced.
    pub retired_at: i64,
}

/// User-adjustable security settings. Stored inside the encrypted payload so
/// an attacker cannot weaken them (e.g. disable auto-lock) by editing a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Lock after this many seconds without user activity.
    pub auto_lock_secs: u32,
    /// Clear copied secrets from the clipboard after this many seconds.
    pub clipboard_clear_secs: u32,
    /// Lock when the window is minimised.
    pub lock_on_minimize: bool,
    /// Lock when the operating-system session/screen is locked.
    pub lock_on_screen_lock: bool,
    /// Allow the browser extension bridge (off by default).
    pub extension_bridge_enabled: bool,
}

impl Settings {
    /// Accepted auto-lock range (30 s – 1 h). "Never" is deliberately not offered.
    pub const AUTO_LOCK_RANGE: std::ops::RangeInclusive<u32> = 30..=3600;
    /// Accepted clipboard-clear range (5 s – 2 min).
    pub const CLIPBOARD_RANGE: std::ops::RangeInclusive<u32> = 5..=120;

    /// Bounds check.
    pub fn validate(&self) -> Result<(), VaultError> {
        if !Self::AUTO_LOCK_RANGE.contains(&self.auto_lock_secs) {
            return Err(VaultError::Invalid("auto-lock timeout"));
        }
        if !Self::CLIPBOARD_RANGE.contains(&self.clipboard_clear_secs) {
            return Err(VaultError::Invalid("clipboard timeout"));
        }
        Ok(())
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_secs: 300,
            clipboard_clear_secs: 20,
            lock_on_minimize: false,
            lock_on_screen_lock: true,
            extension_bridge_enabled: false,
        }
    }
}

/// Kind of security event recorded in the audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Vault created.
    VaultCreated,
    /// Unlocked with the master password.
    Unlocked,
    /// Unlocked with the recovery key.
    RecoveredWithRecoveryKey,
    /// Failed unlock attempts happened since the previous unlock.
    FailedUnlockAttempts,
    /// Master password changed (and the vault key rotated).
    MasterPasswordChanged,
    /// A new recovery key was issued.
    RecoveryKeyRegenerated,
    /// An encrypted backup was exported.
    BackupExported,
    /// Entries were imported from an encrypted backup.
    BackupImported,
    /// Entries were imported from a browser CSV file.
    CsvImported,
    /// Settings changed.
    SettingsChanged,
    /// The user allowed the browser extension to use logins for a site.
    ExtensionAccessApproved,
    /// The vault file on disk is older than the last one this device saved.
    RollbackDetected,
    /// A secret (password, username, 2FA code) was copied to the clipboard.
    /// `detail` names the login and field, never the value.
    SecretCopied,
    /// A password or secure note was revealed on screen.
    SecretRevealed,
    /// A biometric / security-key unlock was set up (`detail`: label).
    DeviceUnlockAdded,
    /// A biometric / security-key unlock was removed (`detail`: label).
    DeviceUnlockRemoved,
    /// Unlocked with a biometric / security key (`detail`: label).
    UnlockedWithDevice,
}

impl EventKind {
    /// Routine events are dropped first when the audit log is full. Anything
    /// that shows access to secrets or a security-relevant change is not routine.
    pub fn is_routine(self) -> bool {
        matches!(self, EventKind::SettingsChanged | EventKind::Unlocked)
    }
}

/// One audit event. `detail` must never contain secrets.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    /// UNIX time.
    pub at: i64,
    /// What happened.
    #[zeroize(skip)]
    pub kind: EventKind,
    /// Short non-secret detail (e.g. "3 attempts", "github.com").
    pub detail: String,
}
