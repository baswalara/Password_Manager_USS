//! Aegis Vault core service.
//!
//! [`VaultService`] is the single trust anchor of the application. The UI
//! and the browser bridge can only call its high-level operations; every
//! operation that touches vault data goes through the lock state machine:
//!
//! ```text
//!   NoVault ──create──► Unlocked ──lock / auto-lock──► Locked
//!   Locked ──unlock(password) / recover(recovery key)──► Unlocked
//!   Damaged ──restore previous / restore backup / start over──► Locked | NoVault
//! ```
//!
//! * While locked, no key or plaintext exists in memory: the session (DEK,
//!   decrypted data, approvals) is dropped and zeroized.
//! * Unlock attempts are serialised and throttled *before* the KDF runs.
//! * Mutations are transactional: they are applied to a copy, encrypted,
//!   written atomically, and only then swapped into memory.
//! * Changing the master password or recovery key rotates the DEK, so an old
//!   password (or an old copy of the vault opened with it) cannot decrypt
//!   future versions of the vault.

#![forbid(unsafe_code)]

mod convert;
mod error;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aegis_auth::{
    check_master_password, normalize_secret_input, GenerationWitness, RecoveryKey, UnlockGuard, MAX_MASTER_CHARS,
};
use aegis_backup::{export_backup, read_backup, CsvImport, CsvRow};
use aegis_biometric::{BiometricAvailability, BiometricError, BiometricProvider};
use aegis_crypto::encoding::hex_encode;
use aegis_crypto::kdf::KdfParams;
use aegis_crypto::{random, SecretKey, SecretString};
use aegis_ipc::bridge::{BridgeMatch, CopyField, MAX_MATCHES};
use aegis_ipc::dto::{
    AppStatus, BiometricDto, CredentialDetail, CredentialInput, CredentialSummary, DeviceSlotDto, DeviceUnlockInfo,
    EventDto, GeneratedDto, ImportOutcome, ImportPreview, ImportRowPreview, RecoveryKeyDto, RevealedSecret,
    SecretField, SecurityReport, SettingsDto, StrengthDto, UnlockResult, VaultState,
};
use aegis_ipc::origin::{display_host, Origin};
use aegis_password::{estimate, generate_passphrase, generate_password, PassphrasePolicy, PasswordPolicy};
use aegis_vault::format::{self, DeviceSlot, ParsedVault, VaultKeySlots, MAX_DEVICE_SLOTS};
use aegis_vault::model::{MAX_CREDENTIALS, MAX_PASSWORD_HISTORY};
use aegis_vault::{
    now_unix, validate, Credential, EventKind, PasswordHistoryEntry, PasswordUnlockRecord, Settings, VaultData,
    VaultError, VaultStore,
};

pub use convert::strength_dto;
pub use error::CoreError;

/// Result alias.
pub type Result<T> = std::result::Result<T, CoreError>;

/// Seconds after which a password counts as "old" in the security report.
/// Repeated copies/reveals of the same field are logged at most this often.
const ACCESS_LOG_INTERVAL: Duration = Duration::from_secs(60);

const OLD_PASSWORD_SECS: i64 = 365 * 24 * 3600;
/// Upper bound on secrets accepted for unlock (larger input is rejected
/// without running the KDF).
const MAX_SECRET_INPUT_BYTES: usize = MAX_MASTER_CHARS * 4;

struct Session {
    vault_id: [u8; 16],
    generation: u64,
    slots: VaultKeySlots,
    dek: SecretKey,
    data: VaultData,
    strength_cache: HashMap<String, u8>,
    /// Sites allowed to *list* their logins (and copy usernames).
    approved_origins: HashSet<String>,
    /// (site, credential id) pairs allowed to copy that login's password or
    /// 2FA code (BUG-026: listing approval alone no longer releases secrets).
    approved_secrets: HashSet<(String, String)>,
    /// Last time an access event was logged per (kind, credential, field), so
    /// repeated copies do not rewrite the vault every second.
    access_logged: HashMap<(EventKind, String, &'static str), Instant>,
}

impl Session {
    fn new(vault_id: [u8; 16], generation: u64, slots: VaultKeySlots, dek: SecretKey, data: VaultData) -> Self {
        Self {
            vault_id,
            generation,
            slots,
            dek,
            data,
            strength_cache: HashMap::new(),
            approved_origins: HashSet::new(),
            approved_secrets: HashSet::new(),
            access_logged: HashMap::new(),
        }
    }
}

/// True if going from `old` to `new` makes the vault easier to reach for
/// someone at an unlocked computer (BUG-031); such changes need the master
/// password.
fn weakens_protection(old: &Settings, new: &Settings) -> bool {
    (new.extension_bridge_enabled && !old.extension_bridge_enabled)
        || new.auto_lock_secs > old.auto_lock_secs
        || (old.lock_on_screen_lock && !new.lock_on_screen_lock)
        || (old.lock_on_minimize && !new.lock_on_minimize)
}

fn device_slot_dto(d: &DeviceSlot) -> DeviceSlotDto {
    DeviceSlotDto { id: d.id_hex(), kind: d.kind.clone(), label: d.label.clone(), created_at: d.created_at }
}

fn field_name(field: SecretField) -> &'static str {
    match field {
        SecretField::Username => "username",
        SecretField::Password => "password",
        SecretField::Notes => "secure note",
        SecretField::Totp => "2FA code",
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn duplicate_key(url: &str, title: &str, username: &str) -> (String, String) {
    let host = display_host(url);
    let site = if host.is_empty() { title.to_lowercase() } else { host };
    (site, username.to_lowercase())
}

fn reuse_counts(data: &VaultData) -> HashMap<&str, usize> {
    let mut m: HashMap<&str, usize> = HashMap::new();
    for c in &data.credentials {
        if !c.password.is_empty() {
            *m.entry(c.password.expose()).or_default() += 1;
        }
    }
    m
}

fn current_totp(c: &Credential) -> Result<(SecretString, u32)> {
    let cfg = c.totp.as_ref().ok_or(CoreError::NotFound)?;
    let now = u64::try_from(now_unix()).unwrap_or(0);
    let code = aegis_totp::generate(cfg, now).map_err(|_| CoreError::Internal)?;
    Ok((code.code, code.remaining_secs))
}

/// Builds a validated credential from UI input. `existing` supplies values
/// for fields the input leaves unchanged.
fn build_credential(input: CredentialInput, existing: Option<&Credential>) -> Result<Credential> {
    let title = input.title.trim().to_owned();
    validate::title(&title)?;
    validate::display_text(&title, "title")?;
    let username = input.username.trim().to_owned();
    validate::username(&username)?;
    validate::display_text(&username, "username")?;
    let url = validate::normalize_url(&input.url)?;
    let tags = validate::normalize_tags(&input.tags)?;
    for tag in &tags {
        validate::display_text(tag, "tags")?;
    }
    let password = match (input.password, existing) {
        (Some(p), _) => {
            validate::password(p.expose())?;
            p
        }
        (None, Some(e)) => e.password.clone(),
        (None, None) => SecretString::default(),
    };
    let notes = match (input.notes, existing) {
        (Some(n), _) => {
            validate::notes(n.expose())?;
            n
        }
        (None, Some(e)) => e.notes.clone(),
        (None, None) => SecretString::default(),
    };
    let totp = match (input.totp, existing) {
        (None, Some(e)) => e.totp.clone(),
        (None, None) => None,
        (Some(t), _) if t.expose().trim().is_empty() => None,
        (Some(t), _) => {
            let cfg = aegis_totp::parse(t.expose()).map_err(|_| CoreError::Invalid("authenticator key"))?;
            // Issuer and account are displayed next to the code (BUG-033).
            validate::display_text(&cfg.issuer, "authenticator key")?;
            validate::display_text(&cfg.account, "authenticator key")?;
            Some(cfg)
        }
    };
    let now = now_unix();
    let (id, created_at, mut history, mut password_changed_at) = match existing {
        Some(e) => (e.id.clone(), e.created_at, e.password_history.clone(), e.password_changed_at),
        None => (random::id_hex()?, now, Vec::new(), now),
    };
    if let Some(e) = existing {
        if e.password != password {
            if !e.password.is_empty() {
                history.push(PasswordHistoryEntry { password: e.password.clone(), retired_at: now });
                if history.len() > MAX_PASSWORD_HISTORY {
                    let excess = history.len() - MAX_PASSWORD_HISTORY;
                    history.drain(0..excess);
                }
            }
            password_changed_at = now;
        }
    }
    Ok(Credential {
        id,
        title,
        username,
        password,
        url,
        notes,
        tags,
        totp,
        favorite: input.favorite,
        created_at,
        updated_at: now,
        password_changed_at,
        password_history: history,
    })
}

/// The vault service. Thread-safe; share it behind an `Arc`.
pub struct VaultService {
    store: VaultStore,
    kdf: KdfParams,
    serial: Mutex<()>,
    session: Mutex<Option<Session>>,
    guard: Mutex<UnlockGuard>,
    /// Optional second rollback record outside the vault directory.
    witness: Mutex<Option<GenerationWitness>>,
    /// UNIX time at which the computer booted, if the platform told us.
    boot_epoch: Mutex<Option<i64>>,
}

impl VaultService {
    /// Creates the service. `kdf` is used for new key slots
    /// ([`KdfParams::RECOMMENDED`] in production).
    pub fn new(store: VaultStore, kdf: KdfParams) -> Self {
        let guard = UnlockGuard::load(store.guard_path(), store.vault_exists());
        Self {
            store,
            kdf,
            serial: Mutex::new(()),
            session: Mutex::new(None),
            guard: Mutex::new(guard),
            witness: Mutex::new(None),
            boot_epoch: Mutex::new(None),
        }
    }

    /// The underlying store.
    pub fn store(&self) -> &VaultStore {
        &self.store
    }

    // ------------------------------------------------------------ state

    /// True while unlocked.
    pub fn is_unlocked(&self) -> bool {
        lock(&self.session).is_some()
    }

    /// Locks the vault: drops (and zeroizes) the DEK, decrypted data and
    /// bridge approvals. Returns whether it was unlocked.
    pub fn lock(&self) -> bool {
        lock(&self.session).take().is_some()
    }

    /// Current settings (None while locked).
    pub fn current_settings(&self) -> Option<Settings> {
        lock(&self.session).as_ref().map(|s| s.data.settings.clone())
    }

    /// Application status for the UI.
    pub fn status(&self, biometric: BiometricDto, bridge_supported: bool) -> AppStatus {
        let state = if self.is_unlocked() {
            VaultState::Unlocked
        } else if !self.store.vault_exists() {
            if self.store.prev_exists() {
                VaultState::Damaged
            } else {
                VaultState::NoVault
            }
        } else {
            match self.store.read_vault().and_then(|b| ParsedVault::parse(&b).map(|_| ())) {
                Ok(()) => VaultState::Locked,
                Err(_) => VaultState::Damaged,
            }
        };
        let g = lock(&self.guard);
        AppStatus {
            state,
            retry_after_ms: u64::try_from(g.remaining().as_millis()).unwrap_or(u64::MAX),
            failed_attempts: g.failures(),
            counter_reset_detected: g.tamper_detected(),
            has_previous_version: self.store.prev_exists(),
            biometric,
            bridge_supported,
        }
    }

    fn check_throttle(&self) -> Result<()> {
        lock(&self.guard).check().map_err(|retry_after| CoreError::RateLimited { retry_after })
    }

    /// Records a failed password check in the guard and mirrors the count
    /// into the witness outside the vault folder (BUG-027).
    fn record_failure(&self) -> CoreError {
        let (retry_after, failures) = {
            let mut g = lock(&self.guard);
            let retry_after = g.record_failure();
            (retry_after, g.failures())
        };
        if let Some(w) = lock(&self.witness).as_mut() {
            w.note_failures(failures);
        }
        CoreError::WrongPassword { retry_after }
    }

    /// Resets the failure count (guard and mirror); returns the failures
    /// since the previous success.
    fn record_success(&self) -> u32 {
        let failures = lock(&self.guard).record_success();
        if let Some(w) = lock(&self.witness).as_mut() {
            w.note_failures(0);
        }
        failures
    }

    fn read_parsed(&self) -> Result<ParsedVault> {
        if !self.store.vault_exists() {
            return Err(CoreError::NoVault);
        }
        let bytes = self.store.read_vault()?;
        Ok(ParsedVault::parse(&bytes)?)
    }

    fn with_session<R>(&self, f: impl FnOnce(&mut Session) -> Result<R>) -> Result<R> {
        let mut guard = lock(&self.session);
        let s = guard.as_mut().ok_or(CoreError::Locked)?;
        f(s)
    }

    /// Keeps a second generation record at `path`, which must be outside the
    /// vault directory (e.g. the app's config directory), so that restoring an
    /// old copy of the whole vault folder is still detected as a rollback.
    pub fn set_generation_witness(&self, path: impl Into<std::path::PathBuf>) {
        let witness = GenerationWitness::load(path);
        let mirrored_failures = witness.failures();
        *lock(&self.witness) = Some(witness);
        // A guard file reset to "0 failures" in the vault folder does not lift
        // the delay while the copy outside the folder still has the count.
        lock(&self.guard).raise_failures(mirrored_failures);
    }

    /// True if a witness is configured but its file was missing or damaged at
    /// start although this vault already had one (BUG-032).
    fn witness_lost(&self, data: &VaultData) -> bool {
        data.witness_expected && lock(&self.witness).as_ref().is_some_and(GenerationWitness::was_missing)
    }

    fn witness_configured(&self) -> bool {
        lock(&self.witness).is_some()
    }

    /// Authenticated record of a master-password / recovery-key unlock now.
    fn password_unlock_record(&self) -> PasswordUnlockRecord {
        PasswordUnlockRecord { at: now_unix(), boot_epoch: self.boot_epoch().unwrap_or(0) }
    }

    /// Records a generation in the guard and the witness; `true` = rollback.
    fn note_generation(&self, vault_id: &str, generation: u64) -> bool {
        let in_guard = lock(&self.guard).note_generation(vault_id, generation);
        let in_witness = lock(&self.witness).as_mut().is_some_and(|w| w.note(vault_id, generation));
        in_guard || in_witness
    }

    /// Starts a new generation history (new or restored vault).
    fn reset_generation(&self, vault_id: &str, generation: u64) {
        lock(&self.guard).reset_for_new_vault(vault_id, generation);
        if let Some(w) = lock(&self.witness).as_mut() {
            w.reset(vault_id, generation);
        }
    }

    /// Persists `new_data` as the next generation; swaps it in only on success.
    fn commit(&self, s: &mut Session, new_data: VaultData) -> Result<()> {
        let next = s.generation.checked_add(1).ok_or(CoreError::Internal)?;
        let bytes = format::encode(&s.vault_id, next, &s.slots, &s.dek, &new_data)?;
        self.store.write_vault(&bytes)?;
        s.generation = next;
        s.data = new_data;
        s.strength_cache.clear();
        self.note_generation(&hex_encode(&s.vault_id), next);
        Ok(())
    }

    /// Transactional mutation helper.
    fn mutate<R>(&self, f: impl FnOnce(&mut VaultData) -> Result<R>) -> Result<R> {
        self.with_session(|s| {
            let mut new_data = s.data.clone();
            let r = f(&mut new_data)?;
            self.commit(s, new_data)?;
            Ok(r)
        })
    }

    fn check_secret_len(secret: &str) -> Result<()> {
        if secret.len() > MAX_SECRET_INPUT_BYTES {
            Err(CoreError::Invalid("password"))
        } else {
            Ok(())
        }
    }

    // ------------------------------------------------------------ lifecycle

    /// Creates a new vault and unlocks it. Returns the one-time recovery key.
    pub fn create_vault(&self, password: &str, confirm: &str) -> Result<RecoveryKeyDto> {
        let _serial = lock(&self.serial);
        if self.store.vault_exists() {
            return Err(CoreError::VaultExists);
        }
        Self::check_secret_len(password)?;
        check_master_password(password, confirm).map_err(CoreError::Policy)?;
        let pw = normalize_secret_input(password);
        let vault_id = format::new_vault_id()?;
        let dek = SecretKey::generate()?;
        let recovery = RecoveryKey::generate()?;
        let slots = VaultKeySlots::create(&vault_id, &dek, pw.as_bytes(), recovery.secret(), self.kdf)?;
        let mut data = VaultData::default();
        data.record(EventKind::VaultCreated, "");
        data.password_unlock = self.password_unlock_record();
        data.witness_expected = self.witness_configured();
        let bytes = format::encode(&vault_id, 1, &slots, &dek, &data)?;
        self.store.write_vault(&bytes)?;
        self.reset_generation(&hex_encode(&vault_id), 1);
        lock(&self.guard).note_password_unlock(self.boot_epoch());
        *lock(&self.session) = Some(Session::new(vault_id, 1, slots, dek, data));
        Ok(RecoveryKeyDto { recovery_key: SecretString::new(recovery.display().to_string()) })
    }

    /// Unlocks with the master password.
    pub fn unlock(&self, password: &str) -> Result<UnlockResult> {
        let _serial = lock(&self.serial);
        if self.is_unlocked() {
            return Ok(UnlockResult { failed_attempts_since_last_unlock: 0, rollback_detected: false });
        }
        self.check_throttle()?;
        Self::check_secret_len(password)?;
        let parsed = self.read_parsed()?;
        let pw = normalize_secret_input(password);
        let dek = match parsed.unlock_with_password(pw.as_bytes()) {
            Ok(k) => k,
            Err(VaultError::WrongKey) => return Err(self.record_failure()),
            Err(e) => return Err(e.into()),
        };
        self.finish_unlock(&parsed, dek, EventKind::Unlocked)
    }

    fn finish_unlock(&self, parsed: &ParsedVault, dek: SecretKey, kind: EventKind) -> Result<UnlockResult> {
        self.finish_unlock_with_detail(parsed, dek, kind, "")
    }

    fn finish_unlock_labelled(&self, parsed: &ParsedVault, dek: SecretKey, label: &str) -> Result<UnlockResult> {
        self.finish_unlock_with_detail(parsed, dek, EventKind::UnlockedWithDevice, label)
    }

    fn finish_unlock_with_detail(
        &self,
        parsed: &ParsedVault,
        dek: SecretKey,
        kind: EventKind,
        detail: &str,
    ) -> Result<UnlockResult> {
        // A slot that opens but a payload that fails authentication means
        // tampering: report it and do not count it as a password failure.
        let data = parsed.decrypt(&dek)?;
        let device_unlock = kind == EventKind::UnlockedWithDevice;
        if device_unlock {
            // BUG-028: the pre-check used the (editable) guard file. Re-check
            // the 72 h / restart rules against the authenticated record in
            // the payload; on failure the DEK and data are dropped (zeroized).
            let record = data.password_unlock;
            aegis_auth::password_unlock_is_recent(record.at, record.boot_epoch, self.boot_epoch())
                .map_err(CoreError::DeviceUnlockDenied)?;
        } else {
            // A master-password / recovery-key unlock opens a new window for
            // device unlock (never the device unlock itself).
            lock(&self.guard).note_password_unlock(self.boot_epoch());
        }
        let failures = self.record_success();
        // Checked before `note_generation`, which rewrites the witness.
        let witness_lost = self.witness_lost(&data);
        let rollback = self.note_generation(&parsed.vault_id_hex(), parsed.generation);
        let mut session = Session::new(parsed.vault_id, parsed.generation, parsed.slots.clone(), dek, data);
        let mut new_data = session.data.clone();
        if !device_unlock {
            new_data.password_unlock = self.password_unlock_record();
        }
        if self.witness_configured() {
            new_data.witness_expected = true;
        }
        if failures > 0 {
            new_data.record(
                EventKind::FailedUnlockAttempts,
                format!("{failures} failed unlock attempt(s) before this unlock"),
            );
        }
        if rollback {
            new_data.record(
                EventKind::RollbackDetected,
                "the vault file was older than the last version opened on this device",
            );
        }
        if witness_lost {
            new_data.record(
                EventKind::RollbackDetected,
                "the rollback record kept outside the vault folder was missing or damaged",
            );
        }
        new_data.record(kind, detail);
        // Recording the events is best effort: a read-only disk must not prevent unlocking.
        let _ = self.commit(&mut session, new_data);
        *lock(&self.session) = Some(session);
        Ok(UnlockResult { failed_attempts_since_last_unlock: failures, rollback_detected: rollback || witness_lost })
    }

    /// Forgot-password flow: unlocks with the recovery key, sets a new master
    /// password, rotates the vault key and issues a new recovery key.
    pub fn recover(&self, recovery_key: &str, new_password: &str, confirm: &str) -> Result<RecoveryKeyDto> {
        let _serial = lock(&self.serial);
        self.lock();
        self.check_throttle()?;
        let rk = RecoveryKey::parse(recovery_key).map_err(CoreError::RecoveryKey)?;
        Self::check_secret_len(new_password)?;
        check_master_password(new_password, confirm).map_err(CoreError::Policy)?;
        let parsed = self.read_parsed()?;
        let dek = match parsed.unlock_with_recovery(rk.secret()) {
            Ok(k) => k,
            Err(VaultError::WrongKey) => return Err(self.record_failure()),
            Err(e) => return Err(e.into()),
        };
        self.finish_unlock(&parsed, dek, EventKind::RecoveredWithRecoveryKey)?;
        match self.rekey(new_password, EventKind::MasterPasswordChanged, "set with the recovery key") {
            Ok(k) => Ok(k),
            Err(e) => {
                self.lock();
                Err(e)
            }
        }
    }

    /// Verifies the current master password against the vault on disk.
    fn verify_current_password(&self, password: &str) -> Result<()> {
        self.check_throttle()?;
        Self::check_secret_len(password)?;
        let parsed = self.read_parsed()?;
        let pw = normalize_secret_input(password);
        let dek = match parsed.unlock_with_password(pw.as_bytes()) {
            Ok(k) => k,
            Err(VaultError::WrongKey) => return Err(self.record_failure()),
            Err(e) => return Err(e.into()),
        };
        let same = self.with_session(|s| Ok(aegis_crypto::ct_eq(s.dek.expose(), dek.expose())))?;
        if !same {
            // The file on disk is not the vault we have open.
            return Err(CoreError::Tampered);
        }
        self.record_success();
        Ok(())
    }

    /// Rotates the DEK and all key slots under `password`, issuing a new recovery key.
    fn rekey(&self, password: &str, event: EventKind, detail: &str) -> Result<RecoveryKeyDto> {
        let pw = normalize_secret_input(password);
        self.with_session(|s| {
            let dek = SecretKey::generate()?;
            let recovery = RecoveryKey::generate()?;
            let slots = VaultKeySlots::create(&s.vault_id, &dek, pw.as_bytes(), recovery.secret(), self.kdf)?;
            let mut new_data = s.data.clone();
            new_data.record(event, detail);
            let next = s.generation.checked_add(1).ok_or(CoreError::Internal)?;
            let bytes = format::encode(&s.vault_id, next, &slots, &dek, &new_data)?;
            self.store.write_vault(&bytes)?;
            // The previous-generation copy was encrypted under the old key and
            // old password: replace it so the old credentials cannot open it.
            aegis_vault::storage::write_atomic(&self.store.prev_path(), &bytes, aegis_vault::storage::FailPoint::None)?;
            s.slots = slots;
            s.dek = dek;
            s.generation = next;
            s.data = new_data;
            s.strength_cache.clear();
            self.note_generation(&hex_encode(&s.vault_id), next);
            Ok(RecoveryKeyDto { recovery_key: SecretString::new(recovery.display().to_string()) })
        })
    }

    /// Changes the master password (requires the current one) and rotates keys.
    pub fn change_master_password(&self, current: &str, new_password: &str, confirm: &str) -> Result<RecoveryKeyDto> {
        let _serial = lock(&self.serial);
        if !self.is_unlocked() {
            return Err(CoreError::Locked);
        }
        Self::check_secret_len(new_password)?;
        check_master_password(new_password, confirm).map_err(CoreError::Policy)?;
        self.verify_current_password(current)?;
        self.rekey(new_password, EventKind::MasterPasswordChanged, "vault key rotated")
    }

    /// Issues a new recovery key (requires the master password) and rotates keys.
    pub fn regenerate_recovery_key(&self, current: &str) -> Result<RecoveryKeyDto> {
        let _serial = lock(&self.serial);
        if !self.is_unlocked() {
            return Err(CoreError::Locked);
        }
        self.verify_current_password(current)?;
        self.rekey(current, EventKind::RecoveryKeyRegenerated, "vault key rotated")
    }

    /// True if `vault.enc` exists and is structurally valid (it may still
    /// fail authentication later, but it is not "damaged").
    fn current_vault_is_healthy(&self) -> bool {
        self.store.vault_exists() && self.store.read_vault().is_ok_and(|b| ParsedVault::parse(&b).is_ok())
    }

    /// Damaged vault: restores the previous generation.
    ///
    /// Only allowed when the current vault is missing or damaged (BUG-025):
    /// otherwise anyone at the lock screen could silently roll back the last
    /// save (e.g. bring back a removed device-unlock slot) without a password.
    pub fn restore_previous_version(&self) -> Result<()> {
        let _serial = lock(&self.serial);
        if self.is_unlocked() {
            return Err(CoreError::Invalid("vault state"));
        }
        if self.current_vault_is_healthy() {
            return Err(CoreError::VaultExists);
        }
        self.store.restore_previous()?;
        Ok(())
    }

    /// Damaged vault: moves it aside (never deletes it) so a new vault can be created.
    pub fn quarantine_damaged_vault(&self) -> Result<()> {
        let _serial = lock(&self.serial);
        self.quarantine_damaged_vault_locked()
    }

    /// [`Self::quarantine_damaged_vault`] for callers that already hold `serial`.
    fn quarantine_damaged_vault_locked(&self) -> Result<()> {
        if self.is_unlocked() {
            return Err(CoreError::Invalid("vault state"));
        }
        if self.store.vault_exists() {
            if self.current_vault_is_healthy() {
                // Only damaged vaults may be moved aside.
                return Err(CoreError::VaultExists);
            }
            let target = self.quarantine_name("vault.damaged")?;
            std::fs::rename(self.store.vault_path(), target).map_err(|_| CoreError::Io)?;
        }
        if self.store.prev_exists() {
            let target = self.quarantine_name("vault.prev.damaged")?;
            std::fs::rename(self.store.prev_path(), target).map_err(|_| CoreError::Io)?;
        }
        Ok(())
    }

    /// Unique name for a quarantined file. The random part keeps two
    /// quarantines within the same second from overwriting each other (BUG-036).
    fn quarantine_name(&self, prefix: &str) -> Result<std::path::PathBuf> {
        let suffix = random::id_hex()?;
        Ok(self.store.dir().join(format!("{prefix}-{}-{}.enc", now_unix(), &suffix[..8])))
    }

    // ------------------------------------------------------------ device unlock

    /// Tells the service when the computer booted (UNIX seconds), so device
    /// unlock can require the master password after every restart.
    pub fn set_boot_epoch(&self, boot_epoch: i64) {
        *lock(&self.boot_epoch) = Some(boot_epoch);
    }

    fn boot_epoch(&self) -> Option<i64> {
        *lock(&self.boot_epoch)
    }

    /// Device slots usable with `provider` and whether device unlock is
    /// allowed right now. Works while locked (reads only non-secret header data).
    pub fn device_unlock_info(&self, provider: &dyn BiometricProvider) -> DeviceUnlockInfo {
        let slots = match self.read_parsed() {
            Ok(parsed) => {
                parsed.slots.device_slots.iter().filter(|d| d.kind == provider.kind()).map(device_slot_dto).collect()
            }
            Err(_) => Vec::new(),
        };
        let password_required_reason = lock(&self.guard)
            .device_unlock_allowed(self.boot_epoch())
            .err()
            .map(|r| crate::error::device_denied_message(r).to_owned());
        DeviceUnlockInfo { slots, password_required_reason }
    }

    /// Sets up unlock with `provider` (Windows Hello, security key …). Needs
    /// the unlocked vault *and* the current master password; the provider
    /// shows its own face / fingerprint / PIN prompt.
    pub fn add_device_unlock(
        &self,
        provider: &dyn BiometricProvider,
        label: &str,
        current_password: &str,
    ) -> Result<DeviceSlotDto> {
        if !matches!(provider.availability(), BiometricAvailability::Available { .. }) {
            return Err(CoreError::BiometricUnavailable);
        }
        if !self.is_unlocked() {
            return Err(CoreError::Locked);
        }
        let label = label.trim();
        self.verify_current_password(current_password)?;
        if self.with_session(|s| Ok(s.slots.device_slots.len()))? >= MAX_DEVICE_SLOTS {
            return Err(CoreError::LimitReached);
        }
        // The provider prompt can take a while: run it without holding locks.
        let device_key = SecretKey::generate()?;
        let handle = provider.protect_key(device_key.expose()).map_err(|e| match e {
            BiometricError::Unavailable => CoreError::BiometricUnavailable,
            BiometricError::Rejected => CoreError::BiometricRejected,
        })?;
        self.with_session(|s| {
            let slot =
                DeviceSlot::create(&s.vault_id, &s.dek, &device_key, provider.kind(), label, handle, now_unix())?;
            let dto = device_slot_dto(&slot);
            let mut slots = s.slots.clone();
            if slots.device_slots.len() >= MAX_DEVICE_SLOTS {
                return Err(CoreError::LimitReached);
            }
            slots.device_slots.push(slot);
            self.commit_slots(s, slots, EventKind::DeviceUnlockAdded, label)?;
            Ok(dto)
        })
    }

    /// Removes a device unlock slot (the master password keeps working).
    /// Needs the current master password, like setting one up (BUG-031).
    pub fn remove_device_unlock(&self, slot_id: &str, current_password: &str) -> Result<()> {
        let _serial = lock(&self.serial);
        if !self.is_unlocked() {
            return Err(CoreError::Locked);
        }
        self.verify_current_password(current_password)?;
        self.with_session(|s| {
            let mut slots = s.slots.clone();
            let index = slots.device_slots.iter().position(|d| d.id_hex() == slot_id).ok_or(CoreError::NotFound)?;
            let removed = slots.device_slots.remove(index);
            self.commit_slots(s, slots, EventKind::DeviceUnlockRemoved, &removed.label)
        })
    }

    /// Unlocks with a device slot. Refused – the master password is required –
    /// after a restart, 72 hours after the last password unlock, after three
    /// failed device attempts, and while password throttling is active.
    pub fn unlock_with_device(&self, provider: &dyn BiometricProvider, slot_id: &str) -> Result<UnlockResult> {
        let _serial = lock(&self.serial);
        if self.is_unlocked() {
            return Ok(UnlockResult { failed_attempts_since_last_unlock: 0, rollback_detected: false });
        }
        self.check_throttle()?;
        lock(&self.guard).device_unlock_allowed(self.boot_epoch()).map_err(CoreError::DeviceUnlockDenied)?;
        let parsed = self.read_parsed()?;
        let slot = parsed
            .slots
            .device_slots
            .iter()
            .find(|d| d.id_hex() == slot_id && d.kind == provider.kind())
            .ok_or(CoreError::NotFound)?;
        let label = slot.label.clone();
        let released = match provider.unprotect_key(&slot.handle) {
            Ok(k) => k,
            Err(BiometricError::Unavailable) => return Err(CoreError::BiometricUnavailable),
            Err(BiometricError::Rejected) => {
                lock(&self.guard).record_device_failure();
                return Err(CoreError::BiometricRejected);
            }
        };
        let dek = SecretKey::from_slice(&released)
            .map_err(VaultError::from)
            .and_then(|device_key| parsed.unlock_with_device(slot_id, &device_key));
        let dek = match dek {
            Ok(k) => k,
            Err(VaultError::WrongKey | VaultError::Crypto(_)) => {
                lock(&self.guard).record_device_failure();
                return Err(CoreError::BiometricRejected);
            }
            Err(e) => return Err(e.into()),
        };
        let result = self.finish_unlock_labelled(&parsed, dek, &label)?;
        Ok(result)
    }

    /// Swaps in new key slots and persists them with an audit event; restores
    /// the old slots if the write fails.
    fn commit_slots(&self, s: &mut Session, slots: VaultKeySlots, kind: EventKind, detail: &str) -> Result<()> {
        let old = std::mem::replace(&mut s.slots, slots);
        let mut new_data = s.data.clone();
        new_data.record(kind, detail);
        if let Err(e) = self.commit(s, new_data) {
            s.slots = old;
            return Err(e);
        }
        Ok(())
    }

    // ------------------------------------------------------------ credentials

    /// Lists credentials (no secrets). Favourites first, then by title.
    pub fn list(&self) -> Result<Vec<CredentialSummary>> {
        self.with_session(|s| {
            let reuse = reuse_counts(&s.data);
            let mut out = Vec::with_capacity(s.data.credentials.len());
            for c in &s.data.credentials {
                let score = if c.password.is_empty() {
                    None
                } else {
                    Some(*s.strength_cache.entry(c.id.clone()).or_insert_with(|| {
                        estimate(c.password.expose(), &[c.title.as_str(), c.username.as_str()]).score
                    }))
                };
                let reused = !c.password.is_empty() && reuse.get(c.password.expose()).copied().unwrap_or(0) > 1;
                out.push(convert::summary(c, score, reused));
            }
            out.sort_by(|a, b| {
                b.favorite.cmp(&a.favorite).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            });
            Ok(out)
        })
    }

    /// Credential detail (no secrets).
    pub fn detail(&self, id: &str) -> Result<CredentialDetail> {
        validate::id(id)?;
        self.with_session(|s| {
            let c = s.data.find(id).ok_or(CoreError::NotFound)?;
            let reused_with: Vec<String> = if c.password.is_empty() {
                Vec::new()
            } else {
                s.data
                    .credentials
                    .iter()
                    .filter(|o| o.id != c.id && o.password == c.password)
                    .map(|o| o.title.clone())
                    .collect()
            };
            let strength = if c.password.is_empty() {
                None
            } else {
                Some(strength_dto(&estimate(c.password.expose(), &[c.title.as_str(), c.username.as_str()])))
            };
            let score = strength.as_ref().map(|s| s.score);
            Ok(CredentialDetail {
                summary: convert::summary(c, score, !reused_with.is_empty()),
                created_at: c.created_at,
                password_changed_at: c.password_changed_at,
                has_notes: !c.notes.is_empty(),
                totp: c.totp.as_ref().map(convert::totp_info),
                strength,
                reused_with,
                password_history_count: c.password_history.len(),
            })
        })
    }

    /// Reveals one field on explicit user request. Revealing a password or
    /// secure note is recorded in the activity log (never the value).
    pub fn reveal(&self, id: &str, field: SecretField) -> Result<RevealedSecret> {
        validate::id(id)?;
        self.with_session(|s| {
            let r = Self::read_field(s, id, field)?;
            if matches!(field, SecretField::Password | SecretField::Notes) {
                self.log_access(s, EventKind::SecretRevealed, id, field_name(field), None);
            }
            Ok(r)
        })
    }

    fn read_field(s: &Session, id: &str, field: SecretField) -> Result<RevealedSecret> {
        let c = s.data.find(id).ok_or(CoreError::NotFound)?;
        Ok(match field {
            SecretField::Username => {
                RevealedSecret { value: SecretString::from(c.username.as_str()), expires_in_secs: None }
            }
            SecretField::Password => RevealedSecret { value: c.password.clone(), expires_in_secs: None },
            SecretField::Notes => RevealedSecret { value: c.notes.clone(), expires_in_secs: None },
            SecretField::Totp => {
                let (code, remaining) = current_totp(c)?;
                RevealedSecret { value: code, expires_in_secs: Some(remaining) }
            }
        })
    }

    /// Returns the value to put on the clipboard (the caller performs the
    /// copy) and records the copy in the activity log.
    pub fn secret_for_copy(&self, id: &str, field: SecretField) -> Result<SecretString> {
        if field == SecretField::Notes {
            return Err(CoreError::Invalid("field"));
        }
        validate::id(id)?;
        self.with_session(|s| {
            let r = Self::read_field(s, id, field)?;
            if r.value.is_empty() {
                return Err(CoreError::NotFound);
            }
            self.log_access(s, EventKind::SecretCopied, id, field_name(field), None);
            Ok(r.value)
        })
    }

    /// Appends a non-secret access event ("GitHub · password") to the audit
    /// log. Repeats of the same event within [`ACCESS_LOG_INTERVAL`] are
    /// merged. Best effort: a failed write never blocks access to the user's
    /// own data.
    fn log_access(&self, s: &mut Session, kind: EventKind, id: &str, field: &'static str, via: Option<&str>) {
        let key = (kind, id.to_owned(), field);
        let now = Instant::now();
        if s.access_logged.get(&key).is_some_and(|t| now.duration_since(*t) < ACCESS_LOG_INTERVAL) {
            return;
        }
        let Some(title) = s.data.find(id).map(|c| c.title.clone()) else {
            return;
        };
        let detail = match via {
            Some(origin) => format!("{title} · {field} · browser extension ({origin})"),
            None => format!("{title} · {field}"),
        };
        let mut new_data = s.data.clone();
        new_data.record(kind, detail);
        if self.commit(s, new_data).is_ok() {
            s.access_logged.insert(key, now);
        }
    }

    /// Adds a credential; returns its id.
    pub fn add(&self, input: CredentialInput) -> Result<String> {
        let cred = build_credential(input, None)?;
        self.mutate(|d| {
            if d.credentials.len() >= MAX_CREDENTIALS {
                return Err(CoreError::LimitReached);
            }
            let id = cred.id.clone();
            d.credentials.push(cred);
            Ok(id)
        })
    }

    /// Updates a credential.
    pub fn update(&self, id: &str, input: CredentialInput) -> Result<()> {
        validate::id(id)?;
        self.mutate(|d| {
            let existing = d.find(id).ok_or(CoreError::NotFound)?;
            let updated = build_credential(input, Some(existing))?;
            let slot = d.find_mut(id).ok_or(CoreError::NotFound)?;
            *slot = updated;
            Ok(())
        })
    }

    /// Deletes a credential.
    pub fn delete(&self, id: &str) -> Result<()> {
        validate::id(id)?;
        self.mutate(|d| {
            let pos = d.credentials.iter().position(|c| c.id == id).ok_or(CoreError::NotFound)?;
            d.credentials.remove(pos);
            Ok(())
        })
    }

    // ------------------------------------------------------------ settings & reports

    /// Current settings.
    pub fn settings(&self) -> Result<SettingsDto> {
        self.with_session(|s| Ok(convert::settings_dto(&s.data.settings)))
    }

    /// Updates settings (validated, integrity-protected). Changes that weaken
    /// protection – enabling browser access, a longer auto-lock, turning off
    /// lock-on-screen-lock or lock-on-minimise – need `current_password`
    /// (throttled like every password check); without it the call fails with
    /// [`CoreError::PasswordRequired`] (BUG-031).
    pub fn update_settings(&self, dto: &SettingsDto, current_password: Option<&str>) -> Result<SettingsDto> {
        let new = convert::settings_from(dto);
        new.validate()?;
        let _serial = lock(&self.serial);
        let old = self.with_session(|s| Ok(s.data.settings.clone()))?;
        if weakens_protection(&old, &new) {
            let password = current_password.ok_or(CoreError::PasswordRequired)?;
            self.verify_current_password(password)?;
        }
        self.mutate(|d| {
            if d.settings != new {
                let detail = format!(
                    "auto-lock {}s, clipboard {}s, lock on minimise {}, lock with screen {}, browser access {}",
                    new.auto_lock_secs,
                    new.clipboard_clear_secs,
                    new.lock_on_minimize,
                    new.lock_on_screen_lock,
                    new.extension_bridge_enabled
                );
                d.settings = new.clone();
                d.record(EventKind::SettingsChanged, detail);
            }
            Ok(convert::settings_dto(&d.settings))
        })
    }

    /// Vault health report.
    pub fn security_report(&self) -> Result<SecurityReport> {
        self.with_session(|s| {
            let now = now_unix();
            let mut weak = Vec::new();
            let mut old = Vec::new();
            let mut empty = Vec::new();
            let mut without_totp = 0;
            let mut groups: HashMap<&str, Vec<&Credential>> = HashMap::new();
            let mut problem_ids: HashSet<&str> = HashSet::new();
            for c in &s.data.credentials {
                if c.totp.is_none() {
                    without_totp += 1;
                }
                if c.password.is_empty() {
                    empty.push(convert::report_item(c));
                    problem_ids.insert(&c.id);
                    continue;
                }
                let score = *s
                    .strength_cache
                    .entry(c.id.clone())
                    .or_insert_with(|| estimate(c.password.expose(), &[c.title.as_str(), c.username.as_str()]).score);
                if score <= 2 {
                    weak.push(convert::report_item(c));
                    problem_ids.insert(&c.id);
                }
                if now - c.password_changed_at > OLD_PASSWORD_SECS {
                    old.push(convert::report_item(c));
                }
                groups.entry(c.password.expose()).or_default().push(c);
            }
            let mut reused_groups: Vec<Vec<_>> = groups
                .into_values()
                .filter(|g| g.len() > 1)
                .map(|g| {
                    for c in &g {
                        problem_ids.insert(&c.id);
                    }
                    g.into_iter().map(convert::report_item).collect()
                })
                .collect();
            reused_groups.sort_by_key(|g: &Vec<_>| std::cmp::Reverse(g.len()));
            let total = s.data.credentials.len();
            let score =
                (100 * (total - problem_ids.len())).checked_div(total).map_or(100, |s| u8::try_from(s).unwrap_or(0));
            Ok(SecurityReport { total, weak, reused_groups, old, without_totp, empty_passwords: empty, score })
        })
    }

    /// Audit trail, newest first.
    pub fn events(&self) -> Result<Vec<EventDto>> {
        self.with_session(|s| Ok(s.data.events.iter().rev().map(convert::event_dto).collect()))
    }

    // ------------------------------------------------------------ generators

    /// Generates a random password.
    pub fn generate_password(&self, policy: &PasswordPolicy) -> Result<GeneratedDto> {
        let g = generate_password(policy)?;
        let strength = strength_dto(&estimate(g.value.expose(), &[]));
        Ok(GeneratedDto { value: g.value, entropy_bits: g.entropy_bits, strength })
    }

    /// Generates a passphrase.
    pub fn generate_passphrase(&self, policy: &PassphrasePolicy) -> Result<GeneratedDto> {
        let g = generate_passphrase(policy)?;
        let strength = strength_dto(&estimate(g.value.expose(), &[]));
        Ok(GeneratedDto { value: g.value, entropy_bits: g.entropy_bits, strength })
    }

    /// Strength estimate for arbitrary input (bounded).
    pub fn strength(&self, password: &str, context: &[&str]) -> Result<StrengthDto> {
        Self::check_secret_len(password)?;
        Ok(strength_dto(&estimate(password, context)))
    }

    // ------------------------------------------------------------ backup & import

    /// Exports an encrypted backup (requires an unlocked vault).
    pub fn export_backup(&self, dest: &Path) -> Result<()> {
        if !self.is_unlocked() {
            return Err(CoreError::Locked);
        }
        let bytes = self.store.read_vault()?;
        export_backup(&bytes, dest, self.store.dir())?;
        let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let _ = self.mutate(|d| {
            d.record(EventKind::BackupExported, name);
            Ok(())
        });
        Ok(())
    }

    /// Installs a backup as the vault (only when there is no usable vault).
    pub fn restore_backup_as_vault(&self, src: &Path, password: &str) -> Result<UnlockResult> {
        let _serial = lock(&self.serial);
        if self.is_unlocked() || self.read_parsed().is_ok() {
            return Err(CoreError::VaultExists);
        }
        self.check_throttle()?;
        Self::check_secret_len(password)?;
        let parsed = read_backup(src)?;
        let pw = normalize_secret_input(password);
        let dek = match parsed.unlock_with_password(pw.as_bytes()) {
            Ok(k) => k,
            Err(VaultError::WrongKey) => return Err(self.record_failure()),
            Err(e) => return Err(e.into()),
        };
        let mut data = parsed.decrypt(&dek)?;
        // `serial` stays held: the "no usable vault" check above and the
        // quarantine + install below must not interleave with another
        // restore or a vault creation (BUG-036).
        self.quarantine_damaged_vault_locked()?;
        // Restoring with the backup's master password counts as a password unlock.
        data.password_unlock = self.password_unlock_record();
        data.witness_expected = self.witness_configured();
        let generation = parsed.generation.saturating_add(1);
        let bytes = format::encode(&parsed.vault_id, generation, &parsed.slots, &dek, &data)?;
        self.store.write_vault(&bytes)?;
        self.reset_generation(&parsed.vault_id_hex(), generation);
        lock(&self.guard).note_password_unlock(self.boot_epoch());
        let mut session = Session::new(parsed.vault_id, generation, parsed.slots.clone(), dek, data);
        let mut new_data = session.data.clone();
        new_data.record(EventKind::BackupImported, "vault restored from an encrypted backup");
        let _ = self.commit(&mut session, new_data);
        *lock(&self.session) = Some(session);
        Ok(UnlockResult { failed_attempts_since_last_unlock: 0, rollback_detected: false })
    }

    /// Merges the entries of an encrypted backup into the unlocked vault.
    pub fn merge_backup(&self, src: &Path, password: &str) -> Result<ImportOutcome> {
        if !self.is_unlocked() {
            return Err(CoreError::Locked);
        }
        // Same brute-force throttle as every other password check (BUG-022):
        // otherwise this would be an unthrottled password-guessing oracle.
        self.check_throttle()?;
        Self::check_secret_len(password)?;
        let parsed = read_backup(src)?;
        let pw = normalize_secret_input(password);
        let dek = match parsed.unlock_with_password(pw.as_bytes()) {
            Ok(k) => k,
            Err(VaultError::WrongKey) => return Err(self.record_failure()),
            Err(e) => return Err(e.into()),
        };
        let other = parsed.decrypt(&dek)?;
        self.mutate(|d| {
            let mut existing_ids: HashSet<String> = d.credentials.iter().map(|c| c.id.clone()).collect();
            let mut existing_keys: HashSet<(String, String)> =
                d.credentials.iter().map(|c| duplicate_key(&c.url, &c.title, &c.username)).collect();
            let mut added = 0;
            let mut skipped = 0;
            for c in &other.credentials {
                let key = duplicate_key(&c.url, &c.title, &c.username);
                if existing_ids.contains(&c.id) || existing_keys.contains(&key) {
                    skipped += 1;
                    continue;
                }
                if d.credentials.len() >= MAX_CREDENTIALS {
                    return Err(CoreError::LimitReached);
                }
                existing_ids.insert(c.id.clone());
                existing_keys.insert(key);
                d.credentials.push(c.clone());
                added += 1;
            }
            d.record(EventKind::BackupImported, format!("{added} entries merged from a backup"));
            Ok(ImportOutcome { added, skipped_duplicates: skipped })
        })
    }

    /// Builds a CSV import preview (marks rows that already exist).
    pub fn csv_preview(&self, import: &CsvImport, file_name: &str) -> Result<ImportPreview> {
        self.with_session(|s| {
            let existing: HashSet<(String, String)> =
                s.data.credentials.iter().map(|c| duplicate_key(&c.url, &c.title, &c.username)).collect();
            let rows = import
                .rows
                .iter()
                .map(|r| ImportRowPreview {
                    title: r.title.clone(),
                    username: r.username.clone(),
                    url: r.url.clone(),
                    has_password: !r.password.is_empty(),
                    has_totp: r.totp.is_some(),
                    duplicate: existing.contains(&duplicate_key(&r.url, &r.title, &r.username)),
                })
                .collect();
            Ok(ImportPreview {
                format: import.format.name().to_owned(),
                file_name: file_name.to_owned(),
                rows,
                skipped: import.skipped.clone(),
                warnings: import.warnings.clone(),
            })
        })
    }

    /// Imports CSV rows, skipping entries that already exist.
    pub fn import_csv(&self, rows: &[CsvRow]) -> Result<ImportOutcome> {
        let now = now_unix();
        self.mutate(|d| {
            let mut existing: HashSet<(String, String)> =
                d.credentials.iter().map(|c| duplicate_key(&c.url, &c.title, &c.username)).collect();
            let mut added = 0;
            let mut skipped = 0;
            for r in rows {
                let key = duplicate_key(&r.url, &r.title, &r.username);
                if existing.contains(&key) {
                    skipped += 1;
                    continue;
                }
                if d.credentials.len() >= MAX_CREDENTIALS {
                    return Err(CoreError::LimitReached);
                }
                existing.insert(key);
                d.credentials.push(Credential {
                    id: random::id_hex()?,
                    title: r.title.clone(),
                    username: r.username.clone(),
                    password: r.password.clone(),
                    url: r.url.clone(),
                    notes: r.notes.clone(),
                    tags: vec!["imported".to_owned()],
                    totp: r.totp.clone(),
                    favorite: false,
                    created_at: now,
                    updated_at: now,
                    password_changed_at: now,
                    password_history: Vec::new(),
                });
                added += 1;
            }
            d.record(EventKind::CsvImported, format!("{added} entries imported from a browser CSV file"));
            Ok(ImportOutcome { added, skipped_duplicates: skipped })
        })
    }

    // ------------------------------------------------------------ browser bridge

    fn require_bridge(s: &Session) -> Result<()> {
        if s.data.settings.extension_bridge_enabled {
            Ok(())
        } else {
            Err(CoreError::BridgeDisabled)
        }
    }

    /// Whether the bridge is enabled (Locked error while locked).
    pub fn bridge_enabled(&self) -> Result<bool> {
        self.with_session(|s| Ok(s.data.settings.extension_bridge_enabled))
    }

    /// Logins whose URL exactly matches `origin` (no secrets).
    pub fn bridge_matches(&self, origin: &Origin) -> Result<Vec<BridgeMatch>> {
        self.with_session(|s| {
            Self::require_bridge(s)?;
            Ok(s.data
                .credentials
                .iter()
                .filter(|c| origin.matches_credential(&c.url))
                .take(MAX_MATCHES)
                .map(|c| BridgeMatch {
                    id: c.id.clone(),
                    title: c.title.clone(),
                    username: c.username.clone(),
                    has_totp: c.totp.is_some(),
                })
                .collect())
        })
    }

    /// Title of a credential if (and only if) it matches `origin`.
    pub fn bridge_credential_title(&self, origin: &Origin, id: &str) -> Result<String> {
        validate::id(id)?;
        self.with_session(|s| {
            Self::require_bridge(s)?;
            let c = s.data.find(id).ok_or(CoreError::NotFound)?;
            if !origin.matches_credential(&c.url) {
                return Err(CoreError::NotFound);
            }
            Ok(c.title.clone())
        })
    }

    /// Whether the user approved `origin` (listing its logins, copying
    /// usernames) in this unlocked session.
    pub fn bridge_is_approved(&self, origin: &Origin) -> Result<bool> {
        self.with_session(|s| Ok(s.approved_origins.contains(&origin.serialize())))
    }

    /// Records the user's approval for `origin` to list its logins (and copy
    /// usernames) until the vault locks. Passwords and 2FA codes need a
    /// separate per-login approval: [`Self::bridge_approve_secret`].
    pub fn bridge_approve(&self, origin: &Origin) -> Result<()> {
        let o = origin.serialize();
        self.with_session(|s| {
            Self::require_bridge(s)?;
            s.approved_origins.insert(o.clone());
            let mut new_data = s.data.clone();
            new_data.record(EventKind::ExtensionAccessApproved, format!("{o} · list logins"));
            let _ = self.commit(s, new_data);
            Ok(())
        })
    }

    /// Whether the user allowed `origin` to copy the password / 2FA code of
    /// login `id` in this unlocked session.
    pub fn bridge_secret_is_approved(&self, origin: &Origin, id: &str) -> Result<bool> {
        validate::id(id)?;
        self.with_session(|s| Ok(s.approved_secrets.contains(&(origin.serialize(), id.to_owned()))))
    }

    /// Records the user's approval for `origin` to copy the password / 2FA
    /// code of login `id` (which must match the site) until the vault locks.
    pub fn bridge_approve_secret(&self, origin: &Origin, id: &str) -> Result<()> {
        validate::id(id)?;
        let o = origin.serialize();
        self.with_session(|s| {
            Self::require_bridge(s)?;
            let c = s.data.find(id).ok_or(CoreError::NotFound)?;
            if !origin.matches_credential(&c.url) {
                return Err(CoreError::NotFound);
            }
            let detail = format!("{o} · {}", c.title);
            s.approved_secrets.insert((o, id.to_owned()));
            let mut new_data = s.data.clone();
            new_data.record(EventKind::ExtensionAccessApproved, detail);
            let _ = self.commit(s, new_data);
            Ok(())
        })
    }

    /// Secret for an approved, matching origin (caller copies it to the
    /// clipboard). Usernames need the site approval; passwords and 2FA codes
    /// need the per-login approval (BUG-026).
    pub fn bridge_secret(&self, origin: &Origin, id: &str, field: CopyField) -> Result<SecretString> {
        validate::id(id)?;
        self.with_session(|s| {
            Self::require_bridge(s)?;
            let o = origin.serialize();
            let approved = match field {
                CopyField::Username => {
                    s.approved_origins.contains(&o) || s.approved_secrets.contains(&(o.clone(), id.to_owned()))
                }
                CopyField::Password | CopyField::Totp => s.approved_secrets.contains(&(o.clone(), id.to_owned())),
            };
            if !approved {
                return Err(CoreError::NotApproved);
            }
            let c = s.data.find(id).ok_or(CoreError::NotFound)?;
            if !origin.matches_credential(&c.url) {
                return Err(CoreError::NotFound);
            }
            let (value, name) = match field {
                CopyField::Username => (SecretString::from(c.username.as_str()), "username"),
                CopyField::Password => (c.password.clone(), "password"),
                CopyField::Totp => (current_totp(c)?.0, "2FA code"),
            };
            if value.is_empty() {
                return Err(CoreError::NotFound);
            }
            self.log_access(s, EventKind::SecretCopied, id, name, Some(&origin.serialize()));
            Ok(value)
        })
    }
}
