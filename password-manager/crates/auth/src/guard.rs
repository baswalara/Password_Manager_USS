//! Failed-unlock throttling (SR-008).
//!
//! Design goals and honest limits:
//! * After [`FREE_ATTEMPTS`] failures every further attempt requires an
//!   exponentially growing wait (5 s, 10 s, 20 s … capped at 15 min). The wait
//!   is enforced in Rust *before* the expensive KDF runs, so the UI cannot
//!   bypass it and parallel IPC calls cannot race it (callers serialise
//!   unlocks).
//! * The counter is persisted, so restarting the app does not reset it.
//! * **Fail closed:** if a vault exists but the counter file is missing or
//!   corrupt (e.g. deleted to reset the counter), a penalty of
//!   [`TAMPER_PENALTY_FAILURES`] failures – the *maximum* delay – is applied
//!   instead of starting at 0, so deleting the file never shortens a wait
//!   (BUG-027). The core also mirrors the counter outside the vault folder.
//! * **Clock changes:** inside a running process the wait is measured with the
//!   monotonic clock, which ignores wall-clock changes. Across restarts, a wall
//!   clock that moved *backwards* re-imposes the full delay.
//! * Limitation (documented): throttling protects the *application* path. An
//!   attacker who copies `vault.enc` can guess offline; against that, Argon2id
//!   with 256 MiB of memory per guess is the defence.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aegis_vault::storage::{read_bounded, write_atomic, FailPoint};
use serde::{Deserialize, Serialize};

/// Failures allowed before delays start.
pub const FREE_ATTEMPTS: u32 = 3;
/// Maximum delay between attempts (15 minutes).
pub const MAX_DELAY_SECS: u64 = 15 * 60;
/// Failures assumed when the counter file was deleted or corrupted: the
/// smallest count whose delay is [`MAX_DELAY_SECS`] (5 s · 2^8 > 15 min).
pub const TAMPER_PENALTY_FAILURES: u32 = FREE_ATTEMPTS + 8;

const MAX_GUARD_FILE: usize = 4096;

/// Delay required before the next attempt after `failures` consecutive failures.
pub fn delay_for(failures: u32) -> Duration {
    if failures < FREE_ATTEMPTS {
        return Duration::ZERO;
    }
    let exp = (failures - FREE_ATTEMPTS).min(20);
    let secs = 5u64.saturating_mul(1u64 << exp).min(MAX_DELAY_SECS);
    Duration::from_secs(secs)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct GuardState {
    version: u8,
    failures: u32,
    last_failure_at: i64,
    locked_until: i64,
    /// Last vault generation successfully opened on this device (rollback hint).
    last_generation: u64,
    last_vault_id: String,
    /// When the master password (or recovery key) last unlocked the vault.
    #[serde(default)]
    last_password_unlock_at: i64,
    /// Boot of the machine during that unlock (UNIX time of boot, ±tolerance).
    #[serde(default)]
    last_password_boot_epoch: i64,
    /// Failed hardware-key / biometric unlocks since the last password unlock.
    #[serde(default)]
    device_failures: u32,
}

/// Device (biometric / security-key) unlock is allowed only within this time
/// after a master-password unlock.
pub const DEVICE_UNLOCK_MAX_AGE: Duration = Duration::from_secs(72 * 3600);
/// Failed device unlocks after which the master password is required.
pub const DEVICE_MAX_FAILURES: u32 = 3;
/// Two boot-time estimates within this many seconds are the same boot.
const BOOT_EPOCH_TOLERANCE_SECS: i64 = 120;

/// Why a device unlock is refused (the master password is required).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceUnlockDenied {
    /// No master-password unlock within [`DEVICE_UNLOCK_MAX_AGE`].
    PasswordRequiredAfterTimeout,
    /// The computer was restarted since the last master-password unlock.
    PasswordRequiredAfterRestart,
    /// [`DEVICE_MAX_FAILURES`] failed device attempts.
    TooManyFailures,
}

/// Persistent unlock throttle.
#[derive(Debug)]
pub struct UnlockGuard {
    path: PathBuf,
    state: GuardState,
    not_before: Instant,
    tamper_detected: bool,
}

fn now_unix() -> i64 {
    aegis_vault::now_unix()
}

impl UnlockGuard {
    /// Loads the guard. `vault_exists` enables fail-closed behaviour when the
    /// state file is missing or damaged.
    pub fn load(path: impl Into<PathBuf>, vault_exists: bool) -> Self {
        let path = path.into();
        let parsed = read_bounded(&path, MAX_GUARD_FILE)
            .ok()
            .and_then(|b| serde_json::from_slice::<GuardState>(&b).ok())
            .filter(|s| s.version == 1);
        let (mut state, tamper_detected) = match parsed {
            Some(s) => (s, false),
            None if vault_exists => (GuardState { version: 1, ..Default::default() }, true),
            None => (GuardState { version: 1, ..Default::default() }, false),
        };
        if tamper_detected {
            state.failures = state.failures.max(TAMPER_PENALTY_FAILURES);
            state.last_failure_at = now_unix();
            state.locked_until = now_unix() + delay_secs(state.failures);
        }

        let full = delay_for(state.failures);
        let now = now_unix();
        let remaining = if now < state.last_failure_at {
            // Wall clock moved backwards since the last failure: distrust it.
            full
        } else {
            let secs = u64::try_from(state.locked_until.saturating_sub(now)).unwrap_or(0);
            Duration::from_secs(secs).min(full)
        };
        let mut guard = Self { path, state, not_before: Instant::now() + remaining, tamper_detected };
        if tamper_detected {
            guard.persist();
        }
        guard
    }

    /// Starts a fresh guard for a newly created vault.
    pub fn reset_for_new_vault(&mut self, vault_id: &str, generation: u64) {
        self.state = GuardState {
            version: 1,
            last_generation: generation,
            last_vault_id: vault_id.to_owned(),
            ..Default::default()
        };
        self.not_before = Instant::now();
        self.tamper_detected = false;
        self.persist();
    }

    /// `Ok(())` if an attempt may be made now, otherwise the remaining wait.
    pub fn check(&self) -> Result<(), Duration> {
        let now = Instant::now();
        if now >= self.not_before {
            Ok(())
        } else {
            Err(self.not_before - now)
        }
    }

    /// Remaining wait (zero when an attempt is allowed).
    pub fn remaining(&self) -> Duration {
        self.check().err().unwrap_or(Duration::ZERO)
    }

    /// Records a failed attempt and returns the wait before the next one.
    pub fn record_failure(&mut self) -> Duration {
        self.state.failures = self.state.failures.saturating_add(1);
        let delay = delay_for(self.state.failures);
        let now = now_unix();
        self.state.last_failure_at = now;
        self.state.locked_until = now + delay_secs(self.state.failures);
        self.not_before = Instant::now() + delay;
        self.persist();
        delay
    }

    /// Records a successful unlock. Returns how many failed attempts happened
    /// since the previous successful unlock (shown to the user as a warning).
    pub fn record_success(&mut self) -> u32 {
        let failures = self.state.failures;
        self.state.failures = 0;
        self.state.locked_until = 0;
        self.not_before = Instant::now();
        self.tamper_detected = false;
        self.persist();
        failures
    }

    /// Records the opened vault generation. Returns `true` if the vault on
    /// disk is *older* than one previously opened on this device – a hint that
    /// someone replaced it with an old copy (rollback).
    pub fn note_generation(&mut self, vault_id: &str, generation: u64) -> bool {
        let rollback = self.state.last_vault_id == vault_id && generation < self.state.last_generation;
        if self.state.last_vault_id != vault_id || generation > self.state.last_generation {
            self.state.last_vault_id = vault_id.to_owned();
            self.state.last_generation = generation;
            self.persist();
        }
        rollback
    }

    /// Records a master-password (or recovery-key) unlock: starts a new
    /// window in which device unlock is allowed. `boot_epoch` is the UNIX time
    /// at which the machine booted (None if unknown).
    pub fn note_password_unlock(&mut self, boot_epoch: Option<i64>) {
        self.state.last_password_unlock_at = now_unix();
        self.state.last_password_boot_epoch = boot_epoch.unwrap_or(0);
        self.state.device_failures = 0;
        self.persist();
    }

    /// Whether a device unlock may be attempted now. This uses the guard
    /// file, which an attacker with file access can edit; the core therefore
    /// re-checks the time rules with [`password_unlock_is_recent`] against the
    /// authenticated record inside the vault after decrypting it (BUG-028).
    pub fn device_unlock_allowed(&self, boot_epoch: Option<i64>) -> Result<(), DeviceUnlockDenied> {
        if self.state.device_failures >= DEVICE_MAX_FAILURES {
            return Err(DeviceUnlockDenied::TooManyFailures);
        }
        password_unlock_is_recent(self.state.last_password_unlock_at, self.state.last_password_boot_epoch, boot_epoch)
    }

    /// Raises the failure count to at least `failures` (e.g. from the copy
    /// kept outside the vault folder) and applies the full delay for it.
    pub fn raise_failures(&mut self, failures: u32) {
        if failures <= self.state.failures {
            return;
        }
        self.state.failures = failures;
        let now = now_unix();
        self.state.last_failure_at = now;
        self.state.locked_until = now + delay_secs(failures);
        self.not_before = self.not_before.max(Instant::now() + delay_for(failures));
        self.persist();
    }

    /// Records a failed device unlock; returns the failure count.
    pub fn record_device_failure(&mut self) -> u32 {
        self.state.device_failures = self.state.device_failures.saturating_add(1);
        self.persist();
        self.state.device_failures
    }

    /// Consecutive failures so far.
    pub fn failures(&self) -> u32 {
        self.state.failures
    }

    /// True if the counter file was missing/corrupt while a vault existed.
    pub fn tamper_detected(&self) -> bool {
        self.tamper_detected
    }

    /// Path of the state file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&mut self) {
        // Best effort: if the disk is read-only the in-memory delay still applies.
        if let Ok(bytes) = serde_json::to_vec(&self.state) {
            let _ = write_atomic(&self.path, &bytes, FailPoint::None);
        }
    }
}

fn delay_secs(failures: u32) -> i64 {
    i64::try_from(delay_for(failures).as_secs()).unwrap_or(i64::MAX)
}

/// Device-unlock time rules: the master password (or recovery key) must have
/// unlocked the vault within [`DEVICE_UNLOCK_MAX_AGE`] and during the current
/// boot of the computer. `unlocked_at` / `unlock_boot_epoch` describe that
/// last password unlock (0 = never / unknown); `boot_epoch` is the current
/// boot time if known.
pub fn password_unlock_is_recent(
    unlocked_at: i64,
    unlock_boot_epoch: i64,
    boot_epoch: Option<i64>,
) -> Result<(), DeviceUnlockDenied> {
    let age = now_unix().saturating_sub(unlocked_at);
    let max_age = i64::try_from(DEVICE_UNLOCK_MAX_AGE.as_secs()).unwrap_or(i64::MAX);
    // A clock set backwards (age < 0) also requires the password.
    if unlocked_at == 0 || !(0..=max_age).contains(&age) {
        return Err(DeviceUnlockDenied::PasswordRequiredAfterTimeout);
    }
    if let Some(boot) = boot_epoch {
        if unlock_boot_epoch == 0 || (boot - unlock_boot_epoch).abs() > BOOT_EPOCH_TOLERANCE_SECS {
            return Err(DeviceUnlockDenied::PasswordRequiredAfterRestart);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_unlock_record_rules() {
        let now = now_unix();
        assert!(password_unlock_is_recent(now - 60, 1000, Some(1000)).is_ok());
        assert!(password_unlock_is_recent(now - 60, 1000, None).is_ok());
        assert_eq!(
            password_unlock_is_recent(0, 1000, Some(1000)),
            Err(DeviceUnlockDenied::PasswordRequiredAfterTimeout)
        );
        assert_eq!(
            password_unlock_is_recent(now - 73 * 3600, 1000, Some(1000)),
            Err(DeviceUnlockDenied::PasswordRequiredAfterTimeout)
        );
        assert_eq!(
            password_unlock_is_recent(now - 60, 1000, Some(9000)),
            Err(DeviceUnlockDenied::PasswordRequiredAfterRestart)
        );
        assert_eq!(
            password_unlock_is_recent(now - 60, 0, Some(9000)),
            Err(DeviceUnlockDenied::PasswordRequiredAfterRestart)
        );
    }

    #[test]
    fn delay_schedule() {
        assert_eq!(delay_for(0), Duration::ZERO);
        assert_eq!(delay_for(2), Duration::ZERO);
        assert_eq!(delay_for(3), Duration::from_secs(5));
        assert_eq!(delay_for(4), Duration::from_secs(10));
        assert_eq!(delay_for(7), Duration::from_secs(80));
        assert_eq!(delay_for(30), Duration::from_secs(MAX_DELAY_SECS));
        assert_eq!(delay_for(u32::MAX), Duration::from_secs(MAX_DELAY_SECS));
    }

    #[test]
    fn failures_persist_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        let mut g = UnlockGuard::load(&p, true);
        // first load with vault present but no file = tamper penalty; reset it
        g.reset_for_new_vault("v", 1);
        for _ in 0..4 {
            g.record_failure();
        }
        let g2 = UnlockGuard::load(&p, true);
        assert_eq!(g2.failures(), 4);
        assert!(g2.check().is_err(), "restart must not lift the delay");
    }

    #[test]
    fn deleting_the_counter_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        let mut g = UnlockGuard::load(&p, true);
        g.reset_for_new_vault("v", 1);
        std::fs::remove_file(&p).unwrap();
        let g2 = UnlockGuard::load(&p, true);
        assert!(g2.tamper_detected());
        assert!(g2.failures() >= TAMPER_PENALTY_FAILURES);
        assert!(g2.check().is_err());
    }

    /// BUG-027: deleting the counter after many failures must not *shorten*
    /// the wait – the penalty is the maximum delay.
    #[test]
    fn deleting_the_counter_never_shortens_the_delay() {
        assert_eq!(delay_for(TAMPER_PENALTY_FAILURES), Duration::from_secs(MAX_DELAY_SECS));
        assert!(delay_for(TAMPER_PENALTY_FAILURES - 1) < Duration::from_secs(MAX_DELAY_SECS));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        let mut g = UnlockGuard::load(&p, true);
        g.reset_for_new_vault("v", 1);
        for _ in 0..20 {
            g.record_failure();
        }
        std::fs::remove_file(&p).unwrap();
        let g2 = UnlockGuard::load(&p, true);
        assert!(g2.remaining() > Duration::from_secs(MAX_DELAY_SECS - 5), "{:?}", g2.remaining());
    }

    #[test]
    fn raising_failures_applies_the_full_delay() {
        let dir = tempfile::tempdir().unwrap();
        let mut g = UnlockGuard::load(dir.path().join("guard.json"), false);
        g.raise_failures(6);
        assert_eq!(g.failures(), 6);
        assert!(g.remaining() > Duration::from_secs(35));
        g.raise_failures(2); // never lowers
        assert_eq!(g.failures(), 6);
    }

    #[test]
    fn corrupt_counter_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        std::fs::write(&p, b"{\"failures\": -1, garbage").unwrap();
        let g = UnlockGuard::load(&p, true);
        assert!(g.tamper_detected());
        assert!(g.check().is_err());
    }

    #[test]
    fn no_vault_means_no_penalty() {
        let dir = tempfile::tempdir().unwrap();
        let g = UnlockGuard::load(dir.path().join("guard.json"), false);
        assert!(!g.tamper_detected());
        assert!(g.check().is_ok());
    }

    #[test]
    fn clock_moved_backwards_reimposes_full_delay() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        let future = now_unix() + 10_000;
        let state = GuardState {
            version: 1,
            failures: 6,
            last_failure_at: future,
            locked_until: future + 40,
            last_generation: 0,
            last_vault_id: String::new(),
            ..Default::default()
        };
        std::fs::write(&p, serde_json::to_vec(&state).unwrap()).unwrap();
        let g = UnlockGuard::load(&p, true);
        let rem = g.remaining();
        assert!(rem > Duration::from_secs(35) && rem <= delay_for(6), "{rem:?}");
    }

    #[test]
    fn success_resets_and_reports_failures() {
        let dir = tempfile::tempdir().unwrap();
        let mut g = UnlockGuard::load(dir.path().join("guard.json"), false);
        g.record_failure();
        g.record_failure();
        assert_eq!(g.record_success(), 2);
        assert_eq!(g.failures(), 0);
        assert!(g.check().is_ok());
    }

    #[test]
    fn device_unlock_requires_a_recent_password_unlock_in_this_boot() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        let mut g = UnlockGuard::load(&p, false);
        assert_eq!(g.device_unlock_allowed(Some(1000)), Err(DeviceUnlockDenied::PasswordRequiredAfterTimeout));
        g.note_password_unlock(Some(1000));
        assert_eq!(g.device_unlock_allowed(Some(1000)), Ok(()));
        assert_eq!(g.device_unlock_allowed(Some(1060)), Ok(()), "small boot-time jitter is tolerated");
        assert_eq!(g.device_unlock_allowed(Some(5000)), Err(DeviceUnlockDenied::PasswordRequiredAfterRestart));
        // Persisted across restarts of the app.
        let g2 = UnlockGuard::load(&p, true);
        assert_eq!(g2.device_unlock_allowed(Some(1000)), Ok(()));
    }

    #[test]
    fn device_unlock_expires_and_stops_after_three_failures() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("guard.json");
        let mut g = UnlockGuard::load(&p, false);
        g.note_password_unlock(None);
        for _ in 0..DEVICE_MAX_FAILURES {
            g.record_device_failure();
        }
        assert_eq!(g.device_unlock_allowed(None), Err(DeviceUnlockDenied::TooManyFailures));
        g.note_password_unlock(None);
        assert_eq!(g.device_unlock_allowed(None), Ok(()), "a password unlock resets the failures");
        g.state.last_password_unlock_at = now_unix() - 73 * 3600;
        assert_eq!(g.device_unlock_allowed(None), Err(DeviceUnlockDenied::PasswordRequiredAfterTimeout));
        g.state.last_password_unlock_at = now_unix() + 3600; // clock moved backwards
        assert_eq!(g.device_unlock_allowed(None), Err(DeviceUnlockDenied::PasswordRequiredAfterTimeout));
    }

    #[test]
    fn rollback_detection() {
        let dir = tempfile::tempdir().unwrap();
        let mut g = UnlockGuard::load(dir.path().join("guard.json"), false);
        assert!(!g.note_generation("vault-a", 5));
        assert!(!g.note_generation("vault-a", 7));
        assert!(g.note_generation("vault-a", 6));
        assert!(!g.note_generation("vault-b", 1));
    }
}
