//! SR-006 (lock state) and SR-008 (throttling) – T4.

use std::fs;
use std::time::Duration;

use aegis_core::CoreError;
use aegis_ipc::bridge::CopyField;
use aegis_ipc::dto::{BiometricDto, SecretField, SettingsDto};
use aegis_ipc::origin::Origin;
use aegis_tests::*;
use aegis_vault::VaultStore;

fn bio() -> BiometricDto {
    BiometricDto { available: false, reason: String::new() }
}

/// SR-006: after locking, *every* data operation is refused by the core –
/// there is no stale cache and no UI-only check to bypass.
#[test]
fn every_operation_is_refused_while_locked() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let id = svc.add(input("Site", "user", "pw-123456", "https://a.example")).unwrap();
    assert!(svc.lock());
    let origin = Origin::parse("https://a.example").unwrap();
    let out = tempfile::tempdir().unwrap();

    macro_rules! locked {
        ($e:expr) => {
            assert!(matches!($e, Err(CoreError::Locked)), "{} was not refused", stringify!($e));
        };
    }
    locked!(svc.list());
    locked!(svc.detail(&id));
    locked!(svc.reveal(&id, SecretField::Password));
    locked!(svc.reveal(&id, SecretField::Notes));
    locked!(svc.secret_for_copy(&id, SecretField::Password));
    locked!(svc.add(input("x", "", "", "")));
    locked!(svc.update(&id, input("x", "", "", "")));
    locked!(svc.delete(&id));
    locked!(svc.settings());
    locked!(svc.update_settings(
        &SettingsDto {
            auto_lock_secs: 60,
            clipboard_clear_secs: 10,
            lock_on_minimize: false,
            lock_on_screen_lock: true,
            extension_bridge_enabled: true
        },
        Some(STRONG_PW)
    ));
    locked!(svc.remove_device_unlock("00000000000000000000000000000000", STRONG_PW));
    locked!(svc.security_report());
    locked!(svc.events());
    locked!(svc.export_backup(&out.path().join("b.aegisbackup")));
    locked!(svc.change_master_password(STRONG_PW, STRONG_PW_2, STRONG_PW_2));
    locked!(svc.regenerate_recovery_key(STRONG_PW));
    locked!(svc.bridge_matches(&origin));
    locked!(svc.bridge_secret(&origin, &id, CopyField::Password));
    locked!(svc.bridge_approve(&origin));
    locked!(svc.bridge_approve_secret(&origin, &id));
    assert!(svc.current_settings().is_none());
}

/// SR-008: after the free attempts, the core refuses attempts – even with the
/// *correct* password – until the delay has passed.
#[test]
fn brute_force_is_throttled_even_for_the_correct_password() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    for i in 0..3 {
        match svc.unlock("definitely-not-the-password") {
            Err(CoreError::WrongPassword { retry_after }) => {
                if i < 2 {
                    assert_eq!(retry_after, Duration::ZERO);
                } else {
                    assert_eq!(retry_after, Duration::from_secs(5));
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // Correct password during the lockout is still refused (no oracle bypass).
    assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::RateLimited { .. })));
    assert!(matches!(
        svc.recover("0000-0000-0000-0000-0000-0000-0000-0000-0000", STRONG_PW_2, STRONG_PW_2),
        Err(CoreError::RateLimited { .. })
    ));
    let st = svc.status(bio(), false);
    assert_eq!(st.failed_attempts, 3);
    assert!(st.retry_after_ms > 3_000);
}

/// SR-008: restarting the app does not reset the counter or the delay.
#[test]
fn throttle_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    {
        let svc = service(dir.path());
        create(&svc);
        svc.lock();
        for _ in 0..4 {
            let _ = svc.unlock("wrong-password-attempt");
        }
    }
    let svc = service(dir.path());
    let st = svc.status(bio(), false);
    assert!(st.failed_attempts >= 3);
    assert!(st.retry_after_ms > 0);
    assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::RateLimited { .. })));
}

/// SR-008: deleting the attempt counter to reset it *increases* the delay (fail closed).
#[test]
fn deleting_the_attempt_counter_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    {
        let svc = service(dir.path());
        create(&svc);
        svc.lock();
    }
    let store = VaultStore::open(dir.path()).unwrap();
    fs::remove_file(store.guard_path()).unwrap();
    let svc = service(dir.path());
    let st = svc.status(bio(), false);
    assert!(st.counter_reset_detected);
    assert!(st.retry_after_ms > 0);
    assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::RateLimited { .. })));
}

/// A successful unlock reports how many failed attempts happened before it
/// and records them in the audit log.
#[test]
fn failed_attempts_are_reported_after_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    let _ = svc.unlock("nope-nope-nope");
    let _ = svc.unlock("nope-nope-nope-2");
    let r = svc.unlock(STRONG_PW).unwrap();
    assert_eq!(r.failed_attempts_since_last_unlock, 2);
    let events = svc.events().unwrap();
    assert!(events.iter().any(|e| e.kind == "failed_unlock_attempts"));
}

/// Concurrent unlock attempts are serialised: hammering the IPC in parallel
/// cannot get more guesses than the throttle allows.
#[test]
fn parallel_unlock_attempts_cannot_race_the_throttle() {
    let dir = tempfile::tempdir().unwrap();
    let svc = std::sync::Arc::new(service(dir.path()));
    create(&svc);
    svc.lock();
    let handles: Vec<_> = (0..12)
        .map(|i| {
            let s = std::sync::Arc::clone(&svc);
            std::thread::spawn(move || s.unlock(&format!("wrong-guess-{i}")))
        })
        .collect();
    let mut wrong = 0;
    let mut limited = 0;
    for h in handles {
        match h.join().unwrap() {
            Err(CoreError::WrongPassword { .. }) => wrong += 1,
            Err(CoreError::RateLimited { .. }) => limited += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(wrong, 3, "only the free attempts may run the KDF");
    assert_eq!(limited, 9);
}

/// Settings are integrity-protected and bounded: auto-lock cannot be disabled.
#[test]
fn security_settings_cannot_be_weakened_beyond_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let mut s = svc.settings().unwrap();
    for (auto, clip) in [(0, 20), (u32::MAX, 20), (300, 0), (300, 100_000)] {
        s.auto_lock_secs = auto;
        s.clipboard_clear_secs = clip;
        assert!(matches!(svc.update_settings(&s, Some(STRONG_PW)), Err(CoreError::Invalid(_))));
    }
}

/// BUG-031 regression: changes that make the vault easier to reach for
/// someone at the unlocked computer need the master password; making things
/// stricter does not.
#[test]
fn weakening_settings_needs_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let base = svc.settings().unwrap();
    let weaker: [fn(&mut SettingsDto); 4] = [
        |s| s.extension_bridge_enabled = true,
        |s| s.auto_lock_secs = 3600,
        |s| s.lock_on_screen_lock = false,
        |s| {
            s.lock_on_minimize = false;
        },
    ];
    // lock_on_minimize is off by default: turn it on first (stricter, no password).
    let mut strict = base.clone();
    strict.lock_on_minimize = true;
    svc.update_settings(&strict, None).unwrap();

    for weaken in weaker {
        let mut s = svc.settings().unwrap();
        weaken(&mut s);
        assert!(matches!(svc.update_settings(&s, None), Err(CoreError::PasswordRequired)));
        assert_eq!(svc.settings().unwrap(), strict, "a refused change was applied");
    }
    // A wrong password is refused – and counted by the throttle.
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = true;
    assert!(matches!(svc.update_settings(&s, Some("wrong-password-here")), Err(CoreError::WrongPassword { .. })));
    assert_eq!(svc.status(bio(), false).failed_attempts, 1);
    assert_eq!(svc.settings().unwrap(), strict);
    // With the right password it works, and stricter changes need nothing.
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = true;
    s.auto_lock_secs = 3600;
    svc.update_settings(&s, Some(STRONG_PW)).unwrap();
    s.auto_lock_secs = 60;
    s.extension_bridge_enabled = false;
    svc.update_settings(&s, None).unwrap();
}

/// BUG-027 regression: deleting the attempt counter applies the *maximum*
/// delay, so it can never shorten a running delay.
#[test]
fn deleting_the_attempt_counter_gives_the_maximum_delay() {
    let dir = tempfile::tempdir().unwrap();
    {
        let svc = service(dir.path());
        create(&svc);
        svc.lock();
    }
    let store = VaultStore::open(dir.path()).unwrap();
    fs::remove_file(store.guard_path()).unwrap();
    let svc = service(dir.path());
    let st = svc.status(bio(), false);
    assert!(st.retry_after_ms > (aegis_auth::MAX_DELAY_SECS - 5) * 1000, "{}", st.retry_after_ms);
}

/// BUG-027 regression: the failure count is mirrored outside the vault
/// folder, so replacing the guard file with a valid "0 failures" file does
/// not lift the delay.
#[test]
fn resetting_the_guard_file_does_not_lift_the_delay() {
    let base = tempfile::tempdir().unwrap();
    let vault_dir = base.path().join("vault");
    let witness = base.path().join("config").join("rollback-witness.json");
    fs::create_dir_all(&vault_dir).unwrap();
    let clean_guard = {
        let svc = service(&vault_dir);
        svc.set_generation_witness(&witness);
        create(&svc);
        svc.lock();
        let guard = VaultStore::open(&vault_dir).unwrap().guard_path();
        let clean = fs::read(&guard).unwrap();
        for i in 0..3 {
            let _ = svc.unlock(&format!("wrong-guess-{i}"));
        }
        assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::RateLimited { .. })));
        clean
    };
    // Attacker restores the old, valid "0 failures" guard file.
    fs::write(VaultStore::open(&vault_dir).unwrap().guard_path(), clean_guard).unwrap();
    let svc = service(&vault_dir);
    svc.set_generation_witness(&witness);
    let st = svc.status(bio(), false);
    assert_eq!(st.failed_attempts, 3);
    assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::RateLimited { .. })));
}

/// BUG-022 regression: importing from a backup checks a password too, so it
/// must be throttled like unlocking (no unthrottled guessing oracle).
#[test]
fn backup_import_password_guessing_is_throttled() {
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let backup = out.path().join("b.aegisbackup");
    svc.export_backup(&backup).unwrap();
    let mut rate_limited = false;
    for i in 0..6 {
        match svc.merge_backup(&backup, &format!("wrong-guess-{i}")) {
            Err(CoreError::WrongPassword { .. }) => {}
            Err(CoreError::RateLimited { .. }) => {
                rate_limited = true;
                break;
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert!(rate_limited, "backup password guesses were not throttled");
    // The correct password is refused during the delay, too.
    assert!(matches!(svc.merge_backup(&backup, STRONG_PW), Err(CoreError::RateLimited { .. })));
}
