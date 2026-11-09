//! SR-013 – device (biometric / security-key) unlock: hardware-released key,
//! master password still required regularly, revoked on password change.

use aegis_biometric::{BiometricProvider, SimulatedProvider, UnavailableProvider};
use aegis_core::CoreError;
use aegis_tests::*;

const BOOT: i64 = 1_790_000_000;

fn vault_with_device(dir: &std::path::Path, provider: &SimulatedProvider) -> (aegis_core::VaultService, String) {
    let svc = service(dir);
    svc.set_boot_epoch(BOOT);
    create(&svc);
    let slot = svc.add_device_unlock(provider, "Test key", STRONG_PW).unwrap();
    (svc, slot.id)
}

#[test]
fn device_unlock_works_and_is_logged_by_label() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    svc.add(input("GitHub", "octocat", "gh-pass", "https://github.com")).unwrap();
    svc.lock();
    let info = svc.device_unlock_info(&p);
    assert_eq!(info.slots.len(), 1);
    assert!(info.password_required_reason.is_none());
    svc.unlock_with_device(&p, &slot).unwrap();
    assert!(svc.is_unlocked());
    assert_eq!(svc.list().unwrap().len(), 1);
    let events = svc.events().unwrap();
    assert!(events.iter().any(|e| e.kind == "device_unlock_added" && e.detail == "Test key"));
    assert!(events.iter().any(|e| e.kind == "unlocked_with_device" && e.detail == "Test key"));
}

#[test]
fn setting_up_needs_the_current_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let p = SimulatedProvider::new();
    assert!(matches!(svc.add_device_unlock(&p, "Key", "not-the-password"), Err(CoreError::WrongPassword { .. })));
    assert!(svc.device_unlock_info(&p).slots.is_empty());
    assert!(matches!(
        svc.add_device_unlock(&UnavailableProvider::new("not on this computer"), "Key", STRONG_PW),
        Err(CoreError::BiometricUnavailable)
    ));
}

#[test]
fn master_password_is_required_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    svc.lock();
    drop(svc);
    let svc = service(dir.path());
    svc.set_boot_epoch(BOOT + 3600); // the computer was rebooted
    assert!(matches!(svc.unlock_with_device(&p, &slot), Err(CoreError::DeviceUnlockDenied(_))));
    assert!(svc.device_unlock_info(&p).password_required_reason.unwrap().contains("restarts"));
    svc.unlock(STRONG_PW).unwrap();
    svc.lock();
    svc.unlock_with_device(&p, &slot).unwrap();
}

#[test]
fn three_rejections_require_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    svc.lock();
    for _ in 0..3 {
        p.reject_next();
        assert!(matches!(svc.unlock_with_device(&p, &slot), Err(CoreError::BiometricRejected)));
    }
    assert!(matches!(svc.unlock_with_device(&p, &slot), Err(CoreError::DeviceUnlockDenied(_))));
    svc.unlock(STRONG_PW).unwrap();
    svc.lock();
    svc.unlock_with_device(&p, &slot).unwrap();
}

#[test]
fn another_device_cannot_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    svc.lock();
    // Same slot, but a different machine's hardware: the handle cannot be opened.
    let other = SimulatedProvider::new();
    assert!(matches!(svc.unlock_with_device(&other, &slot), Err(CoreError::BiometricRejected)));
    assert!(!svc.is_unlocked());
}

#[test]
fn changing_the_master_password_revokes_device_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    svc.change_master_password(STRONG_PW, STRONG_PW_2, STRONG_PW_2).unwrap();
    svc.lock();
    assert!(svc.device_unlock_info(&p).slots.is_empty());
    assert!(matches!(svc.unlock_with_device(&p, &slot), Err(CoreError::NotFound)));
}

#[test]
fn slots_can_be_removed_and_are_limited() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    for i in 0..3 {
        svc.add_device_unlock(&p, &format!("Key {i}"), STRONG_PW).unwrap();
    }
    assert!(matches!(svc.add_device_unlock(&p, "One too many", STRONG_PW), Err(CoreError::LimitReached)));
    svc.remove_device_unlock(&slot, STRONG_PW).unwrap();
    svc.lock();
    assert_eq!(svc.device_unlock_info(&p).slots.len(), 3);
    assert!(matches!(svc.unlock_with_device(&p, &slot), Err(CoreError::NotFound)));
    let _ = p.kind();
}

/// BUG-031 regression: removing a device unlock needs the master password.
#[test]
fn removing_a_device_needs_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    assert!(matches!(svc.remove_device_unlock(&slot, "not-the-password"), Err(CoreError::WrongPassword { .. })));
    assert_eq!(svc.device_unlock_info(&p).slots.len(), 1);
    svc.remove_device_unlock(&slot, STRONG_PW).unwrap();
    assert!(svc.device_unlock_info(&p).slots.is_empty());
}

/// BUG-028 regression: the "master password after restart / 72 h" rules are
/// re-checked against the record inside the encrypted vault, so editing the
/// (unauthenticated) unlock-guard file does not bypass them.
#[test]
fn editing_the_guard_file_does_not_bypass_device_unlock_rules() {
    let dir = tempfile::tempdir().unwrap();
    let p = SimulatedProvider::new();
    let (svc, slot) = vault_with_device(dir.path(), &p);
    svc.lock();
    drop(svc);

    let rebooted = BOOT + 3600;
    let now = aegis_vault::now_unix();
    let guard_path = aegis_vault::VaultStore::open(dir.path()).unwrap().guard_path();
    let forge = |boot: i64, at: i64| {
        let mut g: serde_json::Value = serde_json::from_slice(&std::fs::read(&guard_path).unwrap()).unwrap();
        g["last_password_boot_epoch"] = boot.into();
        g["last_password_unlock_at"] = at.into();
        g["device_failures"] = 0.into();
        std::fs::write(&guard_path, serde_json::to_vec(&g).unwrap()).unwrap();
    };

    // After a reboot: pretend the last password unlock happened in this boot.
    forge(rebooted, now);
    let svc = service(dir.path());
    svc.set_boot_epoch(rebooted);
    assert!(svc.device_unlock_info(&p).password_required_reason.is_none(), "the forged guard passes the pre-check");
    assert!(matches!(
        svc.unlock_with_device(&p, &slot),
        Err(CoreError::DeviceUnlockDenied(aegis_auth::DeviceUnlockDenied::PasswordRequiredAfterRestart))
    ));
    assert!(!svc.is_unlocked());

    // A real master-password unlock in this boot makes device unlock work again.
    svc.unlock(STRONG_PW).unwrap();
    svc.lock();
    svc.unlock_with_device(&p, &slot).unwrap();
}
