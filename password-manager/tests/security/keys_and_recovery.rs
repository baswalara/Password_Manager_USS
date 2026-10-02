//! Key management: SR-001, SR-003, recovery keys and key rotation.

use std::fs;

use aegis_core::CoreError;
use aegis_ipc::dto::BiometricDto;
use aegis_tests::*;
use aegis_vault::format::ParsedVault;
use aegis_vault::VaultStore;

fn bio() -> BiometricDto {
    BiometricDto { available: false, reason: String::new() }
}

/// SR-003: every vault gets a unique random salt, vault id and DEK.
#[test]
fn salts_and_keys_are_unique_per_vault() {
    let mut salts = std::collections::HashSet::new();
    let mut ids = std::collections::HashSet::new();
    for _ in 0..4 {
        let dir = tempfile::tempdir().unwrap();
        let svc = service(dir.path());
        create(&svc);
        let bytes = fs::read(VaultStore::open(dir.path()).unwrap().vault_path()).unwrap();
        let p = ParsedVault::parse(&bytes).unwrap();
        assert!(salts.insert(p.slots.salt));
        assert!(ids.insert(p.vault_id));
    }
}

/// Master-password policy is enforced by the core, not just the UI.
#[test]
fn weak_or_mismatched_master_passwords_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    assert!(matches!(svc.create_vault("password1234", "password1234"), Err(CoreError::Policy(_))));
    assert!(matches!(svc.create_vault("short", "short"), Err(CoreError::Policy(_))));
    assert!(matches!(svc.create_vault(STRONG_PW, STRONG_PW_2), Err(CoreError::Policy(_))));
    assert!(!VaultStore::open(dir.path()).unwrap().vault_exists());
    create(&svc);
    assert!(matches!(svc.create_vault(STRONG_PW, STRONG_PW), Err(CoreError::VaultExists)));
}

/// Changing the master password rotates the DEK: the old password cannot
/// open the new vault, the old DEK cannot decrypt it, and the previous
/// generation copy no longer opens with the old password.
#[test]
fn password_change_rotates_the_vault_key() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("Before", "u", "before-change", "")).unwrap();
    let store = VaultStore::open(dir.path()).unwrap();
    let old_file = fs::read(store.vault_path()).unwrap();
    let old_dek = ParsedVault::parse(&old_file).unwrap().unlock_with_password(STRONG_PW.as_bytes()).unwrap();

    assert!(matches!(
        svc.change_master_password("not-the-current-password", STRONG_PW_2, STRONG_PW_2),
        Err(CoreError::WrongPassword { .. })
    ));
    svc.change_master_password(STRONG_PW, STRONG_PW_2, STRONG_PW_2).unwrap();
    svc.add(input("After", "u", "after-change", "")).unwrap();
    svc.lock();

    let new_file = fs::read(store.vault_path()).unwrap();
    let new = ParsedVault::parse(&new_file).unwrap();
    assert!(new.unlock_with_password(STRONG_PW.as_bytes()).is_err());
    assert!(new.decrypt(&old_dek).is_err(), "old DEK still decrypts the vault");
    let prev = ParsedVault::parse(&fs::read(store.prev_path()).unwrap()).unwrap();
    assert!(
        prev.unlock_with_password(STRONG_PW.as_bytes()).is_err(),
        "previous generation still opens with the old password"
    );

    assert!(svc.unlock(STRONG_PW).is_err());
    svc.unlock(STRONG_PW_2).unwrap();
    assert_eq!(svc.list().unwrap().len(), 2);
}

/// Forgot-password flow: the recovery key opens the vault once, sets a new
/// password, and is itself replaced (it was exposed by being typed in).
#[test]
fn recovery_key_flow_rotates_keys() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let rk = create(&svc);
    svc.add(input("Keep me", "u", "pw", "")).unwrap();
    svc.lock();

    // Weak new password is refused before the recovery key is even tried.
    assert!(matches!(svc.recover(&rk, "weak", "weak"), Err(CoreError::Policy(_))));
    let new_rk = svc.recover(&rk.to_lowercase(), STRONG_PW_2, STRONG_PW_2).unwrap();
    assert_ne!(new_rk.recovery_key.expose(), rk);
    assert_eq!(svc.list().unwrap()[0].title, "Keep me");
    svc.lock();

    assert!(svc.unlock(STRONG_PW).is_err());
    assert!(matches!(svc.recover(&rk, STRONG_PW, STRONG_PW), Err(CoreError::WrongPassword { .. })));
    // wait out nothing: only 2 failures so far
    svc.unlock(STRONG_PW_2).unwrap();
}

/// Typos in a recovery key are caught by its checksum and do not use up an attempt.
#[test]
fn recovery_key_typos_do_not_consume_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let rk = create(&svc);
    svc.lock();
    let mut chars: Vec<char> = rk.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    let typo: String = chars.into_iter().collect();
    assert!(matches!(svc.recover(&typo, STRONG_PW_2, STRONG_PW_2), Err(CoreError::RecoveryKey(_))));
    assert_eq!(svc.status(bio(), false).failed_attempts, 0);
}

/// Regenerating the recovery key invalidates the old one.
#[test]
fn regenerated_recovery_key_replaces_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let old = create(&svc);
    let new = svc.regenerate_recovery_key(STRONG_PW).unwrap();
    svc.lock();
    assert!(matches!(svc.recover(&old, STRONG_PW_2, STRONG_PW_2), Err(CoreError::WrongPassword { .. })));
    svc.recover(new.recovery_key.expose(), STRONG_PW_2, STRONG_PW_2).unwrap();
}

/// Unicode normalisation: the same password typed in composed or decomposed
/// form unlocks the vault.
#[test]
fn unicode_equivalent_passwords_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let composed = "caf\u{e9}-orbit-velvet-harbor-quietly";
    let decomposed = "cafe\u{301}-orbit-velvet-harbor-quietly";
    svc.create_vault(composed, composed).unwrap();
    svc.lock();
    svc.unlock(decomposed).unwrap();
}
