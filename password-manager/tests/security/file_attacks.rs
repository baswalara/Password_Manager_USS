//! T1/T2/T3/T5/T9/T13 – attacks on the vault file at rest.

use std::fs;

use aegis_core::CoreError;
use aegis_crypto::kdf::KdfParams;
use aegis_crypto::SecretString;
use aegis_ipc::dto::{CredentialInput, VaultState};
use aegis_tests::*;
use aegis_vault::format::ParsedVault;
use aegis_vault::storage::FailPoint;
use aegis_vault::VaultStore;

fn bio() -> aegis_ipc::dto::BiometricDto {
    aegis_ipc::dto::BiometricDto { available: false, reason: String::new() }
}

/// SR-001/SR-004 (T1): a stolen vault, its previous generation and the
/// throttle file contain none of the user's secrets or metadata.
#[test]
fn stolen_files_reveal_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let recovery = create(&svc);
    svc.add(CredentialInput {
        title: "ZebraBankTitle".into(),
        username: "zebra.user@example.org".into(),
        password: Some(SecretString::from("Pw-Unique-7731-Q")),
        url: "https://zebra-bank.example.org/login".into(),
        notes: Some(SecretString::from("NoteSecret-4488")),
        tags: vec!["TagFinance".into()],
        totp: Some(SecretString::from("JBSWY3DPEHPK3PXP")),
        favorite: true,
    })
    .unwrap();
    svc.lock();

    let needles = [
        "ZebraBankTitle",
        "zebra.user",
        "Pw-Unique-7731-Q",
        "zebra-bank",
        "NoteSecret-4488",
        "TagFinance",
        "JBSWY3DPEHPK3PXP",
        STRONG_PW,
        recovery.as_str(),
    ];
    for entry in fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes).to_lowercase();
        for n in needles {
            assert!(
                !text.contains(&n.to_lowercase()),
                "{n:?} found in {}",
                path.file_name().unwrap().to_string_lossy()
            );
        }
    }
}

/// SR-005 (T3): flipping any single byte of the vault is detected. Header
/// changes fail parsing or key-slot authentication; payload changes fail
/// AEAD authentication. Nothing ever decrypts to modified data.
#[test]
fn every_single_byte_modification_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("Site", "user", "secret-password-1", "https://site.example")).unwrap();
    svc.lock();
    let original = fs::read(VaultStore::open(dir.path()).unwrap().vault_path()).unwrap();
    let parsed = ParsedVault::parse(&original).unwrap();
    let dek = parsed.unlock_with_password(STRONG_PW.as_bytes()).unwrap();
    let hend = header_end(&original);

    let mut accepted = 0;
    for i in 0..original.len() {
        let mut m = original.clone();
        m[i] ^= 1 << (i % 8);
        let Ok(p) = ParsedVault::parse(&m) else { continue };
        let key = if m[..hend] == original[..hend] {
            // Header untouched: the slot is identical, reuse the real DEK.
            Some(aegis_crypto::SecretKey::from_slice(dek.expose()).unwrap())
        } else {
            p.unlock_with_password(STRONG_PW.as_bytes()).ok()
        };
        if let Some(k) = key {
            if p.decrypt(&k).is_ok() {
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 0, "a modified vault was accepted");
}

/// SR-005 via the service: payload tampering is reported as tampering and is
/// not counted as a wrong password.
#[test]
fn service_reports_tampering_without_counting_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    let mut bytes = fs::read(store.vault_path()).unwrap();
    let last = bytes.len() - 20;
    bytes[last] ^= 0x01;
    fs::write(store.vault_path(), &bytes).unwrap();
    assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::Tampered)));
    assert_eq!(svc.status(bio(), false).failed_attempts, 0);
}

/// SR-002/SR-014 (T3/T5): weakening the KDF parameters below the floor or
/// inflating them to exhaust memory is rejected before any key derivation.
#[test]
fn kdf_parameter_downgrade_and_dos_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    let original = fs::read(store.vault_path()).unwrap();

    for (field, value) in [
        ("m_cost_kib", 8u64),
        ("m_cost_kib", 4_294_967_295),
        ("t_cost", 1),
        ("t_cost", 4_000_000_000),
        ("p_cost", 0),
        ("p_cost", 255),
    ] {
        let tampered = rewrite_header(&original, |h| h["kdf"][field] = value.into());
        fs::write(store.vault_path(), &tampered).unwrap();
        let start = std::time::Instant::now();
        let r = svc.unlock(STRONG_PW);
        assert!(matches!(r, Err(CoreError::Damaged)), "{field}={value}: {r:?}");
        assert!(start.elapsed().as_millis() < 1000, "parameters were not rejected up front");
    }
}

/// SR-002 (T3): even *valid-looking* but different KDF parameters cannot be
/// substituted: the password slot is bound to its exact parameters.
#[test]
fn in_range_parameter_substitution_fails_authentication() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service_with(dir.path(), KdfParams { m_cost_kib: 24 * 1024, t_cost: 2, p_cost: 1 });
    create(&svc);
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    let original = fs::read(store.vault_path()).unwrap();
    let tampered = rewrite_header(&original, |h| h["kdf"]["m_cost_kib"] = (19 * 1024).into());
    fs::write(store.vault_path(), &tampered).unwrap();
    assert!(matches!(svc.unlock(STRONG_PW), Err(CoreError::WrongPassword { .. })));
}

/// T3: key slots cannot be transplanted between vaults (AAD binds the vault id),
/// even when both vaults use the same password.
#[test]
fn key_slots_cannot_be_moved_between_vaults() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let sa = service(a.path());
    let sb = service(b.path());
    create(&sa);
    create(&sb);
    sa.lock();
    sb.lock();
    let pa = VaultStore::open(a.path()).unwrap().vault_path();
    let pb = VaultStore::open(b.path()).unwrap().vault_path();
    let va = fs::read(&pa).unwrap();
    let vb = fs::read(&pb).unwrap();
    let hb: serde_json::Value = serde_json::from_slice(&vb[14..header_end(&vb)]).unwrap();
    let franken = rewrite_header(&va, |h| {
        h["kdf"] = hb["kdf"].clone();
        h["password_slot"] = hb["password_slot"].clone();
    });
    fs::write(&pa, &franken).unwrap();
    assert!(sa.unlock(STRONG_PW).is_err());
}

/// SR-014 (T5): truncated, extended, empty and foreign files are rejected cleanly.
#[test]
fn malformed_files_are_rejected_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    let original = fs::read(store.vault_path()).unwrap();
    let mut cases: Vec<Vec<u8>> = (0..original.len()).step_by(61).map(|n| original[..n].to_vec()).collect();
    let mut extended = original.clone();
    extended.extend_from_slice(b"trailing garbage");
    cases.push(extended);
    cases.push(b"PK\x03\x04 this is a zip file".to_vec());
    cases.push(vec![0u8; 100_000]);
    for c in cases {
        fs::write(store.vault_path(), &c).unwrap();
        assert!(svc.unlock(STRONG_PW).is_err());
        assert_eq!(svc.status(bio(), false).state, VaultState::Damaged);
    }
}

/// SR-009 (T9): a crash/failure in the middle of a save never damages the vault.
#[test]
fn interrupted_save_keeps_the_last_good_vault() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("Before", "u", "p1", "")).unwrap();
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    let good = fs::read(store.vault_path()).unwrap();

    for fp in [FailPoint::AfterTempWrite, FailPoint::BeforeRename] {
        assert!(store.write_vault_with(b"half-written new vault", fp).is_err());
        assert_eq!(fs::read(store.vault_path()).unwrap(), good);
    }
    // Simulated hard crash: a stale temp file is left behind and cleaned on start.
    fs::write(dir.path().join(".aegis-vault.enc.deadbeef0123.tmp"), b"partial").unwrap();
    let svc = service(dir.path());
    assert!(!fs::read_dir(dir.path()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
    svc.unlock(STRONG_PW).unwrap();
    assert_eq!(svc.list().unwrap()[0].title, "Before");
}

/// Availability: a damaged vault can be rolled back to the previous generation.
#[test]
fn damaged_vault_can_be_restored_from_previous_generation() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("Kept", "u", "p1", "")).unwrap();
    svc.add(input("Kept2", "u", "p2", "")).unwrap();
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    fs::write(store.vault_path(), b"corrupted").unwrap();
    let st = svc.status(bio(), false);
    assert_eq!(st.state, VaultState::Damaged);
    assert!(st.has_previous_version);
    svc.restore_previous_version().unwrap();
    svc.unlock(STRONG_PW).unwrap();
    assert!(!svc.list().unwrap().is_empty());
}

/// BUG-025 regression: "restore previous version" is refused while the
/// current vault is healthy – otherwise anyone at the lock screen could roll
/// back the last save (e.g. bring back a removed device-unlock slot or a
/// deleted login) without a password.
#[test]
fn previous_version_cannot_replace_a_healthy_vault() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let doomed = svc.add(input("Leaked", "u", "old-password", "")).unwrap();
    svc.delete(&doomed).unwrap();
    svc.lock();
    let store = VaultStore::open(dir.path()).unwrap();
    let before = fs::read(store.vault_path()).unwrap();
    assert!(matches!(svc.restore_previous_version(), Err(CoreError::VaultExists)));
    assert_eq!(fs::read(store.vault_path()).unwrap(), before, "the healthy vault was replaced");
    svc.unlock(STRONG_PW).unwrap();
    assert!(svc.list().unwrap().is_empty(), "the deleted login came back");
}

/// BUG-036 regression: two quarantines in the same second keep both files.
#[test]
fn quarantined_files_never_overwrite_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let store = VaultStore::open(dir.path()).unwrap();
    for content in [&b"damaged one"[..], &b"damaged two"[..]] {
        fs::write(store.vault_path(), content).unwrap();
        svc.quarantine_damaged_vault().unwrap();
    }
    let kept: Vec<Vec<u8>> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_name().to_string_lossy().starts_with("vault.damaged-"))
        .map(|e| fs::read(e.path()).unwrap())
        .collect();
    assert_eq!(kept.len(), 2, "a quarantined file was overwritten");
}

/// BUG-032 regression: deleting the witness outside the vault folder (to hide
/// a whole-folder rollback) is itself reported.
#[test]
fn a_deleted_rollback_witness_is_reported() {
    let base = tempfile::tempdir().unwrap();
    let vault_dir = base.path().join("vault");
    let witness = base.path().join("config").join("rollback-witness.json");
    fs::create_dir_all(&vault_dir).unwrap();
    {
        let svc = service(&vault_dir);
        svc.set_generation_witness(&witness);
        create(&svc);
        svc.lock();
        // A normal unlock reports nothing.
        assert!(!svc.unlock(STRONG_PW).unwrap().rollback_detected);
        svc.lock();
    }
    fs::remove_file(&witness).unwrap();
    let svc = service(&vault_dir);
    svc.set_generation_witness(&witness);
    assert!(svc.unlock(STRONG_PW).unwrap().rollback_detected, "a deleted witness went unnoticed");
    let events = svc.events().unwrap();
    assert!(events.iter().any(|e| e.kind == "rollback_detected" && e.detail.contains("outside the vault folder")));
    // Reported once; the witness is rebuilt.
    svc.lock();
    assert!(!svc.unlock(STRONG_PW).unwrap().rollback_detected);
}

/// Damaged vaults are moved aside, never deleted; healthy vaults cannot be.
#[test]
fn quarantine_only_moves_damaged_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    assert!(matches!(svc.quarantine_damaged_vault(), Err(CoreError::VaultExists)));
    let store = VaultStore::open(dir.path()).unwrap();
    fs::write(store.vault_path(), b"corrupted").unwrap();
    svc.quarantine_damaged_vault().unwrap();
    assert_eq!(svc.status(bio(), false).state, VaultState::NoVault);
    let names: Vec<String> =
        fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().any(|n| n.starts_with("vault.damaged-")));
}

/// Rollback: replacing the vault with an older copy is detected and reported.
#[test]
fn rollback_to_an_older_vault_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let store = VaultStore::open(dir.path()).unwrap();
    let old = fs::read(store.vault_path()).unwrap();
    svc.add(input("New", "u", "p", "")).unwrap();
    svc.lock();
    fs::write(store.vault_path(), &old).unwrap();
    let r = svc.unlock(STRONG_PW).unwrap();
    assert!(r.rollback_detected);
}

/// SR-027/T3: restoring an old copy of the *whole vault folder* (vault file,
/// previous generation and unlock-guard state together) is still detected,
/// thanks to the generation witness kept outside that folder.
#[test]
fn whole_folder_rollback_is_detected_by_the_witness() {
    let base = tempfile::tempdir().unwrap();
    let vault_dir = base.path().join("vault");
    let witness = base.path().join("config").join("rollback-witness.json");
    fs::create_dir_all(&vault_dir).unwrap();

    let snapshot = base.path().join("old-copy");
    {
        let svc = service(&vault_dir);
        svc.set_generation_witness(&witness);
        create(&svc);
        svc.add(input("One", "u", "p1", "")).unwrap();
        svc.lock();
        copy_dir(&vault_dir, &snapshot); // attacker / old backup / sync conflict
        svc.unlock(STRONG_PW).unwrap();
        svc.add(input("Two", "u", "p2", "")).unwrap();
        svc.lock();
    }
    fs::remove_dir_all(&vault_dir).unwrap();
    copy_dir(&snapshot, &vault_dir);

    // Without a witness the guard (rolled back with the folder) cannot tell.
    let blind = service(&vault_dir);
    assert!(!blind.unlock(STRONG_PW).unwrap().rollback_detected);
    blind.lock();
    drop(blind);
    fs::remove_dir_all(&vault_dir).unwrap();
    copy_dir(&snapshot, &vault_dir);

    let svc = service(&vault_dir);
    svc.set_generation_witness(&witness);
    assert!(svc.unlock(STRONG_PW).unwrap().rollback_detected, "whole-folder rollback went unnoticed");
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() && entry.file_name() != "instance.lock" {
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// SR-005/T2: backups are encrypted, tamper-evident and restorable.
#[test]
fn backups_are_encrypted_and_tamper_evident() {
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("BackupSite", "bk-user", "bk-pass-123", "https://b.example")).unwrap();
    let dest = out.path().join("my.aegisbackup");
    svc.export_backup(&dest).unwrap();
    let bytes = fs::read(&dest).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("BackupSite"));

    // Exporting into the vault's own folder is refused.
    assert!(matches!(svc.export_backup(&dir.path().join("x.aegisbackup")), Err(CoreError::BackupDestination)));

    // Tampered backup is rejected.
    let mut t = bytes.clone();
    let n = t.len() - 5;
    t[n] ^= 0x80;
    let tampered = out.path().join("tampered.aegisbackup");
    fs::write(&tampered, &t).unwrap();
    assert!(matches!(svc.merge_backup(&tampered, STRONG_PW), Err(CoreError::Tampered)));

    // Wrong backup password.
    assert!(matches!(svc.merge_backup(&dest, STRONG_PW_2), Err(CoreError::WrongPassword { .. })));

    // Restore onto a fresh machine.
    let fresh = tempfile::tempdir().unwrap();
    let svc2 = service(fresh.path());
    assert!(matches!(svc2.restore_backup_as_vault(&dest, "wrong-password-here"), Err(CoreError::WrongPassword { .. })));
    svc2.restore_backup_as_vault(&dest, STRONG_PW).unwrap();
    assert_eq!(svc2.list().unwrap()[0].title, "BackupSite");
    // A healthy existing vault is never overwritten by a restore.
    svc2.lock();
    assert!(matches!(svc2.restore_backup_as_vault(&dest, STRONG_PW), Err(CoreError::VaultExists)));
}

/// T13: no plaintext temp files are left in the data directory.
#[test]
fn no_temp_files_remain_after_operations() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    for i in 0..5 {
        svc.add(input(&format!("S{i}"), "u", "p", "")).unwrap();
    }
    let names: Vec<String> =
        fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    for n in &names {
        assert!(["vault.enc", "vault.prev.enc", "unlock-guard.json"].contains(&n.as_str()), "unexpected file {n}");
    }
}
