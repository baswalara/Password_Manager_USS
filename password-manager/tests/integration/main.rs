//! End-to-end user flows through the core service.

use aegis_crypto::SecretString;
use aegis_ipc::dto::{CredentialInput, SecretField, VaultState};
use aegis_password::{PassphrasePolicy, PasswordPolicy};
use aegis_tests::*;

fn bio() -> aegis_ipc::dto::BiometricDto {
    aegis_ipc::dto::BiometricDto { available: false, reason: String::new() }
}

#[test]
fn create_unlock_crud_lock_cycle() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    assert_eq!(svc.status(bio(), false).state, VaultState::NoVault);
    let rk = create(&svc);
    assert_eq!(rk.len(), 44);
    assert_eq!(svc.status(bio(), false).state, VaultState::Unlocked);

    let id = svc
        .add(CredentialInput {
            title: "GitHub".into(),
            username: "octocat".into(),
            password: Some(SecretString::from("first-password")),
            url: "github.com".into(),
            notes: Some(SecretString::from("recovery codes in the safe")),
            tags: vec!["work".into(), "Work".into()],
            totp: Some(SecretString::from("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")),
            favorite: true,
        })
        .unwrap();
    let detail = svc.detail(&id).unwrap();
    assert_eq!(detail.summary.url, "https://github.com/");
    assert_eq!(detail.summary.tags, vec!["work".to_string()]);
    assert!(detail.has_notes);
    assert_eq!(detail.totp.as_ref().unwrap().issuer, "GitHub");

    // Update keeps the password when none is supplied, records history when it changes.
    let mut upd = input("GitHub", "octocat", "unused", "https://github.com");
    upd.password = None;
    upd.notes = None;
    upd.totp = None;
    svc.update(&id, upd).unwrap();
    assert_eq!(svc.reveal(&id, SecretField::Password).unwrap().value.expose(), "first-password");
    assert_eq!(svc.reveal(&id, SecretField::Notes).unwrap().value.expose(), "recovery codes in the safe");
    svc.update(&id, input("GitHub", "octocat", "second-password", "https://github.com")).unwrap();
    assert_eq!(svc.detail(&id).unwrap().password_history_count, 1);

    // `totp: None` on update keeps the existing authenticator key.
    let code = svc.reveal(&id, SecretField::Totp).unwrap();
    assert_eq!(code.value.expose().len(), 6);
    // An explicit empty value removes it.
    let mut remove = input("GitHub", "octocat", "second-password", "https://github.com");
    remove.totp = Some(SecretString::from(""));
    svc.update(&id, remove).unwrap();
    assert!(svc.reveal(&id, SecretField::Totp).is_err());

    svc.lock();
    assert_eq!(svc.status(bio(), false).state, VaultState::Locked);
    svc.unlock(STRONG_PW).unwrap();
    assert_eq!(svc.list().unwrap().len(), 1);
    svc.delete(&id).unwrap();
    assert!(svc.list().unwrap().is_empty());
}

#[test]
fn totp_codes_are_generated() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let mut c = input("Mail", "me", "pw", "");
    c.totp = Some(SecretString::from("JBSWY3DPEHPK3PXP"));
    let id = svc.add(c).unwrap();
    let r = svc.reveal(&id, SecretField::Totp).unwrap();
    assert_eq!(r.value.expose().len(), 6);
    assert!(r.expires_in_secs.unwrap() <= 30);
}

#[test]
fn security_report_finds_weak_and_reused_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("A", "u", "password123", "")).unwrap();
    svc.add(input("B", "u", "password123", "")).unwrap();
    svc.add(input("C", "u", "x7#Kq9!vLm2$Zp8@Wn4&", "")).unwrap();
    let r = svc.security_report().unwrap();
    assert_eq!(r.total, 3);
    assert_eq!(r.weak.len(), 2);
    assert_eq!(r.reused_groups.len(), 1);
    assert_eq!(r.reused_groups[0].len(), 2);
    assert!(r.score < 50);
    let list = svc.list().unwrap();
    assert!(list.iter().filter(|c| c.reused).count() == 2);
}

#[test]
fn generators_work_without_an_unlocked_vault() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let p = svc.generate_password(&PasswordPolicy::default()).unwrap();
    assert_eq!(p.value.expose().chars().count(), 20);
    assert_eq!(p.strength.score, 4);
    let pp = svc.generate_passphrase(&PassphrasePolicy::default()).unwrap();
    assert_eq!(pp.value.expose().split('-').count(), 6);
}

#[test]
fn settings_roundtrip_and_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let mut s = svc.settings().unwrap();
    s.auto_lock_secs = 120;
    s.clipboard_clear_secs = 15;
    // Shorter auto-lock = stricter: no password needed.
    svc.update_settings(&s, None).unwrap();
    svc.lock();
    svc.unlock(STRONG_PW).unwrap();
    assert_eq!(svc.settings().unwrap().auto_lock_secs, 120);
    let kinds: Vec<String> = svc.events().unwrap().into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&"vault_created".to_string()));
    assert!(kinds.contains(&"settings_changed".to_string()));
    assert!(kinds.contains(&"unlocked".to_string()));
}

#[test]
fn backup_merge_skips_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("One", "u1", "p1", "https://one.example")).unwrap();
    let dest = out.path().join("b.aegisbackup");
    svc.export_backup(&dest).unwrap();
    svc.add(input("Two", "u2", "p2", "https://two.example")).unwrap();
    let r = svc.merge_backup(&dest, STRONG_PW).unwrap();
    assert_eq!(r.added, 0);
    assert_eq!(r.skipped_duplicates, 1);
}
