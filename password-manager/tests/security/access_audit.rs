//! T4/T10 – misuse of an unlocked vault is visible afterwards (SR-028).
//! Copies and reveals are logged by login name and field, never by value.

use aegis_ipc::bridge::CopyField;
use aegis_ipc::dto::SecretField;
use aegis_ipc::origin::Origin;
use aegis_tests::*;

const PASSWORD: &str = "Audit-Secret-Value-91!";

fn access_events(svc: &aegis_core::VaultService) -> Vec<(String, String)> {
    svc.events()
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "secret_copied" || e.kind == "secret_revealed")
        .map(|e| (e.kind, e.detail))
        .collect()
}

#[test]
fn copies_and_reveals_are_logged_without_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let id = svc.add(input("GitHub", "octocat", PASSWORD, "https://github.com")).unwrap();

    assert_eq!(svc.secret_for_copy(&id, SecretField::Password).unwrap().expose(), PASSWORD);
    svc.reveal(&id, SecretField::Password).unwrap();

    let events = access_events(&svc);
    assert!(events.contains(&("secret_copied".into(), "GitHub · password".into())), "{events:?}");
    assert!(events.contains(&("secret_revealed".into(), "GitHub · password".into())), "{events:?}");
    let all = format!("{:?}", svc.events().unwrap());
    assert!(!all.contains(PASSWORD), "a secret leaked into the activity log");
}

#[test]
fn repeated_access_is_merged_and_live_2fa_codes_are_not_logged() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let mut i = input("GitHub", "octocat", PASSWORD, "https://github.com");
    i.totp = Some(aegis_crypto::SecretString::from("JBSWY3DPEHPK3PXP"));
    let id = svc.add(i).unwrap();
    for _ in 0..5 {
        svc.secret_for_copy(&id, SecretField::Password).unwrap();
        svc.reveal(&id, SecretField::Totp).unwrap(); // the detail pane refreshes this constantly
    }
    let events = access_events(&svc);
    assert_eq!(events, vec![("secret_copied".into(), "GitHub · password".into())]);
}

#[test]
fn browser_extension_copies_record_the_site() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = true;
    svc.update_settings(&s, Some(STRONG_PW)).unwrap();
    let id = svc.add(input("GitHub", "octocat", PASSWORD, "https://github.com")).unwrap();
    let origin = Origin::parse("https://github.com").unwrap();
    svc.bridge_approve(&origin).unwrap();
    svc.bridge_approve_secret(&origin, &id).unwrap();
    svc.bridge_secret(&origin, &id, CopyField::Password).unwrap();
    let events = access_events(&svc);
    assert!(
        events.contains(&("secret_copied".into(), "GitHub · password · browser extension (https://github.com)".into())),
        "{events:?}"
    );
}

/// BUG-030 regression: someone at an unlocked vault cannot erase the record
/// of a reveal by flooding the 200-entry log with cheap events.
#[test]
fn audit_log_cannot_be_flushed_with_routine_events() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let id = svc.add(input("Bank", "me", PASSWORD, "https://bank.example")).unwrap();
    svc.reveal(&id, SecretField::Password).unwrap();
    // 250 setting changes (stricter and back again, never needing a password
    // for the stricter step) plus lock/unlock cycles.
    for i in 0..250 {
        let mut s = svc.settings().unwrap();
        s.clipboard_clear_secs = if i % 2 == 0 { 10 } else { 20 };
        svc.update_settings(&s, None).unwrap();
    }
    // More plain unlocks than the log holds: the oldest entries must give way,
    // but routine ones first.
    for _ in 0..(aegis_vault::model::MAX_EVENTS + 10) {
        svc.lock();
        svc.unlock(STRONG_PW).unwrap();
    }
    let events = svc.events().unwrap();
    assert!(events.len() <= aegis_vault::model::MAX_EVENTS);
    assert!(
        access_events(&svc).contains(&("secret_revealed".into(), "Bank · password".into())),
        "the reveal was flushed out of the audit log"
    );
    assert!(events.iter().any(|e| e.kind == "vault_created"));
    // Rapid settings changes are merged instead of piling up.
    assert!(events.iter().filter(|e| e.kind == "settings_changed").count() <= 2);
}

#[test]
fn access_log_survives_lock_and_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let id = svc.add(input("GitHub", "octocat", PASSWORD, "https://github.com")).unwrap();
    svc.secret_for_copy(&id, SecretField::Username).unwrap();
    svc.lock();
    svc.unlock(STRONG_PW).unwrap();
    assert!(access_events(&svc).contains(&("secret_copied".into(), "GitHub · username".into())));
}
