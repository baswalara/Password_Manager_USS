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
    svc.update_settings(&s).unwrap();
    let id = svc.add(input("GitHub", "octocat", PASSWORD, "https://github.com")).unwrap();
    let origin = Origin::parse("https://github.com").unwrap();
    svc.bridge_approve(&origin).unwrap();
    svc.bridge_secret(&origin, &id, CopyField::Password).unwrap();
    let events = access_events(&svc);
    assert!(
        events.contains(&("secret_copied".into(), "GitHub · password · browser extension (https://github.com)".into())),
        "{events:?}"
    );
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
