//! T7/T8 – browser extension abuse (SR-010, SR-011).

use aegis_core::CoreError;
use aegis_ipc::bridge::CopyField;
use aegis_ipc::origin::Origin;
use aegis_tests::*;

fn enable_bridge(svc: &aegis_core::VaultService) {
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = true;
    svc.update_settings(&s, Some(STRONG_PW)).unwrap();
}

#[test]
fn bridge_is_disabled_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let o = Origin::parse("https://github.com").unwrap();
    assert!(matches!(svc.bridge_matches(&o), Err(CoreError::BridgeDisabled)));
    assert!(matches!(svc.bridge_approve(&o), Err(CoreError::BridgeDisabled)));
}

#[test]
fn only_exact_origin_matches_are_listed() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    enable_bridge(&svc);
    svc.add(input("PayPal", "me", "pp-pass", "https://paypal.com/signin")).unwrap();
    svc.add(input("GitHub", "me", "gh-pass", "https://github.com")).unwrap();
    for page in [
        "https://paypal.com.evil.example",
        "https://evil.example/paypal.com",
        "https://p\u{0430}ypal.com",
        "https://www.paypal.com",
    ] {
        let o = Origin::parse(page).unwrap();
        assert!(svc.bridge_matches(&o).unwrap().is_empty(), "{page}");
    }
    let o = Origin::parse("https://paypal.com/").unwrap();
    let m = svc.bridge_matches(&o).unwrap();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].title, "PayPal");
}

#[test]
fn secrets_require_approval_matching_origin_and_unlocked_vault() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    enable_bridge(&svc);
    let paypal = svc.add(input("PayPal", "me", "pp-pass", "https://paypal.com")).unwrap();
    let github = svc.add(input("GitHub", "me", "gh-pass", "https://github.com")).unwrap();
    let o = Origin::parse("https://paypal.com").unwrap();

    // Not approved yet.
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::NotApproved)));
    svc.bridge_approve(&o).unwrap();
    svc.bridge_approve_secret(&o, &paypal).unwrap();
    assert_eq!(svc.bridge_secret(&o, &paypal, CopyField::Password).unwrap().expose(), "pp-pass");
    // A per-login approval cannot be obtained for another site's login.
    assert!(matches!(svc.bridge_approve_secret(&o, &github), Err(CoreError::NotFound)));

    // An approved site cannot pull another site's credential by id (refused
    // before the lookup, so the answer does not reveal whether the id exists).
    assert!(matches!(svc.bridge_secret(&o, &github, CopyField::Password), Err(CoreError::NotApproved)));
    assert!(matches!(svc.bridge_secret(&o, &github, CopyField::Username), Err(CoreError::NotFound)));
    assert!(matches!(svc.bridge_credential_title(&o, &github), Err(CoreError::NotFound)));
    // No TOTP configured -> nothing to copy.
    assert!(svc.bridge_secret(&o, &paypal, CopyField::Totp).is_err());

    // Locking revokes everything, including approvals.
    svc.lock();
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::Locked)));
    svc.unlock(STRONG_PW).unwrap();
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::NotApproved)));

    // Disabling the bridge revokes access immediately (no password needed to
    // make things stricter).
    svc.bridge_approve(&o).unwrap();
    svc.bridge_approve_secret(&o, &paypal).unwrap();
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = false;
    svc.update_settings(&s, None).unwrap();
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::BridgeDisabled)));
}

/// BUG-026 regression: approving a site to *list* its logins must not let
/// the bridge copy passwords or 2FA codes; each login needs its own approval.
#[test]
fn listing_approval_does_not_release_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    enable_bridge(&svc);
    let work = svc.add(input("Work", "alice", "work-pass", "https://mail.example")).unwrap();
    let home = svc.add(input("Home", "bob", "home-pass", "https://mail.example")).unwrap();
    let o = Origin::parse("https://mail.example").unwrap();

    svc.bridge_approve(&o).unwrap();
    assert_eq!(svc.bridge_matches(&o).unwrap().len(), 2);
    // Username: covered by the site approval.
    assert_eq!(svc.bridge_secret(&o, &work, CopyField::Username).unwrap().expose(), "alice");
    // Password / 2FA: not without a per-login approval.
    assert!(matches!(svc.bridge_secret(&o, &work, CopyField::Password), Err(CoreError::NotApproved)));
    assert!(matches!(svc.bridge_secret(&o, &work, CopyField::Totp), Err(CoreError::NotApproved)));

    assert!(!svc.bridge_secret_is_approved(&o, &work).unwrap());
    svc.bridge_approve_secret(&o, &work).unwrap();
    assert!(svc.bridge_secret_is_approved(&o, &work).unwrap());
    assert_eq!(svc.bridge_secret(&o, &work, CopyField::Password).unwrap().expose(), "work-pass");
    // …and only for that login.
    assert!(matches!(svc.bridge_secret(&o, &home, CopyField::Password), Err(CoreError::NotApproved)));

    // The audit log names the login that was approved.
    let events = svc.events().unwrap();
    assert!(events.iter().any(|e| e.kind == "extension_access_approved" && e.detail == "https://mail.example · Work"));

    // Locking revokes per-login approvals as well.
    svc.lock();
    svc.unlock(STRONG_PW).unwrap();
    assert!(!svc.bridge_secret_is_approved(&o, &work).unwrap());
}
