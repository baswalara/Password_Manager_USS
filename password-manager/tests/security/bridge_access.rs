//! T7/T8 – browser extension abuse (SR-010, SR-011).

use aegis_core::CoreError;
use aegis_ipc::bridge::CopyField;
use aegis_ipc::origin::Origin;
use aegis_tests::*;

fn enable_bridge(svc: &aegis_core::VaultService) {
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = true;
    svc.update_settings(&s).unwrap();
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
    assert_eq!(svc.bridge_secret(&o, &paypal, CopyField::Password).unwrap().expose(), "pp-pass");

    // An approved site cannot pull another site's credential by id.
    assert!(matches!(svc.bridge_secret(&o, &github, CopyField::Password), Err(CoreError::NotFound)));
    assert!(matches!(svc.bridge_credential_title(&o, &github), Err(CoreError::NotFound)));
    // No TOTP configured -> nothing to copy.
    assert!(svc.bridge_secret(&o, &paypal, CopyField::Totp).is_err());

    // Locking revokes everything, including approvals.
    svc.lock();
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::Locked)));
    svc.unlock(STRONG_PW).unwrap();
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::NotApproved)));

    // Disabling the bridge revokes access immediately.
    svc.bridge_approve(&o).unwrap();
    let mut s = svc.settings().unwrap();
    s.extension_bridge_enabled = false;
    svc.update_settings(&s).unwrap();
    assert!(matches!(svc.bridge_secret(&o, &paypal, CopyField::Password), Err(CoreError::BridgeDisabled)));
}
