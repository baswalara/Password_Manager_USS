//! T6/T10/T12 – hostile input through the IPC layer and imports; secrets in errors/logs.

use aegis_core::CoreError;
use aegis_crypto::SecretString;
use aegis_ipc::dto::{CredentialInput, SecretField};
use aegis_ipc::ErrorDto;
use aegis_tests::*;

fn base() -> CredentialInput {
    input("Valid", "user", "pw", "https://ok.example")
}

#[test]
fn hostile_credential_fields_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    let cases: Vec<(&str, CredentialInput)> = vec![
        ("empty title", CredentialInput { title: "   ".into(), ..base() }),
        ("huge title", CredentialInput { title: "T".repeat(10_000), ..base() }),
        ("control chars", CredentialInput { title: "a\u{0}b".into(), ..base() }),
        ("bidi override", CredentialInput { username: "user\u{202e}gpj.exe".into(), ..base() }),
        ("zero-width space", CredentialInput { title: "Pay\u{200b}Pal".into(), ..base() }),
        ("javascript url", CredentialInput { url: "javascript:alert(document.cookie)".into(), ..base() }),
        ("file url", CredentialInput { url: "file:///etc/shadow".into(), ..base() }),
        ("creds in url", CredentialInput { url: "https://admin:hunter2@ok.example".into(), ..base() }),
        ("newline in password", CredentialInput { password: Some(SecretString::from("a\nb")), ..base() }),
        ("huge password", CredentialInput { password: Some(SecretString::from("p".repeat(5000))), ..base() }),
        ("bad totp", CredentialInput { totp: Some(SecretString::from("otpauth://hotp/x?secret=AAAA")), ..base() }),
        ("too many tags", CredentialInput { tags: (0..50).map(|i| format!("t{i}")).collect(), ..base() }),
        ("bell in notes", CredentialInput { notes: Some(SecretString::from("x\u{7}")), ..base() }),
        // BUG-033: invisible format characters the first filter missed.
        ("right-to-left mark", CredentialInput { title: "Pay\u{200f}Pal".into(), ..base() }),
        ("left-to-right mark", CredentialInput { username: "admin\u{200e}".into(), ..base() }),
        ("zero-width joiner", CredentialInput { title: "Pay\u{200d}Pal".into(), ..base() }),
        ("soft hyphen", CredentialInput { title: "Pay\u{ad}Pal".into(), ..base() }),
        ("word joiner tag", CredentialInput { tags: vec!["work\u{2060}".into()], ..base() }),
        (
            "rlm in totp issuer",
            CredentialInput {
                totp: Some(SecretString::from(
                    "otpauth://totp/Bank%E2%80%8F:me?secret=JBSWY3DPEHPK3PXP&issuer=Bank%E2%80%8F",
                )),
                ..base()
            },
        ),
    ];
    for (name, c) in cases {
        let r = svc.add(c);
        assert!(matches!(r, Err(CoreError::Invalid(_))), "{name}: {r:?}");
    }
    assert!(svc.list().unwrap().is_empty(), "nothing invalid may be stored");
}

#[test]
fn ids_are_validated_before_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    for bad in ["", "../../etc/passwd", "0123456789ABCDEF0123456789ABCDEF", "x".repeat(100_000).as_str()] {
        assert!(matches!(svc.detail(bad), Err(CoreError::Invalid(_))));
        assert!(matches!(svc.reveal(bad, SecretField::Password), Err(CoreError::Invalid(_))));
        assert!(matches!(svc.delete(bad), Err(CoreError::Invalid(_))));
    }
    assert!(matches!(svc.detail("0123456789abcdef0123456789abcdef"), Err(CoreError::NotFound)));
}

#[test]
fn oversized_unlock_input_is_rejected_without_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.lock();
    let huge = "x".repeat(10 * 1024 * 1024);
    let start = std::time::Instant::now();
    assert!(matches!(svc.unlock(&huge), Err(CoreError::Invalid(_))));
    assert!(start.elapsed().as_millis() < 500);
}

/// SR-012: error messages and Debug output never contain secrets.
#[test]
fn errors_and_debug_output_never_contain_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    let rk = create(&svc);
    let id = svc.add(input("Dbg", "dbg-user", "Debug-Secret-991", "")).unwrap();
    let revealed = svc.reveal(&id, SecretField::Password).unwrap();
    assert!(!format!("{revealed:?}").contains("Debug-Secret-991"));
    let gen = svc.generate_password(&Default::default()).unwrap();
    assert!(!format!("{gen:?}").contains(gen.value.expose()));

    let mut messages = Vec::new();
    svc.lock();
    for e in [
        // wrong password
        svc.unlock("Debug-Secret-991").unwrap_err(),
        // secret pasted into the recovery-key field
        svc.recover("Debug-Secret-991", STRONG_PW_2, STRONG_PW_2).unwrap_err(),
        // valid recovery key, new password rejected by policy
        svc.recover(&rk, "Debug-991", "Debug-991").unwrap_err(),
        // mismatching confirmation
        svc.recover(&rk, "Debug-Secret-991-long-x", "Debug-Secret-991-long-y").unwrap_err(),
    ] {
        messages.push(format!("{e:?}"));
        messages.push(ErrorDto::from(e).message);
    }
    for m in messages {
        assert!(!m.contains("Debug-Secret-991"), "{m}");
        assert!(!m.contains(STRONG_PW), "{m}");
    }
}

/// T10: hostile CSV content end-to-end.
#[test]
fn csv_import_end_to_end_is_bounded_and_safe() {
    let dir = tempfile::tempdir().unwrap();
    let svc = service(dir.path());
    create(&svc);
    svc.add(input("Existing", "alice", "pw", "https://github.com")).unwrap();
    let csv = concat!(
        "name,url,username,password,note\n",
        "GitHub,https://github.com/,alice,pw2,\n", // duplicate of existing
        "\"=cmd|' /C calc'!A0\",https://x.example,bob,pw,\n", // formula
        "Script,javascript:alert(1),carol,pw,\n",  // bad URL
        "Ok,https://ok.example,dave,pw,note\n",
    );
    let parsed = aegis_backup::parse_csv(csv.as_bytes()).unwrap();
    let preview = svc.csv_preview(&parsed, "export.csv").unwrap();
    assert!(preview.rows.iter().any(|r| r.duplicate));
    assert!(preview.warnings.iter().any(|w| w.contains("formula")));
    let out = svc.import_csv(&parsed.rows).unwrap();
    assert_eq!(out.skipped_duplicates, 1);
    assert_eq!(out.added, 3);
    let list = svc.list().unwrap();
    let script = list.iter().find(|c| c.title == "Script").unwrap();
    assert_eq!(script.url, "", "script URL must not be stored");
}
