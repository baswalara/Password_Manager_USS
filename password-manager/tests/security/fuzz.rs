//! Property-based fuzzing of every parser that consumes untrusted bytes
//! (runs on stable Rust as part of `cargo test`; deeper libFuzzer targets
//! live in `tests/fuzz`).

use aegis_ipc::bridge::ExtensionRequest;
use aegis_ipc::origin::Origin;
use aegis_vault::format::ParsedVault;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn vault_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = ParsedVault::parse(&bytes);
    }

    #[test]
    fn vault_parser_never_panics_on_magic_prefixed_input(tail in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let mut bytes = b"AEGISVLT\x01\x00".to_vec();
        bytes.extend_from_slice(&tail);
        let _ = ParsedVault::parse(&bytes);
    }

    #[test]
    fn csv_parser_never_panics(text in "\\PC{0,800}") {
        let _ = aegis_backup::parse_csv(text.as_bytes());
    }

    #[test]
    fn csv_parser_with_header_never_panics(body in "[a-z0-9,\"=+\\-@\n\r\t ]{0,600}") {
        let csv = format!("name,url,username,password,note\n{body}");
        let _ = aegis_backup::parse_csv(csv.as_bytes());
    }

    #[test]
    fn totp_parser_never_panics(s in "\\PC{0,300}") {
        let _ = aegis_totp::parse(&s);
        let _ = aegis_totp::parse(&format!("otpauth://totp/{s}"));
    }

    #[test]
    fn bridge_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = ExtensionRequest::parse(&bytes);
    }

    #[test]
    fn origin_parser_never_panics(s in "\\PC{0,300}") {
        if let Ok(o) = Origin::parse(&s) {
            let _ = o.matches_credential(&s);
        }
    }

    #[test]
    fn recovery_key_parser_never_panics(s in "\\PC{0,100}") {
        let _ = aegis_auth::RecoveryKey::parse(&s);
    }
}
