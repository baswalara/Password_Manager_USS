//! Shared helpers for the integration and security test suites.

use std::path::Path;

use aegis_core::VaultService;
use aegis_crypto::kdf::KdfParams;
use aegis_crypto::SecretString;
use aegis_ipc::dto::CredentialInput;
use aegis_vault::VaultStore;

/// A master password that satisfies the policy.
pub const STRONG_PW: &str = "orbit-velvet-candle-harbor-quietly";
/// Another valid master password.
pub const STRONG_PW_2: &str = "glacier-pocket-tundra-ember-saddle";

/// Creates a service backed by `dir`, using the fastest *valid* KDF
/// parameters so the suite runs quickly.
pub fn service(dir: &Path) -> VaultService {
    VaultService::new(VaultStore::open(dir).unwrap(), KdfParams::MINIMUM)
}

/// Same, with custom KDF parameters.
pub fn service_with(dir: &Path, kdf: KdfParams) -> VaultService {
    VaultService::new(VaultStore::open(dir).unwrap(), kdf)
}

/// A credential input with distinctive, searchable values.
pub fn input(title: &str, username: &str, password: &str, url: &str) -> CredentialInput {
    CredentialInput {
        title: title.to_owned(),
        username: username.to_owned(),
        password: Some(SecretString::from(password)),
        url: url.to_owned(),
        notes: Some(SecretString::from("")),
        tags: vec![],
        totp: None,
        favorite: false,
    }
}

/// Creates a vault and returns the recovery key.
pub fn create(svc: &VaultService) -> String {
    svc.create_vault(STRONG_PW, STRONG_PW).unwrap().recovery_key.expose().to_owned()
}

/// Splits a vault file into (header JSON, payload) and rebuilds it after
/// `edit` modified the header – used to simulate header tampering by an
/// attacker who keeps the container well-formed.
pub fn rewrite_header(bytes: &[u8], edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let hlen = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let header = &bytes[14..14 + hlen];
    let rest = &bytes[14 + hlen..];
    let mut v: serde_json::Value = serde_json::from_slice(header).unwrap();
    edit(&mut v);
    let new_header = serde_json::to_vec(&v).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&bytes[..10]);
    out.extend_from_slice(&(new_header.len() as u32).to_le_bytes());
    out.extend_from_slice(&new_header);
    out.extend_from_slice(rest);
    out
}

/// Byte offset where the payload length field starts (end of header).
pub fn header_end(bytes: &[u8]) -> usize {
    14 + u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize
}
