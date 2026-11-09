#![no_main]
use libfuzzer_sys::fuzz_target;

// Arguments sent by the (untrusted) web UI over Tauri IPC, and every field
// validator they pass through before anything is stored.
fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<aegis_ipc::dto::CredentialInput>(data);
    let _ = serde_json::from_slice::<aegis_ipc::dto::SettingsDto>(data);
    if let Ok(s) = std::str::from_utf8(data) {
        use aegis_vault::validate;
        let _ = validate::id(s);
        let _ = validate::title(s);
        let _ = validate::username(s);
        let _ = validate::password(s);
        let _ = validate::notes(s);
        let _ = validate::url(s);
        if let Ok(normalized) = validate::normalize_url(s) {
            // Normalisation must produce something the validator accepts.
            assert!(validate::url(&normalized).is_ok(), "normalize_url output rejected by url()");
        }
        let tags: Vec<String> = s.split(',').map(str::to_owned).collect();
        if let Ok(normalized) = validate::normalize_tags(&tags) {
            assert!(validate::tags(&normalized).is_ok(), "normalize_tags output rejected by tags()");
        }
    }
});
