#![no_main]
use libfuzzer_sys::fuzz_target;

// Messages from the browser extension / native host.
fuzz_target!(|data: &[u8]| {
    let _ = aegis_ipc::bridge::ExtensionRequest::parse(data);
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(origin) = aegis_ipc::origin::Origin::parse(s) {
            let _ = origin.matches_credential("https://example.com/login");
        }
    }
});
