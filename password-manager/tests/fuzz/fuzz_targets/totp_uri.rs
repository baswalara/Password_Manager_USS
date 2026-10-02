#![no_main]
use libfuzzer_sys::fuzz_target;

// otpauth:// links and base32 secrets pasted by the user (found BUG-008 class issues).
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(cfg) = aegis_totp::parse(s) {
            let _ = aegis_totp::generate(&cfg, 1_700_000_000);
        }
        let _ = aegis_auth::RecoveryKey::parse(s);
    }
});
