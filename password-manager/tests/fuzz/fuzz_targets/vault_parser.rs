#![no_main]
use libfuzzer_sys::fuzz_target;

// Untrusted vault / backup files must never panic, hang or allocate unboundedly.
fuzz_target!(|data: &[u8]| {
    let _ = aegis_vault::format::ParsedVault::parse(data);
});
