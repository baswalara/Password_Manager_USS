#![no_main]
use libfuzzer_sys::fuzz_target;

// Browser CSV exports are attacker-controllable input.
fuzz_target!(|data: &[u8]| {
    let _ = aegis_backup::parse_csv(data);
});
