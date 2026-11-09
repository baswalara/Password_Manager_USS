//! Adversarial security test suite.
//!
//! Each test maps to a threat (T#) and security requirement (SR-###) from
//! `docs/security/threat-model.md` and `docs/security/security-requirements.md`.

mod access_audit;
mod bridge_access;
mod device_unlock;
mod file_attacks;
mod fuzz;
mod input_validation;
mod keys_and_recovery;
mod lock_and_throttle;
