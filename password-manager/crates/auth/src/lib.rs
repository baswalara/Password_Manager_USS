//! Authentication helpers: unlock throttling, recovery keys and the master
//! password policy.

#![forbid(unsafe_code)]

mod guard;
mod policy;
mod recovery;
mod witness;

pub use guard::{
    delay_for, password_unlock_is_recent, DeviceUnlockDenied, UnlockGuard, DEVICE_MAX_FAILURES, DEVICE_UNLOCK_MAX_AGE,
    FREE_ATTEMPTS, MAX_DELAY_SECS, TAMPER_PENALTY_FAILURES,
};
pub use policy::{
    check_master_password, normalize_secret_input, PolicyError, MAX_MASTER_CHARS, MIN_MASTER_CHARS, MIN_MASTER_SCORE,
};
pub use recovery::{RecoveryKey, RecoveryKeyError, RECOVERY_KEY_CHARS};
pub use witness::GenerationWitness;
