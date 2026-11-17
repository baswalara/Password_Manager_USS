//! Biometric unlock provider abstraction (SR-013).
//!
//! Principles (from the threat model):
//! * Never store the master password, face images or biometric templates.
//! * Never "fake" biometric verification in application code (a successful
//!   WebAuthn/`navigator.credentials` call in the UI proves nothing to the
//!   Rust core and releases no key – the original prototype did exactly this).
//! * Biometric unlock is only acceptable when the operating system can
//!   *release a stored key* exclusively after a successful biometric check
//!   performed by secure hardware (Windows Hello key-credential + TPM, Apple
//!   Secure Enclave + LocalAuthentication).
//!
//! Linux desktops provide fingerprint *verification* (fprintd) but no
//! hardware-bound key release: the only place to keep the vault key would be
//! the login keyring, which any program running as the user can read without
//! a fingerprint. Offering "fingerprint unlock" there would be security
//! theatre, so the Linux provider reports itself as unavailable and the
//! master password remains the only unlock method. Platform providers for
//! Windows Hello / Touch ID can implement [`BiometricProvider`] without any
//! change to the vault format (they would add a third key slot).

#![forbid(unsafe_code)]

use serde::Serialize;

/// Availability of biometric unlock on this system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BiometricAvailability {
    /// A hardware-backed provider is available.
    Available {
        /// Provider name, e.g. "Windows Hello".
        provider: String,
    },
    /// Not available, with a user-facing explanation.
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// Errors from a biometric provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BiometricError {
    /// No provider on this platform.
    Unavailable,
    /// The user failed or cancelled the biometric prompt.
    Rejected,
}

/// A platform mechanism that can protect a key so that it is released only
/// after a successful biometric check enforced by the OS / secure hardware.
pub trait BiometricProvider: Send + Sync {
    /// Whether the provider can be used.
    fn availability(&self) -> BiometricAvailability;
    /// Protects `key` with the platform mechanism and returns an opaque handle.
    fn protect_key(&self, key: &[u8]) -> Result<Vec<u8>, BiometricError>;
    /// Prompts for biometrics and releases the key behind `handle`.
    fn unprotect_key(&self, handle: &[u8]) -> Result<Vec<u8>, BiometricError>;
}

/// Provider used where no hardware-backed key release exists.
pub struct UnavailableProvider {
    reason: &'static str,
}

impl BiometricProvider for UnavailableProvider {
    fn availability(&self) -> BiometricAvailability {
        BiometricAvailability::Unavailable { reason: self.reason.to_owned() }
    }
    fn protect_key(&self, _key: &[u8]) -> Result<Vec<u8>, BiometricError> {
        Err(BiometricError::Unavailable)
    }
    fn unprotect_key(&self, _handle: &[u8]) -> Result<Vec<u8>, BiometricError> {
        Err(BiometricError::Unavailable)
    }
}

const LINUX_REASON: &str = "Biometric unlock is not available on Linux. Linux can check a fingerprint, \
but it has no secure hardware service that releases a stored key only after that check. Keeping the \
vault key in the login keyring would let any program running as you read it without a fingerprint, \
so Aegis Vault uses your master password only.";

const WINDOWS_REASON: &str = "Windows Hello unlock is not available in this version. A safe \
implementation needs a TPM-backed Windows Hello key that releases the vault key only after the face, \
fingerprint or PIN check; until that is built and tested, Aegis Vault uses your master password only.";

const OTHER_REASON: &str = "Biometric unlock is not available in this build. Your master password \
is the only way to unlock the vault.";

/// Returns the provider for the current platform.
pub fn platform_provider() -> Box<dyn BiometricProvider> {
    if cfg!(target_os = "linux") {
        Box::new(UnavailableProvider { reason: LINUX_REASON })
    } else if cfg!(windows) {
        Box::new(UnavailableProvider { reason: WINDOWS_REASON })
    } else {
        Box::new(UnavailableProvider { reason: OTHER_REASON })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_provider_never_releases_keys() {
        let p = platform_provider();
        assert!(matches!(p.availability(), BiometricAvailability::Unavailable { .. }));
        assert_eq!(p.protect_key(b"k"), Err(BiometricError::Unavailable));
        assert_eq!(p.unprotect_key(b"h"), Err(BiometricError::Unavailable));
    }
}
