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

#[cfg(feature = "fido2")]
mod fido2;
#[cfg(feature = "fido2")]
pub use fido2::{Fido2Provider, PinPrompt, PinRequest};
#[cfg(windows)]
mod windows_hello;
#[cfg(windows)]
pub use windows_hello::WindowsHelloProvider;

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
    /// Stable kind stored in the vault's device slot, e.g. `windows-hello`.
    fn kind(&self) -> &'static str;
    /// Whether the provider can be used.
    fn availability(&self) -> BiometricAvailability;
    /// Protects `key` with the platform mechanism and returns an opaque handle.
    fn protect_key(&self, key: &[u8]) -> Result<Vec<u8>, BiometricError>;
    /// Prompts for biometrics and releases the key behind `handle`.
    fn unprotect_key(&self, handle: &[u8]) -> Result<aegis_crypto::Zeroizing<Vec<u8>>, BiometricError>;
}

/// Provider used where no hardware-backed key release exists.
pub struct UnavailableProvider {
    reason: &'static str,
}

impl UnavailableProvider {
    /// A provider that is never available, with a user-facing reason.
    pub const fn new(reason: &'static str) -> Self {
        Self { reason }
    }
}

impl BiometricProvider for UnavailableProvider {
    fn kind(&self) -> &'static str {
        "none"
    }
    fn availability(&self) -> BiometricAvailability {
        BiometricAvailability::Unavailable { reason: self.reason.to_owned() }
    }
    fn protect_key(&self, _key: &[u8]) -> Result<Vec<u8>, BiometricError> {
        Err(BiometricError::Unavailable)
    }
    fn unprotect_key(&self, _handle: &[u8]) -> Result<aegis_crypto::Zeroizing<Vec<u8>>, BiometricError> {
        Err(BiometricError::Unavailable)
    }
}

const LINUX_REASON: &str = "Biometric unlock is not available on Linux. Linux can check a fingerprint, \
but it has no secure hardware service that releases a stored key only after that check. Keeping the \
vault key in the login keyring would let any program running as you read it without a fingerprint, \
so Aegis Vault uses your master password only.";

const WINDOWS_REASON: &str = "Windows Hello is not set up for this account. Set up a Windows Hello PIN, face \
or fingerprint in Windows Settings → Accounts → Sign-in options, then restart Aegis Vault.";

const OTHER_REASON: &str = "Biometric unlock is not available in this build. Your master password \
is the only way to unlock the vault.";

/// Software stand-in for a hardware provider, **for automated tests and
/// debug-build end-to-end runs only** (the desktop app never selects it in
/// release builds). It protects keys with a random per-process AEAD key and
/// can be told to reject the next prompt, like a failed fingerprint.
pub struct SimulatedProvider {
    key: aegis_crypto::SecretKey,
    reject_next: std::sync::atomic::AtomicBool,
}

const SIMULATED_AAD: &[u8] = b"aegis-vault/simulated-biometric";

impl SimulatedProvider {
    /// New provider with a fresh random key.
    pub fn new() -> Self {
        Self {
            key: aegis_crypto::SecretKey::generate().expect("OS random number generator"),
            reject_next: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Makes the next `unprotect_key` fail as if the user was not recognised.
    pub fn reject_next(&self) {
        self.reject_next.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Default for SimulatedProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl BiometricProvider for SimulatedProvider {
    fn kind(&self) -> &'static str {
        "simulated"
    }
    fn availability(&self) -> BiometricAvailability {
        BiometricAvailability::Available { provider: "Simulated biometrics (test build)".to_owned() }
    }
    fn protect_key(&self, key: &[u8]) -> Result<Vec<u8>, BiometricError> {
        let nonce = aegis_crypto::aead::random_nonce().map_err(|_| BiometricError::Unavailable)?;
        let ct =
            aegis_crypto::aead::seal(&self.key, &nonce, SIMULATED_AAD, key).map_err(|_| BiometricError::Unavailable)?;
        Ok([nonce.as_slice(), &ct].concat())
    }
    fn unprotect_key(&self, handle: &[u8]) -> Result<aegis_crypto::Zeroizing<Vec<u8>>, BiometricError> {
        if self.reject_next.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(BiometricError::Rejected);
        }
        let n = aegis_crypto::aead::NONCE_LEN;
        let nonce: [u8; aegis_crypto::aead::NONCE_LEN] =
            handle.get(..n).and_then(|b| b.try_into().ok()).ok_or(BiometricError::Rejected)?;
        aegis_crypto::aead::open(&self.key, &nonce, SIMULATED_AAD, &handle[n..]).map_err(|_| BiometricError::Rejected)
    }
}

/// Returns the provider for the current platform.
pub fn platform_provider() -> Box<dyn BiometricProvider> {
    if cfg!(target_os = "linux") {
        Box::new(UnavailableProvider { reason: LINUX_REASON })
    } else if cfg!(windows) {
        #[cfg(windows)]
        if WindowsHelloProvider::is_supported() {
            return Box::new(WindowsHelloProvider);
        }
        Box::new(UnavailableProvider { reason: WINDOWS_REASON })
    } else {
        Box::new(UnavailableProvider { reason: OTHER_REASON })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_provider_is_honest_about_linux() {
        if cfg!(target_os = "linux") {
            assert!(matches!(platform_provider().availability(), BiometricAvailability::Unavailable { .. }));
        }
    }

    #[test]
    fn simulated_provider_round_trips_and_can_reject() {
        let p = SimulatedProvider::new();
        let handle = p.protect_key(&[7u8; 32]).unwrap();
        assert_ne!(&handle[..], &[7u8; 32][..]);
        assert_eq!(*p.unprotect_key(&handle).unwrap(), vec![7u8; 32]);
        p.reject_next();
        assert!(matches!(p.unprotect_key(&handle), Err(BiometricError::Rejected)));
        assert_eq!(*p.unprotect_key(&handle).unwrap(), vec![7u8; 32]);
        // Another provider instance (another process) cannot open the handle.
        assert!(matches!(SimulatedProvider::new().unprotect_key(&handle), Err(BiometricError::Rejected)));
    }

    #[test]
    fn unavailable_provider_never_releases_keys() {
        let p = UnavailableProvider::new("not here");
        assert!(matches!(p.availability(), BiometricAvailability::Unavailable { .. }));
        assert_eq!(p.protect_key(b"k"), Err(BiometricError::Unavailable));
        assert!(matches!(p.unprotect_key(b"h"), Err(BiometricError::Unavailable)));
    }
}
