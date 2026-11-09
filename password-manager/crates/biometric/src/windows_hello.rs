//! Windows Hello provider (face, fingerprint or Windows Hello PIN).
//!
//! Uses a Windows Hello *key credential*: an RSA key pair created and kept by
//! Windows in the TPM-backed Hello container. The private key can only be
//! used after Windows has verified the user (face / fingerprint / PIN) – the
//! check is done by the OS, never by Aegis Vault.
//!
//! * `protect_key(K)`: create credential `aegis-vault-<random>`, have Hello
//!   sign a random 32-byte challenge, derive `W = HKDF(signature, challenge)`
//!   and store `XChaCha20-Poly1305(W, K)` together with the credential name
//!   and challenge as the opaque handle.
//! * `unprotect_key(handle)`: open the credential, have Hello sign the same
//!   challenge again (user verification prompt), re-derive `W`, decrypt `K`.
//!
//! This relies on the signature being deterministic, which holds for the
//! RSASSA-PKCS1-v1_5 signatures Windows Hello key credentials produce. A
//! copied handle is useless without this user's Hello container on this PC.

use aegis_crypto::{aead, kdf, Zeroizing};
use windows::core::{Array, HSTRING};
use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
use windows::Security::Cryptography::CryptographicBuffer;

use crate::{BiometricAvailability, BiometricError, BiometricProvider};

const HANDLE_VERSION: u8 = 1;
const CHALLENGE_LEN: usize = 32;
const INFO: &[u8] = b"aegis-vault/windows-hello/v1";

/// Windows Hello key-credential provider.
pub struct WindowsHelloProvider;

impl WindowsHelloProvider {
    /// True if Windows Hello is set up for this user (a PIN at least).
    pub fn is_supported() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
    }
}

fn status_error(status: KeyCredentialStatus) -> BiometricError {
    match status {
        // The user cancelled, chose the password, the credential was deleted,
        // or Hello is temporarily locked after failed attempts.
        KeyCredentialStatus::UserCanceled
        | KeyCredentialStatus::UserPrefersPassword
        | KeyCredentialStatus::NotFound
        | KeyCredentialStatus::SecurityDeviceLocked => BiometricError::Rejected,
        _ => BiometricError::Unavailable,
    }
}

/// Has Windows Hello sign `challenge` with credential `name` (prompting the
/// user) and returns the signature.
fn hello_sign(name: &str, challenge: &[u8], create: bool) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
    let hname = HSTRING::from(name);
    let retrieval = if create {
        KeyCredentialManager::RequestCreateAsync(&hname, KeyCredentialCreationOption::ReplaceExisting)
    } else {
        KeyCredentialManager::OpenAsync(&hname)
    }
    .and_then(|op| op.join())
    .map_err(|_| BiometricError::Unavailable)?;
    let status = retrieval.Status().map_err(|_| BiometricError::Unavailable)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_error(status));
    }
    let credential = retrieval.Credential().map_err(|_| BiometricError::Unavailable)?;
    let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(|_| BiometricError::Unavailable)?;
    let signed =
        credential.RequestSignAsync(&data).and_then(|op| op.join()).map_err(|_| BiometricError::Unavailable)?;
    let status = signed.Status().map_err(|_| BiometricError::Unavailable)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_error(status));
    }
    let signature = signed.Result().map_err(|_| BiometricError::Unavailable)?;
    let mut bytes = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signature, &mut bytes).map_err(|_| BiometricError::Unavailable)?;
    if bytes.len() < 128 {
        return Err(BiometricError::Unavailable);
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

fn wrapping_key(signature: &[u8], challenge: &[u8]) -> Result<aegis_crypto::SecretKey, BiometricError> {
    kdf::hkdf_sha256(signature, challenge, INFO).map_err(|_| BiometricError::Unavailable)
}

impl BiometricProvider for WindowsHelloProvider {
    fn kind(&self) -> &'static str {
        "windows-hello"
    }

    fn availability(&self) -> BiometricAvailability {
        if Self::is_supported() {
            BiometricAvailability::Available { provider: "Windows Hello".to_owned() }
        } else {
            BiometricAvailability::Unavailable {
                reason:
                    "Windows Hello is not set up for this account. Set up a Windows Hello PIN, face or fingerprint \
                         in Windows Settings → Accounts → Sign-in options, then restart Aegis Vault."
                        .to_owned(),
            }
        }
    }

    fn protect_key(&self, key: &[u8]) -> Result<Vec<u8>, BiometricError> {
        let id = aegis_crypto::random::id_hex().map_err(|_| BiometricError::Unavailable)?;
        let name = format!("aegis-vault-{id}");
        let challenge = aegis_crypto::random::bytes::<CHALLENGE_LEN>().map_err(|_| BiometricError::Unavailable)?;
        let signature = hello_sign(&name, &challenge, true)?;
        let wrap = wrapping_key(&signature, &challenge)?;
        let nonce = aead::random_nonce().map_err(|_| BiometricError::Unavailable)?;
        let ciphertext = aead::seal(&wrap, &nonce, name.as_bytes(), key).map_err(|_| BiometricError::Unavailable)?;
        let name_len = u8::try_from(name.len()).map_err(|_| BiometricError::Unavailable)?;
        let mut handle = vec![HANDLE_VERSION, name_len];
        handle.extend_from_slice(name.as_bytes());
        handle.extend_from_slice(&challenge);
        handle.extend_from_slice(&nonce);
        handle.extend_from_slice(&ciphertext);
        Ok(handle)
    }

    fn unprotect_key(&self, handle: &[u8]) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
        let (version, rest) = handle.split_first().ok_or(BiometricError::Rejected)?;
        if *version != HANDLE_VERSION {
            return Err(BiometricError::Rejected);
        }
        let (name_len, rest) = rest.split_first().ok_or(BiometricError::Rejected)?;
        let name_len = usize::from(*name_len);
        let name = rest.get(..name_len).and_then(|n| std::str::from_utf8(n).ok()).ok_or(BiometricError::Rejected)?;
        if !name.starts_with("aegis-vault-") {
            return Err(BiometricError::Rejected);
        }
        let rest = &rest[name_len..];
        let challenge = rest.get(..CHALLENGE_LEN).ok_or(BiometricError::Rejected)?;
        let nonce: [u8; aead::NONCE_LEN] = rest
            .get(CHALLENGE_LEN..CHALLENGE_LEN + aead::NONCE_LEN)
            .and_then(|n| n.try_into().ok())
            .ok_or(BiometricError::Rejected)?;
        let ciphertext = rest.get(CHALLENGE_LEN + aead::NONCE_LEN..).ok_or(BiometricError::Rejected)?;
        let signature = hello_sign(name, challenge, false)?;
        let wrap = wrapping_key(&signature, challenge)?;
        aead::open(&wrap, &nonce, name.as_bytes(), ciphertext).map_err(|_| BiometricError::Rejected)
    }
}
