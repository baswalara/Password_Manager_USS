//! FIDO2 security-key provider (YubiKey, SoloKey, Nitrokey, …) using the CTAP2
//! `hmac-secret` extension – **experimental, built only with the `fido2`
//! feature, not yet tested with real hardware by the team.**
//!
//! * `protect_key(K)`: create a non-resident ES256 credential with
//!   `hmac-secret` (user verification required: the key's PIN or built-in
//!   fingerprint), then ask the key for `HMAC(credential secret, salt)` with a
//!   random salt. `W = HKDF(hmac output, salt)`; the handle stores the
//!   credential id, salt and `XChaCha20-Poly1305(W, K)`.
//! * `unprotect_key(handle)`: the same assertion again (touch + PIN /
//!   fingerprint) re-creates `W` and decrypts `K`.
//!
//! The secret never leaves the security key; without the physical key (and
//! its PIN / fingerprint) the handle is useless.

use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aegis_crypto::{aead, kdf, Zeroizing};
use authenticator::authenticatorservice::{AuthenticatorService, RegisterArgs, SignArgs};
use authenticator::crypto::COSEAlgorithm;
use authenticator::ctap2::server::{
    AuthenticationExtensionsClientInputs, HMACGetSecretInput, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialUserEntity, RelyingParty, ResidentKeyRequirement, Transport,
    UserVerificationRequirement,
};
use authenticator::errors::AuthenticatorError;
use authenticator::statecallback::StateCallback;
use authenticator::{Pin, StatusPinUv, StatusUpdate};

use crate::{BiometricAvailability, BiometricError, BiometricProvider};

const HANDLE_VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const RP_ID: &str = "aegis-vault";
const INFO: &[u8] = b"aegis-vault/fido2-hmac-secret/v1";
const TIMEOUT: Duration = Duration::from_secs(30);

/// A request for the security key's PIN (shown by the desktop app).
#[derive(Clone, Copy, Debug)]
pub struct PinRequest {
    /// Set after a wrong PIN: attempts the key still allows (if it says).
    pub attempts_left: Option<u8>,
    /// True if the previous PIN was wrong.
    pub retry: bool,
}

/// Asks the user for the PIN; `None` cancels.
pub type PinPrompt = Arc<dyn Fn(PinRequest) -> Option<Zeroizing<String>> + Send + Sync>;

/// FIDO2 `hmac-secret` provider.
pub struct Fido2Provider {
    pin_prompt: PinPrompt,
}

impl Fido2Provider {
    /// New provider; `pin_prompt` is called when the key asks for its PIN.
    pub fn new(pin_prompt: PinPrompt) -> Self {
        Self { pin_prompt }
    }
}

fn service() -> Result<AuthenticatorService, BiometricError> {
    let mut manager = AuthenticatorService::new().map_err(|_| BiometricError::Unavailable)?;
    manager.add_u2f_usb_hid_platform_transports();
    Ok(manager)
}

/// Forwards PIN requests from the authenticator to `prompt` until the
/// operation ends (the status channel closes).
fn spawn_status_handler(prompt: PinPrompt) -> std::sync::mpsc::Sender<StatusUpdate> {
    let (tx, rx) = channel::<StatusUpdate>();
    thread::spawn(move || {
        while let Ok(update) = rx.recv() {
            match update {
                StatusUpdate::PinUvError(StatusPinUv::PinRequired(sender)) => {
                    if let Some(pin) = prompt(PinRequest { attempts_left: None, retry: false }) {
                        let _ = sender.send(Pin::new(&pin));
                    }
                }
                StatusUpdate::PinUvError(StatusPinUv::InvalidPin(sender, attempts)) => {
                    if let Some(pin) = prompt(PinRequest { attempts_left: attempts, retry: true }) {
                        let _ = sender.send(Pin::new(&pin));
                    }
                }
                // Blocked PIN / UV, presence prompts, device selection: nothing
                // to answer – the operation fails or waits for a touch.
                _ => {}
            }
        }
    });
    tx
}

fn map_error(e: &AuthenticatorError) -> BiometricError {
    match e {
        AuthenticatorError::CancelledByUser | AuthenticatorError::PinError(_) => BiometricError::Rejected,
        _ => BiometricError::Unavailable,
    }
}

fn hmac_secret(
    prompt: &PinPrompt,
    credential_id: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, BiometricError> {
    let mut manager = service()?;
    let client_data_hash = aegis_crypto::random::bytes::<32>().map_err(|_| BiometricError::Unavailable)?;
    let args = SignArgs {
        client_data_hash,
        origin: format!("https://{RP_ID}"),
        relying_party_id: RP_ID.to_owned(),
        allow_list: vec![PublicKeyCredentialDescriptor {
            id: credential_id.to_vec(),
            transports: vec![Transport::USB],
        }],
        user_verification_req: UserVerificationRequirement::Required,
        user_presence_req: true,
        extensions: AuthenticationExtensionsClientInputs {
            hmac_get_secret: Some(HMACGetSecretInput { salt1: *salt, salt2: None }),
            ..Default::default()
        },
        pin: None,
        use_ctap1_fallback: false,
    };
    let (tx, rx) = channel();
    let callback = StateCallback::new(Box::new(move |rv| {
        let _ = tx.send(rv);
    }));
    let status = spawn_status_handler(Arc::clone(prompt));
    let timeout_ms = u64::try_from(TIMEOUT.as_millis()).unwrap_or(30_000);
    manager.sign(timeout_ms, args, status, callback).map_err(|e| map_error(&e))?;
    let result = match rx.recv_timeout(TIMEOUT + Duration::from_secs(5)) {
        Ok(r) => r.map_err(|e| map_error(&e))?,
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return Err(BiometricError::Unavailable),
    };
    let out = result.extensions.hmac_get_secret.ok_or(BiometricError::Unavailable)?;
    Ok(Zeroizing::new(out.output1))
}

fn wrapping_key(secret: &[u8; 32], salt: &[u8; SALT_LEN]) -> Result<aegis_crypto::SecretKey, BiometricError> {
    kdf::hkdf_sha256(secret, salt, INFO).map_err(|_| BiometricError::Unavailable)
}

impl BiometricProvider for Fido2Provider {
    fn kind(&self) -> &'static str {
        "fido2"
    }

    fn availability(&self) -> BiometricAvailability {
        BiometricAvailability::Available { provider: "a security key (FIDO2)".to_owned() }
    }

    fn protect_key(&self, key: &[u8]) -> Result<Vec<u8>, BiometricError> {
        let mut manager = service()?;
        let client_data_hash = aegis_crypto::random::bytes::<32>().map_err(|_| BiometricError::Unavailable)?;
        let user_id = aegis_crypto::random::bytes::<16>().map_err(|_| BiometricError::Unavailable)?;
        let args = RegisterArgs {
            client_data_hash,
            relying_party: RelyingParty { id: RP_ID.to_owned(), name: Some("Aegis Vault".to_owned()) },
            origin: format!("https://{RP_ID}"),
            user: PublicKeyCredentialUserEntity {
                id: user_id.to_vec(),
                name: Some("Aegis Vault".to_owned()),
                display_name: None,
            },
            pub_cred_params: vec![PublicKeyCredentialParameters { alg: COSEAlgorithm::ES256 }],
            exclude_list: vec![],
            user_verification_req: UserVerificationRequirement::Required,
            resident_key_req: ResidentKeyRequirement::Discouraged,
            extensions: AuthenticationExtensionsClientInputs { hmac_create_secret: Some(true), ..Default::default() },
            pin: None,
            use_ctap1_fallback: false,
        };
        let (tx, rx) = channel();
        let callback = StateCallback::new(Box::new(move |rv| {
            let _ = tx.send(rv);
        }));
        let status = spawn_status_handler(Arc::clone(&self.pin_prompt));
        let timeout_ms = u64::try_from(TIMEOUT.as_millis()).unwrap_or(30_000);
        manager.register(timeout_ms, args, status, callback).map_err(|e| map_error(&e))?;
        let registered = match rx.recv_timeout(TIMEOUT + Duration::from_secs(5)) {
            Ok(r) => r.map_err(|e| map_error(&e))?,
            Err(_) => return Err(BiometricError::Unavailable),
        };
        if registered.extensions.hmac_create_secret != Some(true) {
            // The key does not support hmac-secret.
            return Err(BiometricError::Unavailable);
        }
        let credential_id =
            registered.att_obj.auth_data.credential_data.map(|c| c.credential_id).ok_or(BiometricError::Unavailable)?;
        let salt = aegis_crypto::random::bytes::<SALT_LEN>().map_err(|_| BiometricError::Unavailable)?;
        let secret = hmac_secret(&self.pin_prompt, &credential_id, &salt)?;
        let wrap = wrapping_key(&secret, &salt)?;
        let nonce = aead::random_nonce().map_err(|_| BiometricError::Unavailable)?;
        let ciphertext = aead::seal(&wrap, &nonce, &credential_id, key).map_err(|_| BiometricError::Unavailable)?;
        let id_len = u16::try_from(credential_id.len()).map_err(|_| BiometricError::Unavailable)?;
        let mut handle = vec![HANDLE_VERSION];
        handle.extend_from_slice(&id_len.to_le_bytes());
        handle.extend_from_slice(&credential_id);
        handle.extend_from_slice(&salt);
        handle.extend_from_slice(&nonce);
        handle.extend_from_slice(&ciphertext);
        Ok(handle)
    }

    fn unprotect_key(&self, handle: &[u8]) -> Result<Zeroizing<Vec<u8>>, BiometricError> {
        let (version, rest) = handle.split_first().ok_or(BiometricError::Rejected)?;
        if *version != HANDLE_VERSION || rest.len() < 2 {
            return Err(BiometricError::Rejected);
        }
        let id_len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let rest = &rest[2..];
        let credential_id = rest.get(..id_len).ok_or(BiometricError::Rejected)?;
        let rest = &rest[id_len..];
        let salt: [u8; SALT_LEN] =
            rest.get(..SALT_LEN).and_then(|s| s.try_into().ok()).ok_or(BiometricError::Rejected)?;
        let nonce: [u8; aead::NONCE_LEN] = rest
            .get(SALT_LEN..SALT_LEN + aead::NONCE_LEN)
            .and_then(|n| n.try_into().ok())
            .ok_or(BiometricError::Rejected)?;
        let ciphertext = rest.get(SALT_LEN + aead::NONCE_LEN..).ok_or(BiometricError::Rejected)?;
        let secret = hmac_secret(&self.pin_prompt, credential_id, &salt)?;
        let wrap = wrapping_key(&secret, &salt)?;
        aead::open(&wrap, &nonce, credential_id, ciphertext).map_err(|_| BiometricError::Rejected)
    }
}
