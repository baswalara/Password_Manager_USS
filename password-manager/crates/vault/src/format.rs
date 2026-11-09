//! Vault container format, version 1.
//!
//! ```text
//! offset   size  field
//! 0        8     magic  "AEGISVLT"
//! 8        2     format version, u16 little-endian (= 1)
//! 10       4     header length H, u32 LE (1 ..= 16 KiB)
//! 14       H     header: strict JSON (unknown fields rejected)
//! 14+H     4     payload length P, u32 LE (16 ..= 64 MiB)
//! 18+H     P     payload: XChaCha20-Poly1305 ciphertext || tag
//! ```
//!
//! Key hierarchy:
//!
//! ```text
//! master password ──Argon2id(salt, m,t,p)──► master key ──HKDF("kek/password")──► KEK_pw
//! recovery key (160-bit random) ─────────────────────────HKDF("kek/recovery")──► KEK_rk
//! DEK (256-bit random) wrapped once under KEK_pw and once under KEK_rk
//! DEK ──HKDF("payload")──► payload key ──XChaCha20-Poly1305──► payload
//! ```
//!
//! Integrity binding:
//! * Each key slot's AAD contains a purpose label, the vault id and (for the
//!   password slot) the exact KDF parameters and salt. Slots cannot be moved
//!   between vaults or purposes, and the KDF parameters cannot be altered.
//! * The payload's AAD is the *entire* prefix of the file up to the end of the
//!   header (magic, version, lengths, header bytes). Changing any header byte –
//!   generation counter, salts, nonces, slots – makes decryption fail.
//! * The file length must match the declared lengths exactly.
//! * The plaintext is padded to a 4 KiB multiple so the file size does not
//!   reveal how many credentials the vault holds.

use aegis_crypto::aead::{self, WrappedKey, NONCE_LEN, TAG_LEN, WRAPPED_KEY_LEN};
use aegis_crypto::encoding::{b64_decode_array, b64_encode, hex_decode, hex_encode};
use aegis_crypto::kdf::{self, KdfParams, SALT_LEN};
use aegis_crypto::{random, CryptoError, SecretKey, Zeroizing};
use serde::{Deserialize, Serialize};

use crate::{VaultData, VaultError};

/// File magic.
pub const MAGIC: &[u8; 8] = b"AEGISVLT";
/// Container format version written by this build.
pub const FORMAT_VERSION: u16 = 1;
/// Maximum header size.
pub const MAX_HEADER_LEN: usize = 16 * 1024;
/// Maximum payload ciphertext size.
pub const MAX_PAYLOAD_LEN: usize = 64 * 1024 * 1024;
/// Maximum total file size accepted by the parser.
pub const MAX_FILE_LEN: usize = 8 + 2 + 4 + MAX_HEADER_LEN + 4 + MAX_PAYLOAD_LEN;
/// Length of the random recovery secret (160 bits).
pub const RECOVERY_SECRET_LEN: usize = 20;
/// A recovery secret held in a zeroizing buffer.
pub type RecoverySecret = Zeroizing<[u8; RECOVERY_SECRET_LEN]>;

const PAD_BLOCK: usize = 4096;
const CIPHER_ID: &str = "xchacha20poly1305";
const KDF_ID: &str = "argon2id-v19";
const VAULT_ID_LEN: usize = 16;

const LABEL_KEK_PASSWORD: &[u8] = b"aegis-vault/v1/kek/password";
const LABEL_KEK_RECOVERY: &[u8] = b"aegis-vault/v1/kek/recovery";
const LABEL_PAYLOAD_KEY: &[u8] = b"aegis-vault/v1/payload";
const AAD_SLOT_PASSWORD: &[u8] = b"aegis-vault/v1/slot/password\0";
const AAD_SLOT_RECOVERY: &[u8] = b"aegis-vault/v1/slot/recovery\0";
const LABEL_KEK_DEVICE: &[u8] = b"aegis-vault/v1/kek/device";
const AAD_SLOT_DEVICE: &[u8] = b"aegis-vault/v1/slot/device\0";
/// Maximum number of device (biometric / security-key) unlock slots.
pub const MAX_DEVICE_SLOTS: usize = 4;
/// Maximum size of a provider handle stored in a device slot.
pub const MAX_DEVICE_HANDLE_LEN: usize = 2048;
const MAX_DEVICE_LABEL_CHARS: usize = 64;
const DEVICE_SLOT_ID_LEN: usize = 16;

// ---------------------------------------------------------------- wire types

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderWire {
    vault_id: String,
    generation: u64,
    cipher: String,
    kdf: KdfWire,
    password_slot: SlotWire,
    recovery_slot: RecoverySlotWire,
    payload_nonce: String,
    /// Optional device unlock slots (absent in vaults without any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    device_slots: Vec<DeviceSlotWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceSlotWire {
    id: String,
    kind: String,
    label: String,
    created_at: i64,
    handle: String,
    salt: String,
    nonce: String,
    wrapped_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfWire {
    algorithm: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotWire {
    nonce: String,
    wrapped_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverySlotWire {
    salt: String,
    nonce: String,
    wrapped_key: String,
}

// ---------------------------------------------------------------- key slots

/// Key-slot material. Changes only when the vault is re-keyed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultKeySlots {
    /// Argon2id parameters used for the password slot.
    pub kdf: KdfParams,
    /// Argon2id salt.
    pub salt: [u8; SALT_LEN],
    /// DEK wrapped under the password-derived KEK.
    pub password_slot: WrappedKey,
    /// HKDF salt for the recovery KEK.
    pub recovery_salt: [u8; SALT_LEN],
    /// DEK wrapped under the recovery-key-derived KEK.
    pub recovery_slot: WrappedKey,
    /// Optional hardware-protected unlock slots (Windows Hello, security key).
    /// Dropped whenever the vault is re-keyed.
    pub device_slots: Vec<DeviceSlot>,
}

/// An unlock slot whose key is protected by a platform mechanism (Windows
/// Hello key credential, FIDO2 security key) that releases it only after the
/// user's face, fingerprint or PIN is verified by that hardware.
///
/// The DEK is wrapped under `HKDF(device key, salt, label ‖ vault id ‖ slot id)`;
/// the device key itself is never stored – only the provider's opaque
/// `handle`, from which the provider recovers it after verification. Vault
/// id, slot id, kind, label, salt and handle are bound into the wrap's AAD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSlot {
    /// Random slot id.
    pub id: [u8; DEVICE_SLOT_ID_LEN],
    /// Provider kind, e.g. `windows-hello`, `fido2`.
    pub kind: String,
    /// User-visible label, e.g. "YubiKey 5C".
    pub label: String,
    /// Creation time (UNIX seconds).
    pub created_at: i64,
    /// Provider handle (opaque, provider-specific, not secret on its own).
    pub handle: Vec<u8>,
    /// HKDF salt for the slot KEK.
    pub salt: [u8; SALT_LEN],
    /// DEK wrapped under the slot KEK.
    pub wrapped: WrappedKey,
}

fn valid_device_kind(kind: &str) -> bool {
    (1..=32).contains(&kind.len()) && kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_device_label(label: &str) -> bool {
    let n = label.chars().count();
    (1..=MAX_DEVICE_LABEL_CHARS).contains(&n)
        && !label.chars().any(|c| c.is_control() || crate::validate::is_spoofing_char(c))
}

fn device_slot_aad(vault_id: &[u8; VAULT_ID_LEN], slot: &DeviceSlot) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128 + slot.handle.len());
    aad.extend_from_slice(AAD_SLOT_DEVICE);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&slot.id);
    for part in [slot.kind.as_bytes(), slot.label.as_bytes(), &slot.salt, &slot.handle] {
        aad.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

fn device_kek(
    device_key: &SecretKey,
    slot: &DeviceSlot,
    vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    let mut info = labelled(LABEL_KEK_DEVICE, vault_id);
    info.extend_from_slice(&slot.id);
    kdf::hkdf_sha256(device_key.expose(), &slot.salt, &info)
}

impl DeviceSlot {
    /// Wraps `dek` for a new device slot. `device_key` is the random key the
    /// provider protects; `handle` is what the provider returned for it.
    pub fn create(
        vault_id: &[u8; VAULT_ID_LEN],
        dek: &SecretKey,
        device_key: &SecretKey,
        kind: &str,
        label: &str,
        handle: Vec<u8>,
        created_at: i64,
    ) -> Result<Self, VaultError> {
        if !valid_device_kind(kind) {
            return Err(VaultError::Format("bad device kind"));
        }
        // New labels get the strict check (BUG-033); stored ones the original.
        if !valid_device_label(label) || crate::validate::display_text(label, "label").is_err() {
            return Err(VaultError::Invalid("label"));
        }
        if handle.is_empty() || handle.len() > MAX_DEVICE_HANDLE_LEN {
            return Err(VaultError::Format("bad device handle"));
        }
        let mut slot = DeviceSlot {
            id: random::bytes::<DEVICE_SLOT_ID_LEN>()?,
            kind: kind.to_owned(),
            label: label.to_owned(),
            created_at,
            handle,
            salt: random::bytes::<SALT_LEN>()?,
            wrapped: WrappedKey { nonce: [0; NONCE_LEN], ciphertext: [0; WRAPPED_KEY_LEN] },
        };
        let kek = device_kek(device_key, &slot, vault_id)?;
        slot.wrapped = aead::wrap_key(&kek, dek, &device_slot_aad(vault_id, &slot))?;
        Ok(slot)
    }

    /// Hex form of the slot id.
    pub fn id_hex(&self) -> String {
        hex_encode(&self.id)
    }
}

fn password_slot_aad(vault_id: &[u8; VAULT_ID_LEN], kdf: &KdfParams, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_SLOT_PASSWORD.len() + VAULT_ID_LEN + 12 + SALT_LEN);
    aad.extend_from_slice(AAD_SLOT_PASSWORD);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&kdf.to_aad_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn recovery_slot_aad(vault_id: &[u8; VAULT_ID_LEN], recovery_salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_SLOT_RECOVERY.len() + VAULT_ID_LEN + SALT_LEN);
    aad.extend_from_slice(AAD_SLOT_RECOVERY);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(recovery_salt);
    aad
}

fn labelled(label: &[u8], vault_id: &[u8; VAULT_ID_LEN]) -> Vec<u8> {
    let mut info = label.to_vec();
    info.extend_from_slice(vault_id);
    info
}

fn password_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
    vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    let master = kdf::derive_password_key(password, salt, kdf)?;
    kdf::hkdf_sha256(master.expose(), vault_id, LABEL_KEK_PASSWORD)
}

fn recovery_kek(
    secret: &[u8; RECOVERY_SECRET_LEN],
    recovery_salt: &[u8; SALT_LEN],
    vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    kdf::hkdf_sha256(secret, recovery_salt, &labelled(LABEL_KEK_RECOVERY, vault_id))
}

fn payload_key(dek: &SecretKey, vault_id: &[u8; VAULT_ID_LEN]) -> Result<SecretKey, CryptoError> {
    kdf::hkdf_sha256(dek.expose(), vault_id, LABEL_PAYLOAD_KEY)
}

impl VaultKeySlots {
    /// Wraps `dek` under a fresh password slot (new random salt) and a fresh
    /// recovery slot.
    pub fn create(
        vault_id: &[u8; VAULT_ID_LEN],
        dek: &SecretKey,
        password: &[u8],
        recovery: &[u8; RECOVERY_SECRET_LEN],
        kdf: KdfParams,
    ) -> Result<Self, VaultError> {
        kdf.validate()?;
        let salt = random::bytes::<SALT_LEN>()?;
        let recovery_salt = random::bytes::<SALT_LEN>()?;
        let kek_pw = password_kek(password, &salt, &kdf, vault_id)?;
        let password_slot = aead::wrap_key(&kek_pw, dek, &password_slot_aad(vault_id, &kdf, &salt))?;
        let kek_rk = recovery_kek(recovery, &recovery_salt, vault_id)?;
        let recovery_slot = aead::wrap_key(&kek_rk, dek, &recovery_slot_aad(vault_id, &recovery_salt))?;
        Ok(Self { kdf, salt, password_slot, recovery_salt, recovery_slot, device_slots: Vec::new() })
    }
}

// ---------------------------------------------------------------- parsing

/// A structurally validated (but not yet decrypted) vault file.
#[derive(Debug)]
pub struct ParsedVault {
    /// Random vault identifier.
    pub vault_id: [u8; VAULT_ID_LEN],
    /// Monotonic save counter (authenticated).
    pub generation: u64,
    /// Key slots.
    pub slots: VaultKeySlots,
    payload_nonce: [u8; NONCE_LEN],
    aad: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], at: usize) -> Option<usize> {
    let v = u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?);
    usize::try_from(v).ok()
}

fn decode_field<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N], VaultError> {
    b64_decode_array::<N>(s).map_err(|_| VaultError::Format(what))
}

fn parse_device_slots(wire: &[DeviceSlotWire]) -> Result<Vec<DeviceSlot>, VaultError> {
    if wire.len() > MAX_DEVICE_SLOTS {
        return Err(VaultError::Format("too many device slots"));
    }
    let mut slots: Vec<DeviceSlot> = Vec::with_capacity(wire.len());
    for w in wire {
        let id: [u8; DEVICE_SLOT_ID_LEN] =
            hex_decode(&w.id).ok().and_then(|v| v.try_into().ok()).ok_or(VaultError::Format("bad device slot id"))?;
        if slots.iter().any(|s| s.id == id) {
            return Err(VaultError::Format("duplicate device slot"));
        }
        if !valid_device_kind(&w.kind) || !valid_device_label(&w.label) {
            return Err(VaultError::Format("bad device slot"));
        }
        let handle =
            aegis_crypto::encoding::b64_decode(&w.handle).map_err(|_| VaultError::Format("bad device handle"))?;
        if handle.is_empty() || handle.len() > MAX_DEVICE_HANDLE_LEN {
            return Err(VaultError::Format("bad device handle"));
        }
        slots.push(DeviceSlot {
            id,
            kind: w.kind.clone(),
            label: w.label.clone(),
            created_at: w.created_at,
            handle,
            salt: decode_field::<SALT_LEN>(&w.salt, "bad salt")?,
            wrapped: WrappedKey {
                nonce: decode_field::<NONCE_LEN>(&w.nonce, "bad nonce")?,
                ciphertext: decode_field::<WRAPPED_KEY_LEN>(&w.wrapped_key, "bad slot")?,
            },
        });
    }
    Ok(slots)
}

impl ParsedVault {
    /// Parses and validates the container. Performs no expensive work: KDF
    /// parameters are range-checked here, before any unlock attempt.
    pub fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_FILE_LEN {
            return Err(VaultError::TooLarge);
        }
        if bytes.len() < 18 || &bytes[0..8] != MAGIC {
            return Err(VaultError::Format("missing magic"));
        }
        let version = read_u16(bytes, 8).ok_or(VaultError::Format("truncated"))?;
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let header_len = read_u32(bytes, 10).ok_or(VaultError::Format("truncated"))?;
        if header_len == 0 || header_len > MAX_HEADER_LEN {
            return Err(VaultError::Format("bad header length"));
        }
        let header_end = 14 + header_len;
        let header_bytes = bytes.get(14..header_end).ok_or(VaultError::Format("truncated header"))?;
        let payload_len = read_u32(bytes, header_end).ok_or(VaultError::Format("truncated"))?;
        if !(TAG_LEN..=MAX_PAYLOAD_LEN).contains(&payload_len) {
            return Err(VaultError::Format("bad payload length"));
        }
        let payload_start = header_end + 4;
        if bytes.len() != payload_start + payload_len {
            return Err(VaultError::Format("length mismatch"));
        }

        let header: HeaderWire = serde_json::from_slice(header_bytes).map_err(|_| VaultError::Format("bad header"))?;
        if header.cipher != CIPHER_ID || header.kdf.algorithm != KDF_ID {
            return Err(VaultError::UnsupportedVersion);
        }
        let kdf = KdfParams { m_cost_kib: header.kdf.m_cost_kib, t_cost: header.kdf.t_cost, p_cost: header.kdf.p_cost };
        // Downgrade / DoS protection: refuse out-of-range parameters up front.
        kdf.validate().map_err(|_| VaultError::Format("KDF parameters out of range"))?;

        let vault_id: [u8; VAULT_ID_LEN] = hex_decode(&header.vault_id)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(VaultError::Format("bad vault id"))?;
        let slots = VaultKeySlots {
            kdf,
            salt: decode_field::<SALT_LEN>(&header.kdf.salt, "bad salt")?,
            password_slot: WrappedKey {
                nonce: decode_field::<NONCE_LEN>(&header.password_slot.nonce, "bad nonce")?,
                ciphertext: decode_field::<WRAPPED_KEY_LEN>(&header.password_slot.wrapped_key, "bad slot")?,
            },
            recovery_salt: decode_field::<SALT_LEN>(&header.recovery_slot.salt, "bad salt")?,
            recovery_slot: WrappedKey {
                nonce: decode_field::<NONCE_LEN>(&header.recovery_slot.nonce, "bad nonce")?,
                ciphertext: decode_field::<WRAPPED_KEY_LEN>(&header.recovery_slot.wrapped_key, "bad slot")?,
            },
            device_slots: parse_device_slots(&header.device_slots)?,
        };
        Ok(Self {
            vault_id,
            generation: header.generation,
            slots,
            payload_nonce: decode_field::<NONCE_LEN>(&header.payload_nonce, "bad nonce")?,
            aad: bytes[..header_end].to_vec(),
            ciphertext: bytes[payload_start..].to_vec(),
        })
    }

    /// Hex form of the vault id.
    pub fn vault_id_hex(&self) -> String {
        hex_encode(&self.vault_id)
    }

    /// Derives the KEK from `password` and unwraps the DEK.
    /// Fails with [`VaultError::WrongKey`] for a wrong password.
    pub fn unlock_with_password(&self, password: &[u8]) -> Result<SecretKey, VaultError> {
        let s = &self.slots;
        let kek = password_kek(password, &s.salt, &s.kdf, &self.vault_id)?;
        aead::unwrap_key(&kek, &s.password_slot, &password_slot_aad(&self.vault_id, &s.kdf, &s.salt))
            .map_err(|_| VaultError::WrongKey)
    }

    /// Unwraps the DEK with the recovery secret.
    pub fn unlock_with_recovery(&self, secret: &[u8; RECOVERY_SECRET_LEN]) -> Result<SecretKey, VaultError> {
        let s = &self.slots;
        let kek = recovery_kek(secret, &s.recovery_salt, &self.vault_id)?;
        aead::unwrap_key(&kek, &s.recovery_slot, &recovery_slot_aad(&self.vault_id, &s.recovery_salt))
            .map_err(|_| VaultError::WrongKey)
    }

    /// Unwraps the DEK with the device key the provider released for slot
    /// `slot_id`. Fails with [`VaultError::WrongKey`] for a wrong key.
    pub fn unlock_with_device(&self, slot_id: &str, device_key: &SecretKey) -> Result<SecretKey, VaultError> {
        let slot =
            self.slots.device_slots.iter().find(|s| s.id_hex() == slot_id).ok_or(VaultError::Invalid("device slot"))?;
        let kek = device_kek(device_key, slot, &self.vault_id)?;
        aead::unwrap_key(&kek, &slot.wrapped, &device_slot_aad(&self.vault_id, slot)).map_err(|_| VaultError::WrongKey)
    }

    /// Authenticates and decrypts the payload. A key that opened a slot but
    /// fails here means the file was modified: [`VaultError::Integrity`].
    pub fn decrypt(&self, dek: &SecretKey) -> Result<VaultData, VaultError> {
        let key = payload_key(dek, &self.vault_id)?;
        let padded =
            aead::open(&key, &self.payload_nonce, &self.aad, &self.ciphertext).map_err(|_| VaultError::Integrity)?;
        let json_len = read_u32(&padded, 0).ok_or(VaultError::Format("bad payload"))?;
        let json = padded.get(4..4 + json_len).ok_or(VaultError::Format("bad payload"))?;
        if padded[4 + json_len..].iter().any(|b| *b != 0) {
            return Err(VaultError::Format("bad payload padding"));
        }
        let data: VaultData = serde_json::from_slice(json).map_err(|_| VaultError::Format("bad payload"))?;
        data.validate()?;
        Ok(data)
    }
}

// ---------------------------------------------------------------- encoding

/// Serialises and encrypts a vault. A fresh payload nonce is used every time.
pub fn encode(
    vault_id: &[u8; VAULT_ID_LEN],
    generation: u64,
    slots: &VaultKeySlots,
    dek: &SecretKey,
    data: &VaultData,
) -> Result<Vec<u8>, VaultError> {
    data.validate()?;
    let payload_nonce = aead::random_nonce()?;
    let header = HeaderWire {
        vault_id: hex_encode(vault_id),
        generation,
        cipher: CIPHER_ID.to_owned(),
        kdf: KdfWire {
            algorithm: KDF_ID.to_owned(),
            m_cost_kib: slots.kdf.m_cost_kib,
            t_cost: slots.kdf.t_cost,
            p_cost: slots.kdf.p_cost,
            salt: b64_encode(&slots.salt),
        },
        password_slot: SlotWire {
            nonce: b64_encode(&slots.password_slot.nonce),
            wrapped_key: b64_encode(&slots.password_slot.ciphertext),
        },
        recovery_slot: RecoverySlotWire {
            salt: b64_encode(&slots.recovery_salt),
            nonce: b64_encode(&slots.recovery_slot.nonce),
            wrapped_key: b64_encode(&slots.recovery_slot.ciphertext),
        },
        payload_nonce: b64_encode(&payload_nonce),
        device_slots: slots
            .device_slots
            .iter()
            .map(|d| DeviceSlotWire {
                id: hex_encode(&d.id),
                kind: d.kind.clone(),
                label: d.label.clone(),
                created_at: d.created_at,
                handle: b64_encode(&d.handle),
                salt: b64_encode(&d.salt),
                nonce: b64_encode(&d.wrapped.nonce),
                wrapped_key: b64_encode(&d.wrapped.ciphertext),
            })
            .collect(),
    };
    if slots.device_slots.len() > MAX_DEVICE_SLOTS {
        return Err(VaultError::Format("too many device slots"));
    }
    let header_bytes = serde_json::to_vec(&header).map_err(|_| VaultError::Format("header encoding"))?;
    if header_bytes.len() > MAX_HEADER_LEN {
        return Err(VaultError::TooLarge);
    }

    let mut out = Vec::with_capacity(18 + header_bytes.len() + 4096);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&u32::try_from(header_bytes.len()).map_err(|_| VaultError::TooLarge)?.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    let aad = out.clone();

    let json = Zeroizing::new(serde_json::to_vec(data).map_err(|_| VaultError::Format("payload encoding"))?);
    let padded_len = (4 + json.len()).div_ceil(PAD_BLOCK) * PAD_BLOCK;
    if padded_len + TAG_LEN > MAX_PAYLOAD_LEN {
        return Err(VaultError::TooLarge);
    }
    let mut padded = Zeroizing::new(Vec::with_capacity(padded_len));
    padded.extend_from_slice(&u32::try_from(json.len()).map_err(|_| VaultError::TooLarge)?.to_le_bytes());
    padded.extend_from_slice(&json);
    padded.resize(padded_len, 0);

    let key = payload_key(dek, vault_id)?;
    let ciphertext = aead::seal(&key, &payload_nonce, &aad, &padded)?;
    out.extend_from_slice(&u32::try_from(ciphertext.len()).map_err(|_| VaultError::TooLarge)?.to_le_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Generates a new random vault id.
pub fn new_vault_id() -> Result<[u8; VAULT_ID_LEN], VaultError> {
    Ok(random::bytes::<VAULT_ID_LEN>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Credential;
    use aegis_crypto::SecretString;

    const PW: &[u8] = b"correct horse battery staple";

    fn sample_data() -> VaultData {
        let mut d = VaultData::default();
        d.credentials.push(Credential {
            id: random::id_hex().unwrap(),
            title: "Example Bank".into(),
            username: "alice@example.com".into(),
            password: SecretString::from("S3cr3t-Pa55w0rd!"),
            url: "https://bank.example.com/".into(),
            notes: SecretString::from("PIN 4321"),
            tags: vec!["finance".into()],
            totp: None,
            favorite: false,
            created_at: 1,
            updated_at: 1,
            password_changed_at: 1,
            password_history: vec![],
        });
        d
    }

    fn make() -> (Vec<u8>, SecretKey, [u8; RECOVERY_SECRET_LEN]) {
        let id = new_vault_id().unwrap();
        let dek = SecretKey::generate().unwrap();
        let rk = random::bytes::<RECOVERY_SECRET_LEN>().unwrap();
        let slots = VaultKeySlots::create(&id, &dek, PW, &rk, KdfParams::MINIMUM).unwrap();
        let bytes = encode(&id, 1, &slots, &dek, &sample_data()).unwrap();
        (bytes, dek, rk)
    }

    fn with_device_slot(label: &str) -> (Vec<u8>, SecretKey, SecretKey, String, [u8; VAULT_ID_LEN]) {
        let id = new_vault_id().unwrap();
        let dek = SecretKey::generate().unwrap();
        let rk = random::bytes::<RECOVERY_SECRET_LEN>().unwrap();
        let mut slots = VaultKeySlots::create(&id, &dek, PW, &rk, KdfParams::MINIMUM).unwrap();
        let device_key = SecretKey::generate().unwrap();
        let slot = DeviceSlot::create(&id, &dek, &device_key, "test", label, b"provider-handle".to_vec(), 7).unwrap();
        let slot_id = slot.id_hex();
        slots.device_slots.push(slot);
        let bytes = encode(&id, 1, &slots, &dek, &sample_data()).unwrap();
        (bytes, dek, device_key, slot_id, id)
    }

    #[test]
    fn device_slot_roundtrip_and_wrong_key() {
        let (bytes, dek, device_key, slot_id, _) = with_device_slot("Test key");
        let parsed = ParsedVault::parse(&bytes).unwrap();
        assert_eq!(parsed.slots.device_slots.len(), 1);
        assert_eq!(parsed.slots.device_slots[0].label, "Test key");
        let got = parsed.unlock_with_device(&slot_id, &device_key).unwrap();
        assert_eq!(got.expose(), dek.expose());
        let wrong = SecretKey::generate().unwrap();
        assert!(matches!(parsed.unlock_with_device(&slot_id, &wrong), Err(VaultError::WrongKey)));
        assert!(matches!(parsed.unlock_with_device("00", &device_key), Err(VaultError::Invalid(_))));
        // Password slot still works and vaults without device slots stay unchanged.
        assert!(parsed.unlock_with_password(PW).is_ok());
        let (plain, _, _) = make();
        assert!(!String::from_utf8_lossy(&plain).contains("device_slots"));
    }

    #[test]
    fn device_slot_cannot_be_moved_to_another_vault() {
        let (bytes_a, _, key_a, slot_a, _) = with_device_slot("A");
        let a = ParsedVault::parse(&bytes_a).unwrap();
        // Transplant vault A's device slot into vault B's (well-formed) header.
        let (bytes_b, _, _, _, id_b) = with_device_slot("B");
        let mut b = ParsedVault::parse(&bytes_b).unwrap();
        b.slots.device_slots = a.slots.device_slots.clone();
        assert_ne!(b.vault_id, a.vault_id);
        assert_eq!(b.vault_id, id_b);
        assert!(matches!(b.unlock_with_device(&slot_a, &key_a), Err(VaultError::WrongKey)));
    }

    #[test]
    fn device_slot_metadata_is_authenticated() {
        let (bytes, _, device_key, slot_id, _) = with_device_slot("Original");
        let mut parsed = ParsedVault::parse(&bytes).unwrap();
        parsed.slots.device_slots[0].label = "Renamed".into();
        assert!(matches!(parsed.unlock_with_device(&slot_id, &device_key), Err(VaultError::WrongKey)));
        let mut parsed = ParsedVault::parse(&bytes).unwrap();
        parsed.slots.device_slots[0].handle = b"other-handle".to_vec();
        assert!(matches!(parsed.unlock_with_device(&slot_id, &device_key), Err(VaultError::WrongKey)));
    }

    #[test]
    fn device_slot_limits_are_enforced() {
        let id = new_vault_id().unwrap();
        let dek = SecretKey::generate().unwrap();
        let k = SecretKey::generate().unwrap();
        assert!(DeviceSlot::create(&id, &dek, &k, "Bad Kind", "x", vec![1], 0).is_err());
        assert!(DeviceSlot::create(&id, &dek, &k, "test", "", vec![1], 0).is_err());
        assert!(DeviceSlot::create(&id, &dek, &k, "test", "a\u{202e}b", vec![1], 0).is_err());
        assert!(DeviceSlot::create(&id, &dek, &k, "test", "ok", vec![0; MAX_DEVICE_HANDLE_LEN + 1], 0).is_err());
        let rk = random::bytes::<RECOVERY_SECRET_LEN>().unwrap();
        let mut slots = VaultKeySlots::create(&id, &dek, PW, &rk, KdfParams::MINIMUM).unwrap();
        for i in 0..=MAX_DEVICE_SLOTS {
            slots.device_slots.push(DeviceSlot::create(&id, &dek, &k, "test", &format!("k{i}"), vec![1], 0).unwrap());
        }
        assert!(encode(&id, 1, &slots, &dek, &sample_data()).is_err());
    }

    #[test]
    fn roundtrip_with_password_and_recovery() {
        let (bytes, dek, rk) = make();
        let parsed = ParsedVault::parse(&bytes).unwrap();
        let k1 = parsed.unlock_with_password(PW).unwrap();
        let k2 = parsed.unlock_with_recovery(&rk).unwrap();
        assert_eq!(k1.expose(), dek.expose());
        assert_eq!(k2.expose(), dek.expose());
        let data = parsed.decrypt(&k1).unwrap();
        assert_eq!(data.credentials[0].password.expose(), "S3cr3t-Pa55w0rd!");
    }

    #[test]
    fn wrong_password_is_wrong_key() {
        let (bytes, _, _) = make();
        let parsed = ParsedVault::parse(&bytes).unwrap();
        assert!(matches!(parsed.unlock_with_password(b"wrong"), Err(VaultError::WrongKey)));
        assert!(matches!(parsed.unlock_with_recovery(&[0u8; 20]), Err(VaultError::WrongKey)));
    }

    #[test]
    fn file_contains_no_plaintext() {
        let (bytes, _, _) = make();
        let hay = String::from_utf8_lossy(&bytes);
        for needle in ["Example Bank", "alice@example.com", "S3cr3t-Pa55w0rd!", "bank.example", "PIN 4321", "finance"] {
            assert!(!hay.contains(needle), "plaintext {needle:?} leaked");
        }
    }

    #[test]
    fn payload_is_padded() {
        let (bytes, _, _) = make();
        let parsed = ParsedVault::parse(&bytes).unwrap();
        assert_eq!((parsed.ciphertext.len() - TAG_LEN) % PAD_BLOCK, 0);
    }

    #[test]
    fn rejects_unknown_version_and_garbage() {
        let (mut bytes, _, _) = make();
        bytes[8] = 2;
        assert!(matches!(ParsedVault::parse(&bytes), Err(VaultError::UnsupportedVersion)));
        assert!(ParsedVault::parse(b"").is_err());
        assert!(ParsedVault::parse(b"AEGISVLT").is_err());
        assert!(ParsedVault::parse(&[0u8; 1000]).is_err());
    }
}
