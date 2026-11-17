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
        Ok(Self { kdf, salt, password_slot, recovery_salt, recovery_slot })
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
    };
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
