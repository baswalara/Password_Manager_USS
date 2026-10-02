//! Password-based key derivation (Argon2id) and key separation (HKDF-SHA256).
//!
//! Security notes:
//! * Argon2id parameters are read from the (attacker-controllable) vault
//!   header, so they are validated against hard lower *and* upper bounds
//!   before any work is done. Lower bounds stop downgrade attacks to trivially
//!   cheap settings; upper bounds stop a crafted vault from exhausting memory
//!   or CPU (denial of service).
//! * HKDF is used to derive independent keys for independent purposes
//!   ("key separation"), each bound to a distinct, versioned `info` label.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{CryptoError, SecretKey, KEY_LEN};

/// Salt length used for every Argon2id and HKDF salt (256 bits).
pub const SALT_LEN: usize = 32;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Number of passes over memory.
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
}

impl KdfParams {
    /// OWASP's minimum Argon2id recommendation (19 MiB, 2 passes). Anything
    /// weaker is rejected, which prevents parameter-downgrade attacks.
    pub const MIN_M_COST_KIB: u32 = 19 * 1024;
    /// Hard memory ceiling (1 GiB) so a crafted header cannot exhaust RAM.
    pub const MAX_M_COST_KIB: u32 = 1024 * 1024;
    /// Minimum number of passes.
    pub const MIN_T_COST: u32 = 2;
    /// Maximum number of passes.
    pub const MAX_T_COST: u32 = 16;
    /// Minimum lanes.
    pub const MIN_P_COST: u32 = 1;
    /// Maximum lanes.
    pub const MAX_P_COST: u32 = 8;
    /// Upper bound on total work (memory × passes) so a crafted header cannot
    /// make an unlock attempt take minutes.
    pub const MAX_WORK_KIB: u64 = 4 * 1024 * 1024;

    /// Parameters used for new vaults. Benchmarked on the reference laptop
    /// (Intel i7-7600U, 2 cores / 4 threads): ~0.77 s median per derivation.
    /// See `docs/security/security-architecture.md` for the full benchmark table.
    pub const RECOMMENDED: Self = Self { m_cost_kib: 256 * 1024, t_cost: 3, p_cost: 4 };

    /// The weakest parameters that still pass validation. Only used by tests
    /// to keep the suite fast; production vaults always use [`Self::RECOMMENDED`].
    pub const MINIMUM: Self =
        Self { m_cost_kib: Self::MIN_M_COST_KIB, t_cost: Self::MIN_T_COST, p_cost: Self::MIN_P_COST };

    /// Checks the parameters against the security and DoS bounds.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let in_range = (Self::MIN_M_COST_KIB..=Self::MAX_M_COST_KIB).contains(&self.m_cost_kib)
            && (Self::MIN_T_COST..=Self::MAX_T_COST).contains(&self.t_cost)
            && (Self::MIN_P_COST..=Self::MAX_P_COST).contains(&self.p_cost)
            // Argon2 requires at least 8 KiB of memory per lane.
            && self.m_cost_kib >= 8 * self.p_cost
            && u64::from(self.m_cost_kib) * u64::from(self.t_cost) <= Self::MAX_WORK_KIB;
        if in_range {
            Ok(())
        } else {
            Err(CryptoError::InvalidKdfParams)
        }
    }

    /// Canonical byte encoding, used as associated data so the parameters are
    /// cryptographically bound to the key slots that were derived with them.
    pub fn to_aad_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.m_cost_kib.to_le_bytes());
        out[4..8].copy_from_slice(&self.t_cost.to_le_bytes());
        out[8..12].copy_from_slice(&self.p_cost.to_le_bytes());
        out
    }
}

/// Derives a 256-bit key from a password with Argon2id (v1.3).
///
/// Parameters are validated *before* any memory is allocated.
pub fn derive_password_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError::InvalidKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = SecretKey::zeroed();
    argon.hash_password_into(password, salt, key.as_mut_bytes()).map_err(|_| CryptoError::KdfFailed)?;
    Ok(key)
}

/// HKDF-SHA256 key separation: derives an independent 256-bit key for the
/// purpose described by `info`.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut key = SecretKey::zeroed();
    hk.expand(info, key.as_mut_bytes()).map_err(|_| CryptoError::KdfFailed)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommended_and_minimum_params_are_valid() {
        KdfParams::RECOMMENDED.validate().unwrap();
        KdfParams::MINIMUM.validate().unwrap();
    }

    #[test]
    fn weak_params_are_rejected() {
        let weak = [
            KdfParams { m_cost_kib: 8, t_cost: 3, p_cost: 1 },
            KdfParams { m_cost_kib: 64 * 1024, t_cost: 1, p_cost: 1 },
            KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 0 },
        ];
        for p in weak {
            assert_eq!(p.validate(), Err(CryptoError::InvalidKdfParams), "{p:?}");
        }
    }

    #[test]
    fn dos_params_are_rejected_before_allocation() {
        let huge = [
            KdfParams { m_cost_kib: u32::MAX, t_cost: 3, p_cost: 1 },
            KdfParams { m_cost_kib: 64 * 1024, t_cost: u32::MAX, p_cost: 1 },
            KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1024 },
            KdfParams { m_cost_kib: 1024 * 1024, t_cost: 16, p_cost: 1 },
        ];
        for p in huge {
            // Must fail fast with a validation error, never attempt the allocation.
            let r = derive_password_key(b"pw", &[0u8; SALT_LEN], &p);
            assert_eq!(r.unwrap_err(), CryptoError::InvalidKdfParams, "{p:?}");
        }
    }

    #[test]
    fn argon2id_is_deterministic_and_salted() {
        let p = KdfParams::MINIMUM;
        let k1 = derive_password_key(b"correct horse", &[1u8; SALT_LEN], &p).unwrap();
        let k2 = derive_password_key(b"correct horse", &[1u8; SALT_LEN], &p).unwrap();
        let k3 = derive_password_key(b"correct horse", &[2u8; SALT_LEN], &p).unwrap();
        let k4 = derive_password_key(b"correct horsf", &[1u8; SALT_LEN], &p).unwrap();
        assert_eq!(k1.expose(), k2.expose());
        assert_ne!(k1.expose(), k3.expose());
        assert_ne!(k1.expose(), k4.expose());
    }

    #[test]
    fn hkdf_labels_separate_keys() {
        let a = hkdf_sha256(&[7u8; 32], b"salt", b"aegis/a").unwrap();
        let b = hkdf_sha256(&[7u8; 32], b"salt", b"aegis/b").unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn aad_encoding_is_injective_for_fields() {
        let a = KdfParams { m_cost_kib: 65536, t_cost: 3, p_cost: 1 }.to_aad_bytes();
        let b = KdfParams { m_cost_kib: 65536, t_cost: 1, p_cost: 3 }.to_aad_bytes();
        assert_ne!(a, b);
    }
}
