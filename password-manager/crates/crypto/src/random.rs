//! Access to the operating system's cryptographically secure RNG.
//!
//! Every salt, key, nonce, identifier, generated password and recovery key in
//! Aegis Vault comes from here. There is intentionally no fallback: if the OS
//! RNG fails we return an error instead of using a weaker source.

use crate::CryptoError;

/// Fills `buf` with bytes from the OS CSPRNG.
pub fn fill(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::RandomnessUnavailable)
}

/// Returns `N` random bytes.
pub fn bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// Returns a uniformly distributed integer in `0..bound` without modulo bias.
///
/// Uses rejection sampling: values below `2^32 mod bound` are discarded so
/// that the remaining range is an exact multiple of `bound`.
///
/// # Panics
/// Panics if `bound == 0` (a programming error, never user-controlled).
pub fn below(bound: u32) -> Result<u32, CryptoError> {
    assert!(bound > 0, "random::below called with bound 0");
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let x = getrandom::u32().map_err(|_| CryptoError::RandomnessUnavailable)?;
        if x >= threshold {
            return Ok(x % bound);
        }
    }
}

/// Unbiased Fisher–Yates shuffle driven by the OS CSPRNG.
pub fn shuffle<T>(items: &mut [T]) -> Result<(), CryptoError> {
    for i in (1..items.len()).rev() {
        let j = below(u32::try_from(i + 1).map_err(|_| CryptoError::InvalidEncoding)?)? as usize;
        items.swap(i, j);
    }
    Ok(())
}

/// Returns a random 128-bit identifier encoded as 32 lowercase hex characters.
pub fn id_hex() -> Result<String, CryptoError> {
    Ok(crate::encoding::hex_encode(&bytes::<16>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_stays_in_range() {
        for bound in [1u32, 2, 3, 7, 10, 62, 94, 7776, u32::MAX] {
            for _ in 0..200 {
                assert!(below(bound).unwrap() < bound);
            }
        }
    }

    #[test]
    fn below_is_roughly_uniform() {
        // Loose chi-square style sanity check: 10 buckets, 20k samples.
        let mut counts = [0u32; 10];
        for _ in 0..20_000 {
            counts[below(10).unwrap() as usize] += 1;
        }
        for c in counts {
            assert!((1_700..=2_300).contains(&c), "bucket count {c} is implausible");
        }
    }

    #[test]
    fn shuffle_is_a_permutation() {
        let mut v: Vec<u32> = (0..100).collect();
        shuffle(&mut v).unwrap();
        let mut sorted = v.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..100).collect::<Vec<_>>());
    }

    #[test]
    fn ids_are_unique_hex() {
        let a = id_hex().unwrap();
        let b = id_hex().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
