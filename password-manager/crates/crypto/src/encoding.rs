//! Strict, canonical encodings for non-secret binary metadata (salts, nonces,
//! wrapped keys) stored in the vault header.
//!
//! `data-encoding` rejects non-canonical input (e.g. invalid trailing bits), so
//! every byte string has exactly one accepted textual form.

use data_encoding::{BASE64, HEXLOWER};

use crate::CryptoError;

/// Standard padded base64.
pub fn b64_encode(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Strict base64 decoding.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    BASE64.decode(s.as_bytes()).map_err(|_| CryptoError::InvalidEncoding)
}

/// Strict base64 decoding into a fixed-size array.
pub fn b64_decode_array<const N: usize>(s: &str) -> Result<[u8; N], CryptoError> {
    let v = b64_decode(s)?;
    v.try_into().map_err(|_| CryptoError::InvalidEncoding)
}

/// Lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}

/// Strict lowercase hex decoding.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    HEXLOWER.decode(s.as_bytes()).map_err(|_| CryptoError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_strictness() {
        let data = [0u8, 1, 2, 250, 251, 252];
        let enc = b64_encode(&data);
        assert_eq!(b64_decode(&enc).unwrap(), data);
        // Missing padding, whitespace and non-canonical trailing bits are rejected.
        assert!(b64_decode("AAEC+vv8 ").is_err());
        assert!(b64_decode("AB==").is_err());
        assert!(b64_decode_array::<4>(&enc).is_err());
    }

    #[test]
    fn hex_roundtrip_and_strictness() {
        assert_eq!(hex_decode(&hex_encode(&[0xde, 0xad])).unwrap(), vec![0xde, 0xad]);
        assert!(hex_decode("DEAD").is_err());
        assert!(hex_decode("abc").is_err());
    }
}
