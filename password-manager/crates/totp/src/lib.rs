//! RFC 6238 time-based one-time passwords.
//!
//! TOTP seeds are credentials: they are stored only inside the encrypted
//! vault payload (as [`SecretString`]), decoded into zeroizing buffers just
//! long enough to compute a code, and never logged.
//!
//! Parsing is strict and bounded: unknown algorithms, out-of-range digit
//! counts or periods, duplicate parameters, HOTP URIs, control characters and
//! oversized inputs are all rejected.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use aegis_crypto::{SecretString, Zeroizing};
use data_encoding::{Encoding, BASE32_NOPAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroize;

/// Maximum accepted length of a pasted secret or `otpauth://` URI.
pub const MAX_INPUT_LEN: usize = 2048;
/// Minimum seed size (80 bits) – the smallest size used by real services.
pub const MIN_SECRET_BYTES: usize = 10;
/// Maximum seed size (1024 bits).
pub const MAX_SECRET_BYTES: usize = 128;
const MAX_LABEL_CHARS: usize = 128;

/// Errors from TOTP parsing or generation. Messages never include the seed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TotpError {
    /// Input exceeded [`MAX_INPUT_LEN`].
    #[error("the authenticator key is too long")]
    TooLong,
    /// The seed is not valid base32 or has an unsupported size.
    #[error("the authenticator secret is not a valid base32 key of a supported size")]
    InvalidSecret,
    /// The `otpauth://` URI is malformed or uses unsupported options.
    #[error("the otpauth link is invalid: {0}")]
    InvalidUri(&'static str),
}

/// HMAC hash function used by the TOTP generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    /// HMAC-SHA1 (the default used by almost every service).
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// A validated TOTP configuration as stored inside the encrypted vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct TotpConfig {
    /// Canonical base32 seed (uppercase, no padding, no spaces).
    pub secret: SecretString,
    /// Hash algorithm.
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    /// Code length (6–8).
    pub digits: u8,
    /// Time step in seconds (15–300).
    pub period: u32,
    /// Issuer from the `otpauth://` URI, if any (not secret).
    pub issuer: String,
    /// Account label from the `otpauth://` URI, if any (not secret).
    pub account: String,
}

/// A generated one-time code.
#[derive(Debug)]
pub struct TotpCode {
    /// The zero-padded code.
    pub code: SecretString,
    /// Seconds until this code expires.
    pub remaining_secs: u32,
    /// The configured period.
    pub period: u32,
}

fn lenient_base32() -> Encoding {
    // Accept seeds whose final character carries non-zero padding bits; some
    // providers emit them. Everything else (alphabet, length) stays strict.
    let mut spec = BASE32_NOPAD.specification();
    spec.check_trailing_bits = false;
    spec.encoding().expect("static base32 specification is valid")
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Normalises and validates a base32 seed, returning the canonical form.
fn normalize_secret(raw: &str) -> Result<SecretString, TotpError> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        raw.chars()
            .filter(|c| !matches!(c, ' ' | '-' | '\t'))
            .collect::<String>()
            .trim_end_matches('=')
            .to_ascii_uppercase(),
    );
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(TotpError::InvalidSecret);
    }
    let decoded = Zeroizing::new(lenient_base32().decode(cleaned.as_bytes()).map_err(|_| TotpError::InvalidSecret)?);
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&decoded.len()) {
        return Err(TotpError::InvalidSecret);
    }
    Ok(SecretString::new(cleaned.to_string()))
}

/// Parses either a raw base32 seed or an `otpauth://totp/...` URI.
pub fn parse(input: &str) -> Result<TotpConfig, TotpError> {
    if input.len() > MAX_INPUT_LEN {
        return Err(TotpError::TooLong);
    }
    let trimmed = input.trim();
    // `get` (not slicing) so a multi-byte character straddling byte 10 cannot
    // cause a panic. Found by the property-based fuzzer (BUG-008).
    if trimmed.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
        parse_uri(trimmed)
    } else {
        Ok(TotpConfig {
            secret: normalize_secret(trimmed)?,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: String::new(),
            account: String::new(),
        })
    }
}

fn parse_uri(uri: &str) -> Result<TotpConfig, TotpError> {
    let url = Url::parse(uri).map_err(|_| TotpError::InvalidUri("not a valid URI"))?;
    if url.scheme() != "otpauth" {
        return Err(TotpError::InvalidUri("scheme must be otpauth"));
    }
    match url.host_str().map(str::to_ascii_lowercase).as_deref() {
        Some("totp") => {}
        Some("hotp") => return Err(TotpError::InvalidUri("counter-based (HOTP) codes are not supported")),
        _ => return Err(TotpError::InvalidUri("type must be totp")),
    }

    // Label: "Issuer:account" or "account".
    let raw_label = url.path().trim_start_matches('/');
    let label = percent_decode(raw_label).ok_or(TotpError::InvalidUri("label is not valid UTF-8"))?;
    if label.chars().count() > MAX_LABEL_CHARS * 2 || has_control_chars(&label) {
        return Err(TotpError::InvalidUri("label is invalid"));
    }
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (i.trim().to_owned(), a.trim().to_owned()),
        None => (String::new(), label.trim().to_owned()),
    };

    let mut seen = HashSet::new();
    let mut secret = None;
    let mut issuer = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits = 6u8;
    let mut period = 30u32;
    for (key, value) in url.query_pairs() {
        let key = key.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return Err(TotpError::InvalidUri("duplicate parameter"));
        }
        match key.as_str() {
            "secret" => secret = Some(normalize_secret(&value)?),
            "issuer" => issuer = Some(value.trim().to_owned()),
            "algorithm" => {
                algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => return Err(TotpError::InvalidUri("unsupported algorithm")),
                }
            }
            "digits" => {
                digits = value
                    .parse::<u8>()
                    .ok()
                    .filter(|d| (6..=8).contains(d))
                    .ok_or(TotpError::InvalidUri("digits must be 6, 7 or 8"))?;
            }
            "period" => {
                period = value
                    .parse::<u32>()
                    .ok()
                    .filter(|p| (15..=300).contains(p))
                    .ok_or(TotpError::InvalidUri("period must be between 15 and 300 seconds"))?;
            }
            // Other parameters (image, color, ...) carry no security meaning; ignore them.
            _ => {}
        }
    }

    let secret = secret.ok_or(TotpError::InvalidUri("missing secret"))?;
    let issuer = issuer.unwrap_or(label_issuer);
    if issuer.chars().count() > MAX_LABEL_CHARS
        || account.chars().count() > MAX_LABEL_CHARS
        || has_control_chars(&issuer)
    {
        return Err(TotpError::InvalidUri("issuer or account is invalid"));
    }
    Ok(TotpConfig { secret, algorithm, digits, period, issuer, account })
}

/// Minimal strict percent-decoding for the label (UTF-8 only).
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hmac_digest(algorithm: TotpAlgorithm, key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
    // `new_from_slice` accepts any key length for HMAC, so these cannot fail.
    let out = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<sha2::Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
    };
    Zeroizing::new(out)
}

/// Computes the code for `unix_time` (seconds since the epoch).
pub fn generate(config: &TotpConfig, unix_time: u64) -> Result<TotpCode, TotpError> {
    if !(6..=8).contains(&config.digits) || !(15..=300).contains(&config.period) {
        return Err(TotpError::InvalidUri("stored configuration is out of range"));
    }
    let key = Zeroizing::new(
        lenient_base32().decode(config.secret.expose().as_bytes()).map_err(|_| TotpError::InvalidSecret)?,
    );
    let period = u64::from(config.period);
    let counter = unix_time / period;
    let digest = hmac_digest(config.algorithm, &key, &counter.to_be_bytes());

    // RFC 4226 dynamic truncation.
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let bin = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u32.pow(u32::from(config.digits));
    let code = format!("{:0width$}", bin % modulus, width = usize::from(config.digits));
    let remaining = period - (unix_time % period);
    Ok(TotpCode {
        code: SecretString::new(code),
        remaining_secs: u32::try_from(remaining).unwrap_or(config.period),
        period: config.period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE32;

    fn cfg(seed: &[u8], algorithm: TotpAlgorithm) -> TotpConfig {
        TotpConfig {
            secret: SecretString::new(BASE32.encode(seed).trim_end_matches('=').to_owned()),
            algorithm,
            digits: 8,
            period: 30,
            issuer: String::new(),
            account: String::new(),
        }
    }

    /// RFC 6238 Appendix B test vectors.
    #[test]
    fn rfc6238_vectors() {
        let sha1 = cfg(b"12345678901234567890", TotpAlgorithm::Sha1);
        let sha256 = cfg(b"12345678901234567890123456789012", TotpAlgorithm::Sha256);
        let sha512 = cfg(b"1234567890123456789012345678901234567890123456789012345678901234", TotpAlgorithm::Sha512);
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (t, c1, c256, c512) in vectors {
            assert_eq!(generate(&sha1, t).unwrap().code.expose(), c1, "sha1 t={t}");
            assert_eq!(generate(&sha256, t).unwrap().code.expose(), c256, "sha256 t={t}");
            assert_eq!(generate(&sha512, t).unwrap().code.expose(), c512, "sha512 t={t}");
        }
    }

    #[test]
    fn remaining_seconds() {
        let c = cfg(b"12345678901234567890", TotpAlgorithm::Sha1);
        assert_eq!(generate(&c, 60).unwrap().remaining_secs, 30);
        assert_eq!(generate(&c, 89).unwrap().remaining_secs, 1);
    }

    #[test]
    fn parses_raw_secret_with_spaces_and_lowercase() {
        let c = parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(c.secret.expose(), "JBSWY3DPEHPK3PXP");
        assert_eq!((c.digits, c.period, c.algorithm), (6, 30, TotpAlgorithm::Sha1));
    }

    #[test]
    fn parses_full_uri() {
        let c = parse(
            "otpauth://totp/Example%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Co&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(c.issuer, "Example Co");
        assert_eq!(c.account, "alice@example.com");
        assert_eq!(c.algorithm, TotpAlgorithm::Sha256);
        assert_eq!((c.digits, c.period), (8, 60));
    }

    #[test]
    fn rejects_malicious_or_invalid_input() {
        let bad = [
            "",
            "not base32 !!!",
            "JBSW",                                                     // too short (<80 bits)
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",       // HOTP
            "otpauth://totp/x?issuer=a",                                // missing secret
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12",       // digits
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",        // digits
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",        // period
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=99999",    // period
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",   // algorithm
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBV", // duplicate
            "otpauth://totp/a%0Ab?secret=JBSWY3DPEHPK3PXP",             // control char in label
            "https://totp/x?secret=JBSWY3DPEHPK3PXP",                   // wrong scheme
        ];
        for b in bad {
            assert!(parse(b).is_err(), "should reject {b:?}");
        }
        assert_eq!(parse(&"A".repeat(MAX_INPUT_LEN + 1)).unwrap_err(), TotpError::TooLong);
    }

    /// Regression test for BUG-008: multi-byte UTF-8 around byte 10 used to panic.
    #[test]
    fn multibyte_input_does_not_panic() {
        for s in [
            "otpauth:/\u{e9}xx",
            "123456789\u{20ac}",
            "\u{1f600}\u{1f600}\u{1f600}",
            "otpauth://totp/\u{e9}?secret=JBSWY3DPEHPK3PXP",
        ] {
            let _ = parse(s);
        }
    }

    #[test]
    fn errors_do_not_echo_the_secret() {
        let err = parse("otpauth://totp/x?secret=SECRETSECRET!!&digits=6").unwrap_err();
        assert!(!err.to_string().contains("SECRETSECRET"));
        let dbg = format!("{:?}", parse("JBSWY3DPEHPK3PXP").unwrap());
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
    }
}
