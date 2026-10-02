//! Web origins and credential matching for the browser bridge.
//!
//! Matching is **exact host + port**, after WHATWG URL parsing (which
//! lowercases and IDNA/punycode-encodes hosts). Consequences:
//! * `paypal.com.evil.com`, `evil.com/paypal.com`, `paypal.com@evil.com`
//!   and Unicode look-alikes (`pаypal.com` with a Cyrillic "а") never match
//!   `paypal.com`.
//! * Sub-domains are *not* treated as equivalent (`www.github.com` ≠
//!   `github.com`). This is intentionally strict; users store the exact login
//!   URL.
//! * Only `https` pages are served, plus `http` on loopback hosts for local
//!   development. A credential saved for `https` is never offered to `http`.

use std::fmt;

use url::{Host, Url};

/// Maximum accepted origin/URL length.
pub const MAX_ORIGIN_LEN: usize = 2048;

/// A validated web origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    secure: bool,
    host: String,
    port: Option<u16>,
}

/// Why an origin was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginError {
    /// Not a parseable URL / too long.
    Malformed,
    /// Scheme other than https (or http on loopback).
    InsecureScheme,
    /// Contains `user:pass@`.
    HasCredentials,
}

impl fmt::Display for OriginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OriginError::Malformed => "the page address is not valid",
            OriginError::InsecureScheme => "logins are only offered on secure (https) pages",
            OriginError::HasCredentials => "the page address contains embedded credentials",
        })
    }
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => *d == "localhost",
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

impl Origin {
    /// Parses a page URL or origin string.
    pub fn parse(input: &str) -> Result<Self, OriginError> {
        if input.is_empty() || input.len() > MAX_ORIGIN_LEN || input.chars().any(char::is_control) {
            return Err(OriginError::Malformed);
        }
        let url = Url::parse(input).map_err(|_| OriginError::Malformed)?;
        Self::from_url(&url, true)
    }

    fn from_url(url: &Url, strict_scheme: bool) -> Result<Self, OriginError> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(OriginError::HasCredentials);
        }
        let host = url.host().ok_or(OriginError::Malformed)?;
        let secure = match url.scheme() {
            "https" => true,
            "http" if !strict_scheme || is_loopback(&host) => false,
            "http" => return Err(OriginError::InsecureScheme),
            _ => return Err(OriginError::InsecureScheme),
        };
        let host = url.host_str().ok_or(OriginError::Malformed)?.to_ascii_lowercase();
        Ok(Self { secure, host, port: url.port() })
    }

    /// Host (lowercase, punycode).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Canonical serialisation, e.g. `https://github.com`.
    pub fn serialize(&self) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        match self.port {
            Some(p) => format!("{scheme}://{}:{p}", self.host),
            None => format!("{scheme}://{}", self.host),
        }
    }

    /// True if a credential stored with `stored_url` may be offered to this page.
    pub fn matches_credential(&self, stored_url: &str) -> bool {
        if stored_url.is_empty() || stored_url.len() > MAX_ORIGIN_LEN {
            return false;
        }
        let Ok(url) = Url::parse(stored_url) else {
            return false;
        };
        let Ok(stored) = Origin::from_url(&url, false) else {
            return false;
        };
        if stored.host != self.host || stored.port != self.port {
            return false;
        }
        // Never downgrade: an https credential is not offered to an http page.
        self.secure || !stored.secure
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.serialize())
    }
}

/// Display host of a stored URL ("" if none).
pub fn display_host(stored_url: &str) -> String {
    Url::parse(stored_url).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(page: &str, stored: &str) -> bool {
        Origin::parse(page).unwrap().matches_credential(stored)
    }

    #[test]
    fn exact_matches() {
        assert!(m("https://github.com/login", "https://github.com/"));
        assert!(m("https://GitHub.com", "https://github.com/session"));
        assert!(m("https://github.com", "http://github.com/")); // upgrade ok
        assert!(m("http://localhost:3000/x", "http://localhost:3000/"));
    }

    #[test]
    fn lookalikes_and_tricks_never_match() {
        let stored = "https://paypal.com/";
        for page in [
            "https://paypal.com.evil.com/",
            "https://evil.com/paypal.com",
            "https://evil.com/?u=https://paypal.com",
            "https://xpaypal.com/",
            "https://paypal.co/",
            "https://p\u{0430}ypal.com/", // Cyrillic a
            "https://www.paypal.com/",    // subdomain is not equivalent
            "https://paypal.com:8443/",   // different port
        ] {
            assert!(!m(page, stored), "{page} must not match");
        }
    }

    #[test]
    fn rejected_pages() {
        assert_eq!(Origin::parse("http://bank.com").unwrap_err(), OriginError::InsecureScheme);
        assert_eq!(Origin::parse("https://paypal.com@evil.com/").unwrap_err(), OriginError::HasCredentials);
        assert!(Origin::parse("javascript:alert(1)").is_err());
        assert!(Origin::parse("file:///etc/passwd").is_err());
        assert!(Origin::parse("chrome://settings").is_err());
        assert!(Origin::parse("").is_err());
        assert!(Origin::parse(&format!("https://{}.com", "a".repeat(5000))).is_err());
    }

    #[test]
    fn https_credentials_not_offered_to_http() {
        assert!(!m("http://localhost/", "https://localhost/"));
    }

    #[test]
    fn serialisation() {
        assert_eq!(Origin::parse("https://GitHub.com/a/b?c").unwrap().serialize(), "https://github.com");
        assert_eq!(Origin::parse("https://x.com:8443/").unwrap().serialize(), "https://x.com:8443");
    }
}
