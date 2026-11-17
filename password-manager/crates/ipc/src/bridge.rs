//! Browser-extension protocol.
//!
//! ```text
//! Chrome extension ──Native Messaging (4-byte length + JSON)──► aegis-native-host
//!        aegis-native-host ──local IPC (one JSON line)──► desktop app
//! ```
//!
//! The local IPC channel is a per-user Unix socket on Linux and a per-user
//! named pipe (owner-only ACL, local clients only) on Windows.
//!
//! Only the commands in [`ExtensionRequest`] exist – there is no generic
//! "run command" or file access. Secrets never travel over this channel:
//! "copy" asks the desktop app to place the value on the OS clipboard itself
//! (with history exclusion and auto-clear), and only after the user approved
//! the requesting site in the desktop app.

use serde::{Deserialize, Serialize};

use crate::origin::Origin;

/// Maximum request size accepted on either hop.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Maximum response size.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Maximum number of matches returned for one site.
pub const MAX_MATCHES: usize = 50;
/// Protocol version.
pub const PROTOCOL_VERSION: u8 = 1;
/// Chrome extension id, pinned by the public key in the extension manifest.
pub const EXTENSION_ID: &str = "kkgaonpmmpjopbglpcdheefnpmcclbbd";
/// Firefox add-on id, pinned by `browser_specific_settings.gecko.id` in the
/// Firefox extension manifest and by `allowed_extensions` in the host manifest.
pub const FIREFOX_EXTENSION_ID: &str = "aegis-vault@aegis-vault.local";
/// Native messaging host name registered with the browser.
pub const NATIVE_HOST_NAME: &str = "com.aegis_vault.bridge";
/// File name of the native host binary (installed next to the desktop app),
/// without the platform's executable suffix.
pub const NATIVE_HOST_BINARY: &str = "aegis-native-host";
/// File name of the desktop app binary, without the executable suffix.
pub const DESKTOP_APP_BINARY: &str = "aegis-vault";

/// Platform file name of the native host (`aegis-native-host.exe` on Windows).
pub fn native_host_file_name() -> String {
    format!("{NATIVE_HOST_BINARY}{}", std::env::consts::EXE_SUFFIX)
}

/// Platform file name of the desktop app (`aegis-vault.exe` on Windows).
pub fn desktop_app_file_name() -> String {
    format!("{DESKTOP_APP_BINARY}{}", std::env::consts::EXE_SUFFIX)
}

/// Name of the desktop app's bridge pipe on Windows. It contains the user's
/// SID, so every account gets its own pipe; the pipe's ACL additionally grants
/// access to that SID only. Returns `None` for anything that is not a
/// well-formed SID string (so a caller can never inject path characters).
pub fn pipe_name(user_sid: &str) -> Option<String> {
    let well_formed = user_sid.len() <= 184
        && user_sid.starts_with("S-1-")
        && user_sid[2..].split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    well_formed.then(|| format!(r"\\.\pipe\aegis-vault-bridge-{user_sid}"))
}

/// The only Chrome caller origin the native host accepts.
pub fn allowed_caller_origin() -> String {
    format!("chrome-extension://{EXTENSION_ID}/")
}

/// Whether the browser that started the native host named the pinned
/// extension. `args` are the process arguments after the program name:
/// * Chrome, Edge, Brave: `<caller origin> [--parent-window=<handle>]`;
/// * Firefox: `<path of the host manifest> <add-on id>`.
///
/// The browser already enforces `allowed_origins` / `allowed_extensions` in
/// the host manifest; this is a second, independent check inside the host.
pub fn caller_is_allowed<S: AsRef<str>>(args: &[S]) -> bool {
    let chrome = args.first().is_some_and(|a| a.as_ref() == allowed_caller_origin());
    let firefox = args.len() >= 2 && args.iter().skip(1).any(|a| a.as_ref() == FIREFOX_EXTENSION_ID);
    chrome || firefox
}

/// Location of the desktop app's bridge socket: a per-user, owner-only
/// runtime directory (`$XDG_RUNTIME_DIR/aegis-vault/bridge.sock`).
/// Returns `None` where no private runtime directory exists.
pub fn socket_path() -> Option<std::path::PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")?;
    let base = std::path::PathBuf::from(runtime);
    if !base.is_absolute() {
        return None;
    }
    Some(base.join("aegis-vault").join("bridge.sock"))
}

/// Field the extension may ask the desktop app to copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyField {
    /// Username.
    Username,
    /// Password.
    Password,
    /// Current TOTP code.
    Totp,
}

/// Allow-listed extension commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum ExtensionRequest {
    /// Liveness check. (Empty struct variants – not unit variants – so that
    /// `deny_unknown_fields` is enforced for them too.)
    Ping {},
    /// Locked/unlocked status.
    Status {},
    /// Logins whose URL exactly matches `origin` (titles + usernames only).
    ListMatches {
        /// Page origin, e.g. `https://github.com`.
        origin: String,
    },
    /// Ask the desktop app to copy one field of one matching login.
    CopyField {
        /// Page origin; the credential must match it.
        origin: String,
        /// Credential id from a previous `LIST_MATCHES`.
        id: String,
        /// Field to copy.
        field: CopyField,
    },
    /// Lock the vault.
    Lock {},
}

impl ExtensionRequest {
    /// Parses and validates a raw JSON request.
    pub fn parse(bytes: &[u8]) -> Result<Self, BridgeErrorCode> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(BridgeErrorCode::Invalid);
        }
        let req: ExtensionRequest = serde_json::from_slice(bytes).map_err(|_| BridgeErrorCode::Invalid)?;
        req.validate()?;
        Ok(req)
    }

    /// Validates field contents (origins, ids).
    pub fn validate(&self) -> Result<(), BridgeErrorCode> {
        match self {
            ExtensionRequest::ListMatches { origin } => {
                Origin::parse(origin).map_err(|_| BridgeErrorCode::Invalid)?;
            }
            ExtensionRequest::CopyField { origin, id, .. } => {
                Origin::parse(origin).map_err(|_| BridgeErrorCode::Invalid)?;
                let id_ok = id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                if !id_ok {
                    return Err(BridgeErrorCode::Invalid);
                }
            }
            ExtensionRequest::Ping {} | ExtensionRequest::Status {} | ExtensionRequest::Lock {} => {}
        }
        Ok(())
    }
}

/// Envelope sent from the native host to the desktop app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeEnvelope {
    /// Protocol version.
    pub v: u8,
    /// The validated request.
    pub request: ExtensionRequest,
}

/// One matching login (no secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeMatch {
    /// Credential id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// Whether a TOTP code is available.
    pub has_totp: bool,
}

/// Successful results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BridgeResult {
    /// Reply to PING.
    Pong {
        /// Protocol version.
        version: u8,
    },
    /// Reply to STATUS.
    Status {
        /// Vault locked?
        locked: bool,
    },
    /// Reply to LIST_MATCHES.
    Matches {
        /// Matching logins.
        matches: Vec<BridgeMatch>,
    },
    /// Reply to COPY_FIELD.
    Copied {
        /// Seconds until the clipboard is cleared.
        clears_in_secs: u32,
    },
    /// Reply to LOCK.
    Locked,
}

/// Error codes (never carry secrets).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeErrorCode {
    /// Vault locked.
    Locked,
    /// Bridge disabled in settings.
    Disabled,
    /// The user denied (or did not answer) the approval prompt.
    Denied,
    /// No such credential for this site.
    NotFound,
    /// Malformed request.
    Invalid,
    /// Too many requests.
    RateLimited,
    /// Desktop app not reachable.
    Unavailable,
    /// Internal error.
    Internal,
}

impl BridgeErrorCode {
    /// User-facing message for the extension popup.
    pub fn message(self) -> &'static str {
        match self {
            BridgeErrorCode::Locked => "Aegis Vault is locked. Unlock it in the desktop app.",
            BridgeErrorCode::Disabled => "Browser access is turned off in Aegis Vault settings.",
            BridgeErrorCode::Denied => "The request was not approved in Aegis Vault.",
            BridgeErrorCode::NotFound => "No matching login for this site.",
            BridgeErrorCode::Invalid => "The request was rejected as invalid.",
            BridgeErrorCode::RateLimited => "Too many requests. Please wait a moment.",
            BridgeErrorCode::Unavailable => "Aegis Vault is not running, or browser access is not enabled.",
            BridgeErrorCode::Internal => "Something went wrong in Aegis Vault.",
        }
    }
}

/// Response from the desktop app (forwarded verbatim to the extension).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum BridgeResponse {
    /// Success.
    Ok {
        /// Result.
        result: BridgeResult,
    },
    /// Failure.
    Error {
        /// Code.
        code: BridgeErrorCode,
        /// Message.
        message: String,
    },
}

impl BridgeResponse {
    /// Builds an error response with the standard message.
    pub fn error(code: BridgeErrorCode) -> Self {
        BridgeResponse::Error { code, message: code.message().to_owned() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_names_accept_only_well_formed_sids() {
        assert_eq!(
            pipe_name("S-1-5-21-1004336348-1177238915-682003330-1001").as_deref(),
            Some(r"\\.\pipe\aegis-vault-bridge-S-1-5-21-1004336348-1177238915-682003330-1001")
        );
        for bad in ["", "S-1-", "S-1-5-", "S-1-5-x", "S-1-5\\..\\x", "S-1-5-21/../x", "X-1-5-21", "S-1-5--1"] {
            assert_eq!(pipe_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn platform_file_names_use_the_exe_suffix() {
        assert!(native_host_file_name().starts_with(NATIVE_HOST_BINARY));
        assert!(desktop_app_file_name().ends_with(std::env::consts::EXE_SUFFIX));
    }

    #[test]
    fn parses_allowlisted_commands() {
        assert_eq!(ExtensionRequest::parse(br#"{"type":"PING"}"#).unwrap(), ExtensionRequest::Ping {});
        assert_eq!(serde_json::to_string(&ExtensionRequest::Lock {}).unwrap(), r#"{"type":"LOCK"}"#);
        let r = ExtensionRequest::parse(
            br#"{"type":"COPY_FIELD","origin":"https://github.com","id":"0123456789abcdef0123456789abcdef","field":"password"}"#,
        )
        .unwrap();
        assert!(matches!(r, ExtensionRequest::CopyField { field: CopyField::Password, .. }));
    }

    #[test]
    fn rejects_unknown_commands_fields_and_bad_values() {
        let bad: [&[u8]; 9] = [
            br#"{"type":"EXEC","cmd":"rm -rf /"}"#,
            br#"{"type":"GET_ALL"}"#,
            br#"{"type":"PING","extra":1}"#,
            br#"{"type":"LIST_MATCHES"}"#,
            br#"{"type":"LIST_MATCHES","origin":"http://bank.com"}"#,
            br#"{"type":"LIST_MATCHES","origin":"javascript:alert(1)"}"#,
            br#"{"type":"COPY_FIELD","origin":"https://a.com","id":"../../etc","field":"password"}"#,
            br#"{"type":"COPY_FIELD","origin":"https://a.com","id":"0123456789abcdef0123456789abcdef","field":"master_key"}"#,
            br#"not json"#,
        ];
        for b in bad {
            assert!(ExtensionRequest::parse(b).is_err(), "{}", String::from_utf8_lossy(b));
        }
        let huge = format!(r#"{{"type":"LIST_MATCHES","origin":"https://{}.com"}}"#, "a".repeat(MAX_REQUEST_BYTES));
        assert_eq!(ExtensionRequest::parse(huge.as_bytes()).unwrap_err(), BridgeErrorCode::Invalid);
    }

    #[test]
    fn caller_check_accepts_only_the_pinned_extensions() {
        let chrome = allowed_caller_origin();
        assert!(caller_is_allowed(&[chrome.as_str()]));
        assert!(caller_is_allowed(&[chrome.as_str(), "--parent-window=1234"]));
        let manifest = "/home/u/.mozilla/native-messaging-hosts/com.aegis_vault.bridge.json";
        assert!(caller_is_allowed(&[manifest, FIREFOX_EXTENSION_ID]));
        assert!(caller_is_allowed(&[
            r"C:\Users\u\AegisVault\firefox\com.aegis_vault.bridge.json",
            FIREFOX_EXTENSION_ID
        ]));

        let none: [&str; 0] = [];
        assert!(!caller_is_allowed(&none));
        assert!(!caller_is_allowed(&[""]));
        assert!(!caller_is_allowed(&["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]));
        assert!(!caller_is_allowed(&["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", chrome.as_str()]));
        assert!(!caller_is_allowed(&[FIREFOX_EXTENSION_ID])); // id without a manifest path
        assert!(!caller_is_allowed(&[manifest, "other@example.com"]));
        assert!(!caller_is_allowed(&[manifest, "aegis-vault@aegis-vault.local.evil"]));
        assert!(!caller_is_allowed(&[manifest]));
    }

    #[test]
    fn response_roundtrip() {
        let r = BridgeResponse::Ok {
            result: BridgeResult::Matches {
                matches: vec![BridgeMatch {
                    id: "0123456789abcdef0123456789abcdef".into(),
                    title: "GitHub".into(),
                    username: "alice".into(),
                    has_totp: true,
                }],
            },
        };
        let s = serde_json::to_vec(&r).unwrap();
        assert_eq!(serde_json::from_slice::<BridgeResponse>(&s).unwrap(), r);
        let e = BridgeResponse::error(BridgeErrorCode::Locked);
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"status\":\"error\""));
    }
}
