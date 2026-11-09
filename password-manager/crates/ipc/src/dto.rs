//! Data transfer objects for the desktop UI.
//!
//! Outbound objects deliberately omit secrets: lists and details never carry
//! passwords, notes or TOTP seeds. A secret only crosses to the UI through an
//! explicit "reveal" action, and copying never crosses at all – the Rust core
//! writes to the clipboard itself.

use aegis_crypto::SecretString;
use serde::{Deserialize, Serialize};

// ------------------------------------------------------------------ inbound

/// Create/update request for a credential.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CredentialInput {
    /// Title (required).
    pub title: String,
    /// Username / e-mail.
    pub username: String,
    /// New password. `None` on update keeps the current password.
    pub password: Option<SecretString>,
    /// Website URL.
    pub url: String,
    /// Secure notes. `None` on update keeps the current notes.
    pub notes: Option<SecretString>,
    /// Tags.
    pub tags: Vec<String>,
    /// TOTP: `None` keeps the current value, `Some("")` removes it,
    /// otherwise an `otpauth://` URI or base32 seed.
    pub totp: Option<SecretString>,
    /// Favourite flag.
    pub favorite: bool,
}

/// Which secret field to reveal or copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretField {
    /// Username (not secret, but copied through the same path).
    Username,
    /// Password.
    Password,
    /// Current TOTP code.
    Totp,
    /// Secure notes.
    Notes,
}

/// Settings update from the UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SettingsDto {
    /// Auto-lock timeout (s).
    pub auto_lock_secs: u32,
    /// Clipboard clear timeout (s).
    pub clipboard_clear_secs: u32,
    /// Lock when minimised.
    pub lock_on_minimize: bool,
    /// Lock when the OS session locks.
    pub lock_on_screen_lock: bool,
    /// Allow the browser extension bridge.
    pub extension_bridge_enabled: bool,
}

// ------------------------------------------------------------------ outbound

/// Vault lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    /// No vault file yet.
    NoVault,
    /// Vault exists and is locked.
    Locked,
    /// Vault is unlocked.
    Unlocked,
    /// Vault file exists but cannot be parsed.
    Damaged,
}

/// Biometric availability for the UI.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricDto {
    /// Whether biometric unlock can be offered.
    pub available: bool,
    /// Explanation shown to the user.
    pub reason: String,
}

/// Overall application status.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    /// Lifecycle state.
    pub state: VaultState,
    /// Milliseconds before another unlock attempt is allowed.
    pub retry_after_ms: u64,
    /// Consecutive failed unlock attempts.
    pub failed_attempts: u32,
    /// The attempt counter was missing/damaged and a safety delay applies.
    pub counter_reset_detected: bool,
    /// A previous generation of the vault exists (offered when damaged).
    pub has_previous_version: bool,
    /// Biometric status.
    pub biometric: BiometricDto,
    /// Whether the browser bridge is supported on this platform.
    pub bridge_supported: bool,
}

/// Result of a successful unlock.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockResult {
    /// Failed attempts since the previous successful unlock.
    pub failed_attempts_since_last_unlock: u32,
    /// The vault on disk is older than the last one opened on this device.
    pub rollback_detected: bool,
}

/// Result of creating/re-keying a vault: the one-time recovery key.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryKeyDto {
    /// Formatted recovery key; shown once and never stored.
    pub recovery_key: SecretString,
}

/// Password strength summary.
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StrengthDto {
    /// 0–4.
    pub score: u8,
    /// Estimated offline crack time (slow hash).
    pub crack_time: String,
    /// Main warning.
    pub warning: Option<String>,
    /// Suggestions.
    pub suggestions: Vec<String>,
    /// log10(guesses).
    pub guesses_log10: f64,
    /// Length in characters.
    pub length: usize,
}

/// One row in the credential list (no secrets).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSummary {
    /// Opaque id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// URL.
    pub url: String,
    /// Host extracted from the URL, for display.
    pub host: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Favourite flag.
    pub favorite: bool,
    /// TOTP configured.
    pub has_totp: bool,
    /// Password non-empty.
    pub has_password: bool,
    /// Password strength score (0–4), if a password is set.
    pub strength_score: Option<u8>,
    /// Password used by another entry too.
    pub reused: bool,
    /// Last update (UNIX s).
    pub updated_at: i64,
}

/// TOTP metadata (no seed).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpInfo {
    /// Issuer.
    pub issuer: String,
    /// Account.
    pub account: String,
    /// Digits.
    pub digits: u8,
    /// Period (s).
    pub period: u32,
    /// Algorithm name.
    pub algorithm: String,
}

/// Credential detail (still no secrets).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialDetail {
    /// Summary fields.
    #[serde(flatten)]
    pub summary: CredentialSummary,
    /// Created (UNIX s).
    pub created_at: i64,
    /// Password last changed (UNIX s).
    pub password_changed_at: i64,
    /// Notes present.
    pub has_notes: bool,
    /// TOTP metadata.
    pub totp: Option<TotpInfo>,
    /// Strength analysis of the password.
    pub strength: Option<StrengthDto>,
    /// Titles of other entries sharing this password.
    pub reused_with: Vec<String>,
    /// Number of retired passwords kept.
    pub password_history_count: usize,
}

/// A revealed secret value.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevealedSecret {
    /// The value.
    pub value: SecretString,
    /// For TOTP: seconds until the code changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u32>,
}

/// Result of a clipboard copy performed by the Rust core.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyResult {
    /// Seconds until the clipboard is cleared.
    pub clears_in_secs: u32,
}

/// A generated password/passphrase.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedDto {
    /// The value.
    pub value: SecretString,
    /// Entropy (bits).
    pub entropy_bits: f64,
    /// zxcvbn strength.
    pub strength: StrengthDto,
}

/// Vault health overview.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityReport {
    /// Number of credentials.
    pub total: usize,
    /// Weak passwords (score ≤ 2).
    pub weak: Vec<ReportItem>,
    /// Groups of entries sharing one password.
    pub reused_groups: Vec<Vec<ReportItem>>,
    /// Passwords unchanged for over a year.
    pub old: Vec<ReportItem>,
    /// Entries without a stored 2FA (TOTP) secret.
    pub without_totp: usize,
    /// Entries without a password.
    pub empty_passwords: Vec<ReportItem>,
    /// 0–100 overall score.
    pub score: u8,
}

/// Reference to a credential in a report.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportItem {
    /// Id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
}

/// A non-secret audit-log entry.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDto {
    /// UNIX time.
    pub at: i64,
    /// Event kind (snake_case).
    pub kind: String,
    /// Detail.
    pub detail: String,
}

/// A device (biometric / security-key) unlock slot. No secrets.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSlotDto {
    /// Slot id (hex).
    pub id: String,
    /// Provider kind, e.g. `windows-hello`.
    pub kind: String,
    /// User label.
    pub label: String,
    /// Creation time (UNIX seconds).
    pub created_at: i64,
}

/// What the unlock screen and settings need to offer device unlock.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceUnlockInfo {
    /// Slots usable with this computer's provider.
    pub slots: Vec<DeviceSlotDto>,
    /// If device unlock is currently refused: why (the master password is required).
    pub password_required_reason: Option<String>,
}

/// CSV import preview (no passwords).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    /// Detected source format.
    pub format: String,
    /// Display name of the selected file.
    pub file_name: String,
    /// Rows that will be imported.
    pub rows: Vec<ImportRowPreview>,
    /// Rows skipped (invalid/duplicate) with reasons.
    pub skipped: Vec<String>,
    /// Non-fatal warnings (e.g. formula-like cells).
    pub warnings: Vec<String>,
}

/// One importable row (no password).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportRowPreview {
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// URL.
    pub url: String,
    /// Has a password.
    pub has_password: bool,
    /// Has TOTP.
    pub has_totp: bool,
    /// Already exists in the vault (same URL host + username).
    pub duplicate: bool,
}

/// Outcome of an import.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportOutcome {
    /// Entries added.
    pub added: usize,
    /// Entries skipped as duplicates.
    pub skipped_duplicates: usize,
}

/// A pending browser-extension approval request.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeApprovalRequest {
    /// Request id.
    pub request_id: String,
    /// Requesting website origin.
    pub origin: String,
    /// What the extension wants to do.
    pub action: String,
    /// Credential title, when known.
    pub credential_title: Option<String>,
}
