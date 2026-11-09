use serde::Serialize;

/// Machine-readable error codes returned to the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The vault is locked; the operation needs an unlocked vault.
    Locked,
    /// No vault exists yet.
    NoVault,
    /// A vault already exists.
    VaultExists,
    /// Wrong master password or recovery key.
    WrongPassword,
    /// Too many failed attempts; wait `retry_after_ms`.
    RateLimited,
    /// The vault (or backup) failed its integrity check.
    Tampered,
    /// The vault file is damaged / not a vault file.
    Damaged,
    /// Created by an unsupported version.
    Unsupported,
    /// A field failed validation (`field` says which).
    InvalidInput,
    /// The proposed master password is too weak (`strength` explains why).
    WeakPassword,
    /// Password and confirmation differ.
    Mismatch,
    /// Item not found.
    NotFound,
    /// Another instance is running.
    Busy,
    /// Filesystem problem.
    Io,
    /// The user cancelled a dialog.
    Cancelled,
    /// Recovery key is malformed or has a typo.
    RecoveryKeyInvalid,
    /// A size or count limit was reached.
    LimitReached,
    /// Feature not available on this platform.
    NotSupported,
    /// The change weakens protection: repeat with the current master password.
    PasswordRequired,
    /// Unexpected internal error (details are never exposed).
    Internal,
}

/// Error object serialised to the UI. `message` is always a safe,
/// human-readable sentence; it never contains secrets or internals.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorDto {
    /// Error category.
    pub code: ErrorCode,
    /// User-facing message.
    pub message: String,
    /// When rate limited: milliseconds until the next attempt is allowed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// When invalid input: the offending field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// When a password is too weak: the strength analysis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strength: Option<Box<crate::dto::StrengthDto>>,
}

impl ErrorDto {
    /// Creates an error with a message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), retry_after_ms: None, field: None, strength: None }
    }

    /// Generic internal error.
    pub fn internal() -> Self {
        Self::new(ErrorCode::Internal, "Something went wrong. Your vault has not been changed.")
    }

    /// Locked-vault error.
    pub fn locked() -> Self {
        Self::new(ErrorCode::Locked, "The vault is locked.")
    }
}

impl std::fmt::Display for ErrorDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ErrorDto {}
