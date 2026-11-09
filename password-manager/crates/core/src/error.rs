use std::time::Duration;

use aegis_auth::{DeviceUnlockDenied, PolicyError, RecoveryKeyError};
use aegis_backup::{BackupError, ImportError};
use aegis_crypto::CryptoError;
use aegis_ipc::{ErrorCode, ErrorDto};
use aegis_password::GeneratorError;
use aegis_vault::VaultError;

use crate::convert::strength_dto;

/// Errors from the vault service. Converted to [`ErrorDto`] at the IPC
/// boundary; no variant carries secret data.
#[derive(Debug)]
pub enum CoreError {
    /// Vault is locked.
    Locked,
    /// No vault exists.
    NoVault,
    /// A vault already exists.
    VaultExists,
    /// Wrong password / recovery key; `retry_after` until the next attempt.
    WrongPassword {
        /// Required wait.
        retry_after: Duration,
    },
    /// Throttled.
    RateLimited {
        /// Required wait.
        retry_after: Duration,
    },
    /// The vault opened with the right key but failed authentication.
    Tampered,
    /// Structurally invalid vault/backup file.
    Damaged,
    /// Unsupported version.
    Unsupported,
    /// Invalid field.
    Invalid(&'static str),
    /// Master password policy violation.
    Policy(PolicyError),
    /// Recovery key malformed.
    RecoveryKey(RecoveryKeyError),
    /// Unknown id.
    NotFound,
    /// Another instance is running.
    Busy,
    /// Filesystem error.
    Io,
    /// Size/count limit reached.
    LimitReached,
    /// CSV import problem.
    Import(ImportError),
    /// Refused backup destination.
    BackupDestination,
    /// Generator policy problem.
    Generator(GeneratorError),
    /// The browser bridge is disabled.
    BridgeDisabled,
    /// The site has not been approved for the bridge.
    NotApproved,
    /// Device unlock refused: the master password is required now.
    DeviceUnlockDenied(DeviceUnlockDenied),
    /// The biometric / security-key check failed or was cancelled.
    BiometricRejected,
    /// No biometric / security-key provider on this computer.
    BiometricUnavailable,
    /// The change weakens protection and needs the current master password.
    PasswordRequired,
    /// Internal error.
    Internal,
}

/// User-facing reason why the master password is required.
pub fn device_denied_message(reason: DeviceUnlockDenied) -> &'static str {
    match reason {
        DeviceUnlockDenied::PasswordRequiredAfterTimeout => {
            "Enter your master password – it is required at least every 72 hours."
        }
        DeviceUnlockDenied::PasswordRequiredAfterRestart => {
            "Enter your master password – it is required after the computer restarts."
        }
        DeviceUnlockDenied::TooManyFailures => "Biometric unlock failed too many times. Enter your master password.",
    }
}

impl From<VaultError> for CoreError {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::Format(_) => CoreError::Damaged,
            VaultError::UnsupportedVersion => CoreError::Unsupported,
            VaultError::WrongKey => CoreError::WrongPassword { retry_after: Duration::ZERO },
            VaultError::Integrity => CoreError::Tampered,
            VaultError::TooLarge => CoreError::LimitReached,
            VaultError::Invalid(f) => CoreError::Invalid(f),
            VaultError::Io(_) => CoreError::Io,
            VaultError::Busy => CoreError::Busy,
            VaultError::Crypto(_) => CoreError::Internal,
        }
    }
}

impl From<CryptoError> for CoreError {
    fn from(_: CryptoError) -> Self {
        CoreError::Internal
    }
}

impl From<BackupError> for CoreError {
    fn from(e: BackupError) -> Self {
        match e {
            BackupError::WouldOverwriteVault => CoreError::BackupDestination,
            BackupError::Vault(v) => v.into(),
        }
    }
}

impl From<GeneratorError> for CoreError {
    fn from(e: GeneratorError) -> Self {
        CoreError::Generator(e)
    }
}

fn secs(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

impl From<CoreError> for ErrorDto {
    fn from(e: CoreError) -> Self {
        use ErrorCode as C;
        match e {
            CoreError::Locked => ErrorDto::locked(),
            CoreError::NoVault => ErrorDto::new(C::NoVault, "No vault exists yet."),
            CoreError::VaultExists => ErrorDto::new(C::VaultExists, "A vault already exists on this computer."),
            CoreError::WrongPassword { retry_after } => {
                let mut d = if retry_after.is_zero() {
                    ErrorDto::new(C::WrongPassword, "That password is not correct.")
                } else {
                    ErrorDto::new(
                        C::WrongPassword,
                        format!("That password is not correct. You can try again in {} seconds.", secs(retry_after)),
                    )
                };
                d.retry_after_ms = Some(u64::try_from(retry_after.as_millis()).unwrap_or(u64::MAX));
                d
            }
            CoreError::RateLimited { retry_after } => {
                let mut d = ErrorDto::new(
                    C::RateLimited,
                    format!("Too many failed attempts. Please wait {} seconds before trying again.", secs(retry_after)),
                );
                d.retry_after_ms = Some(u64::try_from(retry_after.as_millis()).unwrap_or(u64::MAX));
                d
            }
            CoreError::Tampered => ErrorDto::new(
                C::Tampered,
                "The vault file failed its integrity check: it was modified or damaged. Nothing was decrypted.",
            ),
            CoreError::Damaged => ErrorDto::new(C::Damaged, "The file is damaged or is not an Aegis Vault file."),
            CoreError::Unsupported => {
                ErrorDto::new(C::Unsupported, "This file was created by a newer or unknown version of Aegis Vault.")
            }
            CoreError::Invalid(field) => {
                let mut d = ErrorDto::new(C::InvalidInput, format!("Please check the {field}."));
                d.field = Some(field.to_owned());
                d
            }
            CoreError::Policy(p) => match p {
                PolicyError::Mismatch => ErrorDto::new(C::Mismatch, "The two passwords do not match."),
                PolicyError::TooWeak(report) => {
                    let mut d = ErrorDto::new(
                        C::WeakPassword,
                        "This master password is too easy to guess. Try a passphrase of 4 or more random words.",
                    );
                    d.strength = Some(Box::new(strength_dto(&report)));
                    d
                }
                other => {
                    let mut d = ErrorDto::new(C::WeakPassword, format!("Master password rejected: {other}."));
                    d.field = Some("password".to_owned());
                    d
                }
            },
            CoreError::RecoveryKey(r) => ErrorDto::new(C::RecoveryKeyInvalid, r.to_string()),
            CoreError::NotFound => ErrorDto::new(C::NotFound, "That item no longer exists."),
            CoreError::Busy => ErrorDto::new(C::Busy, "Aegis Vault is already running in another window."),
            CoreError::Io => {
                ErrorDto::new(C::Io, "The file could not be read or written. Your vault has not been changed.")
            }
            CoreError::LimitReached => ErrorDto::new(C::LimitReached, "A size limit was reached."),
            CoreError::Import(i) => ErrorDto::new(C::InvalidInput, i.to_string()),
            CoreError::BackupDestination => ErrorDto::new(
                C::InvalidInput,
                "Choose a location outside the Aegis Vault data folder (for example a USB drive).",
            ),
            CoreError::Generator(g) => ErrorDto::new(C::InvalidInput, g.to_string()),
            CoreError::BridgeDisabled => ErrorDto::new(C::NotSupported, "Browser access is turned off."),
            CoreError::NotApproved => ErrorDto::new(C::Locked, "This website has not been approved."),
            CoreError::DeviceUnlockDenied(reason) => {
                let mut d = ErrorDto::new(C::InvalidInput, device_denied_message(reason));
                d.field = Some("master_password".to_owned());
                d
            }
            CoreError::BiometricRejected => {
                ErrorDto::new(C::WrongPassword, "Not recognised. Try again, or unlock with your master password.")
            }
            CoreError::BiometricUnavailable => {
                ErrorDto::new(C::NotSupported, "Biometric unlock is not available on this computer.")
            }
            CoreError::PasswordRequired => {
                let mut d = ErrorDto::new(C::PasswordRequired, "Enter your master password to confirm this change.");
                d.field = Some("master_password".to_owned());
                d
            }
            CoreError::Internal => ErrorDto::internal(),
        }
    }
}
