use aegis_crypto::CryptoError;
use thiserror::Error;

/// Vault errors. Messages are safe to show to users: they never include
/// secrets, plaintext or cryptographic internals.
#[derive(Debug, Error)]
pub enum VaultError {
    /// The file is not structurally a valid vault (truncated, garbage, bad header, ...).
    #[error("the vault file is damaged or is not an Aegis Vault file")]
    Format(&'static str),
    /// The file declares a format version this build does not understand.
    #[error("the vault was created by an unsupported version of Aegis Vault")]
    UnsupportedVersion,
    /// The password/recovery key did not unwrap the vault key.
    #[error("the password or recovery key is incorrect")]
    WrongKey,
    /// The key slot opened but the payload failed authentication: the file was modified.
    #[error("the vault failed its integrity check and may have been tampered with")]
    Integrity,
    /// An input or stored value is larger than allowed.
    #[error("the data is larger than the allowed limit")]
    TooLarge,
    /// A field failed validation. Carries the field name only, never the value.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Filesystem error (kind only – paths may contain personal information).
    #[error("storage error: {0}")]
    Io(std::io::ErrorKind),
    /// Another instance holds the vault lock.
    #[error("Aegis Vault is already running")]
    Busy,
    /// Cryptographic failure other than authentication.
    #[error("cryptographic operation failed")]
    Crypto(CryptoError),
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e.kind())
    }
}

impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        VaultError::Crypto(e)
    }
}
