//! Error types and stable machine-readable error codes for `libarchiver`.

#![forbid(unsafe_code)]

use std::fmt;

#[cfg(feature = "nsh")]
use nsh_core::element::{JsError, codes};

/// Convenient result alias for `libarchiver` operations.
pub type Result<T> = std::result::Result<T, ArchiveError>;

/// Error returned by `libarchiver` and `nsh-archive` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    /// Caller supplied an invalid argument, path, recipient, identity, or option combination.
    InvalidArgument(String),
    /// Requested archive, source file, or archive entry does not exist.
    NotFound(String),
    /// Archive format could not be detected or is not supported for the requested operation.
    UnsupportedFormat(String),
    /// Entry path attempted Zip Slip, absolute path write, drive prefix escape, or symlink escape.
    PathTraversal(String),
    /// Archive contained a symlink or hardlink blocked by the active [`crate::SymlinkPolicy`].
    SymlinkDenied(String),
    /// Decompression ratio or streaming expansion exceeded bomb-defense limits.
    BombDetected(String),
    /// Entry count, single-entry size, or total extracted size exceeded configured limits.
    LimitExceeded(String),
    /// Archive or entry is encrypted and requires a password or identity.
    PasswordRequired(String),
    /// Supplied password, passphrase, or identity could not decrypt the archive or payload.
    InvalidPassword(String),
    /// Cryptographic operation (key parsing, `age` encryption/decryption, or AEAD verification) failed.
    Crypto(String),
    /// Archive structure, header, checksum, or compressed stream is malformed or truncated.
    CorruptArchive(String),
    /// Underlying filesystem I/O error.
    Io(String),
    /// Host or NSH capability sandbox refused access.
    AccessDenied {
        /// Human-readable refusal reason.
        message: String,
        /// Capability category (`"fs.read"`, `"fs.write"`, or `"application"`).
        capability: String,
        /// Denied path or operation target.
        target: String,
    },
    /// Operation is unavailable on the current platform or runtime.
    Unsupported(String),
}

impl ArchiveError {
    /// Returns a stable, machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "EINVAL",
            Self::NotFound(_) => "ENOENT",
            Self::UnsupportedFormat(_) => "ERR_UNSUPPORTED_FORMAT",
            Self::PathTraversal(_) => "ERR_PATH_TRAVERSAL",
            Self::SymlinkDenied(_) => "ERR_SYMLINK_DENIED",
            Self::BombDetected(_) => "ERR_BOMB_DETECTED",
            Self::LimitExceeded(_) => "ERR_LIMIT_EXCEEDED",
            Self::PasswordRequired(_) => "ERR_PASSWORD_REQUIRED",
            Self::InvalidPassword(_) => "ERR_INVALID_PASSWORD",
            Self::Crypto(_) => "ERR_CRYPTO",
            Self::CorruptArchive(_) => "ERR_CORRUPT_ARCHIVE",
            Self::Io(_) => "EIO",
            Self::AccessDenied { .. } => "ERR_ACCESS_DENIED",
            Self::Unsupported(_) => "ERR_UNSUPPORTED",
        }
    }
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg)
            | Self::NotFound(msg)
            | Self::UnsupportedFormat(msg)
            | Self::PathTraversal(msg)
            | Self::SymlinkDenied(msg)
            | Self::BombDetected(msg)
            | Self::LimitExceeded(msg)
            | Self::PasswordRequired(msg)
            | Self::InvalidPassword(msg)
            | Self::Crypto(msg)
            | Self::CorruptArchive(msg)
            | Self::Io(msg)
            | Self::Unsupported(msg) => f.write_str(msg),
            Self::AccessDenied { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<std::io::Error> for ArchiveError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::NotFound => Self::NotFound(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

#[cfg(feature = "nsh")]
impl From<ArchiveError> for JsError {
    fn from(error: ArchiveError) -> Self {
        let code = error.code();
        match error {
            ArchiveError::AccessDenied {
                message,
                capability,
                target,
            } => JsError::access_denied(message, &capability, target),
            ArchiveError::InvalidArgument(msg) => JsError::Type(msg).with_code(code),
            ArchiveError::Unsupported(msg) => JsError::Error(msg).with_code(codes::UNAVAILABLE),
            other => JsError::Error(other.to_string()).with_code(code),
        }
    }
}
