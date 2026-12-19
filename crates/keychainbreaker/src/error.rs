//! The errors the library returns.

use std::borrow::Cow;
use std::fmt;
use std::path::PathBuf;

/// [`core::result::Result`] with this crate's [`enum@Error`] as the default error type.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// An error from opening, unlocking or reading a keychain.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The data does not start with the `kych` signature, so it is not a keychain.
    #[error("invalid keychain signature")]
    InvalidSignature,

    /// The keychain structure is malformed.
    #[error("parse failed: {0}")]
    ParseFailed(String),

    /// The password, entropy or master key does not decrypt the keychain.
    #[error("wrong key or password")]
    WrongKey,

    /// The entropy, or the property list holding it, is unusable.
    #[error("{0}")]
    InvalidEntropy(String),

    /// The keychain file could not be read.
    #[error("failed to read {}", .path.display())]
    Io {
        /// The file that could not be read.
        path: PathBuf,
        /// Why it could not be read.
        #[source]
        source: std::io::Error,
    },
}

/// Why an internal step failed, worded as in the Go reference. It becomes
/// [`Error::ParseFailed`] or the `error` field of a diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reason(Cow<'static, str>);

impl From<&'static str> for Reason {
    fn from(reason: &'static str) -> Self {
        Self(Cow::Borrowed(reason))
    }
}

impl From<String> for Reason {
    fn from(reason: String) -> Self {
        Self(Cow::Owned(reason))
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<Reason> for Error {
    fn from(reason: Reason) -> Self {
        Self::ParseFailed(reason.0.into_owned())
    }
}
