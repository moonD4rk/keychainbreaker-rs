//! The errors the library returns.

use std::borrow::Cow;
use std::fmt;
use std::path::PathBuf;

/// [`core::result::Result`] with this crate's [`enum@Error`] as the default error type.
pub type Result<T, E = Error> = core::result::Result<T, E>;

type Source = Box<dyn std::error::Error + Send + Sync>;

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
    #[error("{reason}")]
    InvalidEntropy {
        /// What is wrong with it.
        reason: &'static str,
        /// The decoding error behind it, when there is one.
        #[source]
        source: Option<Source>,
    },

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

impl Error {
    pub(crate) const fn invalid_entropy(reason: &'static str) -> Self {
        Self::InvalidEntropy {
            reason,
            source: None,
        }
    }

    pub(crate) fn invalid_entropy_from(reason: &'static str, source: impl Into<Source>) -> Self {
        Self::InvalidEntropy {
            reason,
            source: Some(source.into()),
        }
    }
}

/// Why an internal step failed, worded as in the Go reference. It becomes
/// [`Error::ParseFailed`] or the `error` field of a log record.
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
