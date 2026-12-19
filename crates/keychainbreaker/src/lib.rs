//! Reads macOS Keychain files (`login.keychain-db`) and decrypts the credentials they hold.
//!
//! It parses the CSSM database format directly, discovering each table's schema from the file,
//! so it needs no macOS API and runs on any platform. It is a port of the Go library
//! [`github.com/moond4rk/keychainbreaker`](https://github.com/moond4rk/keychainbreaker).
//!
//! # Open, unlock, read
//!
//! ```
//! use keychainbreaker::Keychain;
//!
//! let mut keychain = Keychain::open("tests/data/test.keychain-db")?;
//! keychain.unlock_with_password("keychainbreaker-test")?;
//! let passwords = keychain.generic_passwords()?;
//! assert_eq!(passwords.len(), 2);
//! # Ok::<(), keychainbreaker::Error>(())
//! ```
//!
//! [`Keychain::default_path`] locates the current user's login keychain, and
//! [`Keychain::from_bytes`] parses a keychain that is already in memory.
//!
//! # Locked keychains
//!
//! Opening needs no credential. Before an unlock, or after a failed one, every record still
//! carries its metadata (service, account, timestamps and so on); passwords and private key data
//! are `None`, and certificates are complete. [`Keychain::password_hash`] exports the hash for
//! offline cracking without any credential.
//!
//! # Unlocking
//!
//! - [`Keychain::unlock_with_password`] derives the master key from the password with
//!   PBKDF2-HMAC-SHA1.
//! - [`Keychain::unlock_with_entropy`] also folds in the keychain's entropy file: macOS 26.4 and
//!   later protect the login keychain with `HMAC-SHA256(entropy, password)`, so the password
//!   alone no longer unlocks it. [`Keychain::entropy_path`] locates the file and
//!   [`decode_entropy`] reads its contents.
//! - [`Keychain::unlock_with_key`] takes the 24-byte master key itself, such as one recovered from
//!   `securityd`'s memory.
//!
//! A failed unlock returns [`Error::WrongKey`] and leaves the keychain as it was, so another
//! credential can be tried.
//!
//! # Diagnostics
//!
//! The library logs through the [`log`] crate and never prints. `debug` records carry routine
//! progress; `warn` records report records that were skipped or not decrypted. The details of a
//! record are its key-values (`log::kv`), so a logger must print those to show them. Errors are
//! returned, never logged.

mod crypto;
mod entropy;
mod error;
mod item;
mod keychain;
mod parse;
mod schema;
#[cfg(test)]
mod testing;

pub use crate::entropy::decode_entropy;
pub use crate::error::{Error, Result};
pub use crate::item::{
    Certificate, CertificateEncoding, CertificateType, GenericPassword, InternetPassword, KeyClass,
    KeyType, PrivateKey,
};
pub use crate::keychain::{Keychain, MASTER_KEY_LEN};
