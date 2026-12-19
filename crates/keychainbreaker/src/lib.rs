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
//! let mut kc = Keychain::open("tests/data/test.keychain-db")?;
//! kc.unlock_with_password("keychainbreaker-test")?;
//! let passwords = kc.generic_passwords()?;
//! assert_eq!(passwords.len(), 2);
//! # Ok::<(), keychainbreaker::Error>(())
//! ```
//!
//! [`default_keychain_path`] locates the current user's login keychain, and
//! [`Keychain::open_bytes`] parses a keychain that is already in memory.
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

mod crypto;
mod entropy;
mod error;
mod keychain;
mod logger;
mod parse;
mod records;
mod schema;
mod types;
mod unlock;

pub use crate::entropy::decode_entropy;
pub use crate::error::{Error, Result};
pub use crate::keychain::{Keychain, OpenOptions, default_keychain_path};
pub use crate::logger::Logger;
pub use crate::types::{Certificate, GenericPassword, InternetPassword, PrivateKey};
pub use crate::unlock::MASTER_KEY_LEN;
