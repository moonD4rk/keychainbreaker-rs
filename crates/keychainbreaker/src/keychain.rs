//! The [`Keychain`] type, and opening and parsing a keychain file.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::{Error, Reason, Result};
use crate::logger::{Logger, NopLogger};
use crate::parse::{
    DbBlob, FileHeader, METADATA_DB_BLOB_OFFSET, TABLE_METADATA, Table, parse_db_blob,
    parse_file_header, parse_table, parse_table_directory, span, table_name,
};
use crate::records::Secrets;
use crate::schema::attach_schemas;

/// A parsed keychain.
///
/// It starts locked: record metadata, certificates and [`Keychain::password_hash`] are available
/// at once, passwords and private keys after [`Keychain::unlock_with_password`],
/// [`Keychain::unlock_with_entropy`] or [`Keychain::unlock_with_key`]. A `Keychain` is `Send` and
/// `Sync`, so threads can read records from a shared reference.
pub struct Keychain {
    pub(crate) buf: Vec<u8>,
    pub(crate) tables: HashMap<u32, Table>,
    pub(crate) db_blob: DbBlob,
    db_blob_offset: usize,
    pub(crate) logger: Box<dyn Logger>,
    pub(crate) secrets: Option<Secrets>,
}

impl fmt::Debug for Keychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keychain")
            .field("len", &self.buf.len())
            .field("tables", &self.tables.len())
            .field("unlocked", &self.is_unlocked())
            .finish_non_exhaustive()
    }
}

/// Options for opening a keychain, from [`Keychain::options`].
///
/// ```
/// use std::fmt::Display;
///
/// use keychainbreaker::{Keychain, Logger};
///
/// struct Stderr;
///
/// impl Logger for Stderr {
///     fn debug(&self, msg: &str, fields: &[(&str, &dyn Display)]) {
///         eprintln!("DEBUG {msg} {}", fields.len());
///     }
///
///     fn warn(&self, msg: &str, fields: &[(&str, &dyn Display)]) {
///         eprintln!("WARN {msg} {}", fields.len());
///     }
/// }
///
/// let kc = Keychain::options()
///     .logger(Stderr)
///     .open("tests/data/test.keychain-db")?;
/// # Ok::<(), keychainbreaker::Error>(())
/// ```
#[derive(Default)]
#[must_use]
pub struct OpenOptions {
    logger: Option<Box<dyn Logger>>,
}

impl fmt::Debug for OpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenOptions")
            .field("logger", &self.logger.is_some())
            .finish()
    }
}

impl OpenOptions {
    /// Options that discard the library's diagnostics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends the library's diagnostics to `logger`; by default they are discarded.
    pub fn logger(mut self, logger: impl Logger + 'static) -> Self {
        self.logger = Some(Box::new(logger));
        self
    }

    /// Reads and parses the keychain file at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, otherwise as [`OpenOptions::open_bytes`].
    pub fn open(self, path: impl AsRef<Path>) -> Result<Keychain> {
        let path = path.as_ref();
        let buf = std::fs::read(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        self.open_bytes(buf)
    }

    /// Parses a keychain held in memory. A slice is copied; a `Vec` is taken over.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when the data is not a keychain, [`Error::ParseFailed`] when
    /// its structure is malformed.
    pub fn open_bytes(self, buf: impl Into<Vec<u8>>) -> Result<Keychain> {
        let logger = self.logger.unwrap_or_else(|| Box::new(NopLogger));
        Keychain::parse(buf.into(), logger)
    }
}

/// The login keychain of the current user, `~/Library/Keychains/login.keychain-db`, or `None`
/// when the home directory is unknown.
pub fn default_keychain_path() -> Option<PathBuf> {
    std::env::home_dir()
        .filter(|home| !home.as_os_str().is_empty())
        .map(|home| {
            home.join("Library")
                .join("Keychains")
                .join("login.keychain-db")
        })
}

impl Keychain {
    /// Reads and parses the keychain file at `path`; [`Keychain::options`] adds a logger.
    ///
    /// ```
    /// use keychainbreaker::Keychain;
    ///
    /// let mut kc = Keychain::open("tests/data/test.keychain-db")?;
    /// kc.unlock_with_password("keychainbreaker-test")?;
    /// for p in kc.generic_passwords()? {
    ///     let password = p.password.as_deref().unwrap_or_default();
    ///     println!(
    ///         "{} {} {}",
    ///         p.service,
    ///         p.account,
    ///         String::from_utf8_lossy(password)
    ///     );
    /// }
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`OpenOptions::open`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        OpenOptions::new().open(path)
    }

    /// Parses a keychain held in memory. A slice is copied; a `Vec` is taken over.
    ///
    /// # Errors
    ///
    /// As [`OpenOptions::open_bytes`].
    pub fn open_bytes(buf: impl Into<Vec<u8>>) -> Result<Self> {
        OpenOptions::new().open_bytes(buf)
    }

    /// Options for opening a keychain, such as a [`Logger`].
    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }

    fn parse(buf: Vec<u8>, logger: Box<dyn Logger>) -> Result<Self> {
        let header = parse_file_header(&buf)?;
        if !header.is_keychain() {
            return Err(Error::InvalidSignature);
        }
        let mut tables = HashMap::new();
        for offset in parse_table_directory(&buf, header.table_directory_offset)? {
            match parse_table(&buf, offset) {
                Ok(table) => {
                    let _ = tables.entry(table.id).or_insert(table);
                }
                Err(error) => {
                    logger.debug("table skipped", &[("offset", &offset), ("error", &error)]);
                }
            }
        }
        attach_schemas(&buf, &mut tables)?;

        let meta = tables
            .get(&TABLE_METADATA)
            .ok_or_else(|| Reason::from("metadata table not found"))?;
        let db_blob_offset = meta.offset.saturating_add(METADATA_DB_BLOB_OFFSET);
        let db_blob = parse_db_blob(&buf, db_blob_offset)?;
        let kc = Self {
            buf,
            tables,
            db_blob,
            db_blob_offset,
            logger,
            secrets: None,
        };
        kc.log_layout(&header);
        Ok(kc)
    }

    fn log_layout(&self, header: &FileHeader) {
        let mut tables: Vec<&Table> = self.tables.values().collect();
        tables.sort_unstable_by_key(|table| table.id);
        for table in tables {
            self.logger.debug(
                "table",
                &[
                    ("name", &table_name(table.id)),
                    ("id", &hex32(table.id)),
                    ("records", &table.record_offsets.len()),
                ],
            );
        }
        self.logger.debug(
            "parsed keychain",
            &[
                ("version", &hex32(header.version)),
                ("tables", &self.tables.len()),
                ("blob_version", &hex32(self.db_blob.version)),
                ("salt_len", &self.db_blob.salt.len()),
            ],
        );
    }

    /// The wrapped database key that follows the database blob header.
    pub(crate) fn encrypted_db_key(&self) -> Result<&[u8]> {
        let blob = &self.db_blob;
        blob.total_length
            .checked_sub(blob.crypto_start)
            .and_then(|len| {
                let start = self
                    .db_blob_offset
                    .checked_add(blob.crypto_start as usize)?;
                span(&self.buf, start, len as usize)
            })
            .filter(|encrypted| !encrypted.is_empty())
            .ok_or_else(|| Error::ParseFailed("encrypted database key out of bounds".into()))
    }

    /// The keychain password hash for offline cracking, `$keychain$*<salt>*<iv>*<ciphertext>` in
    /// hex, the form hashcat (mode 23100) and John the Ripper accept. It needs no unlock.
    ///
    /// Only a keychain whose master key derives from the password alone yields to cracking: the
    /// login keychain of macOS 26.4 and later also mixes in its entropy file (see
    /// [`Keychain::entropy_path`]), so no password recovers its hash.
    ///
    /// ```
    /// # use keychainbreaker::Keychain;
    /// let kc = Keychain::open("tests/data/test.keychain-db")?;
    /// assert!(kc.password_hash()?.starts_with("$keychain$*fc143c45"));
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::ParseFailed`] when the encrypted database key lies outside the file.
    pub fn password_hash(&self) -> Result<String> {
        let encrypted = self.encrypted_db_key()?;
        Ok(format!(
            "$keychain$*{}*{}*{}",
            hex::encode(self.db_blob.salt),
            hex::encode(self.db_blob.iv),
            hex::encode(encrypted)
        ))
    }
}

fn hex32(value: u32) -> impl fmt::Display {
    fmt::from_fn(move |f| write!(f, "0x{value:08X}"))
}
