//! The [`Keychain`] type, and opening and parsing a keychain file.

mod records;
mod unlock;

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

pub use self::unlock::MASTER_KEY_LEN;
use self::unlock::Secrets;
use crate::entropy;
use crate::error::{Error, Reason, Result};
use crate::parse::{DbBlob, FileHeader, METADATA_DB_BLOB_OFFSET, Record, Table, TableId};
use crate::schema::{self, TableSchema};

/// A parsed keychain.
///
/// It starts locked: record metadata, certificates and [`Keychain::password_hash`] are available
/// at once, passwords and private keys after [`Keychain::unlock_with_password`],
/// [`Keychain::unlock_with_entropy`] or [`Keychain::unlock_with_key`]. A `Keychain` is `Send` and
/// `Sync`, so threads can read records from a shared reference. The keys an unlock recovers are
/// wiped from memory when the keychain is dropped.
pub struct Keychain {
    buf: Vec<u8>,
    tables: HashMap<TableId, Table>,
    schemas: HashMap<TableId, TableSchema>,
    db_blob: DbBlob,
    db_blob_offset: usize,
    secrets: Option<Secrets>,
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

impl Keychain {
    /// Reads and parses the keychain file at `path`.
    ///
    /// ```
    /// use keychainbreaker::Keychain;
    ///
    /// let mut keychain = Keychain::open("tests/data/test.keychain-db")?;
    /// keychain.unlock_with_password("keychainbreaker-test")?;
    /// for item in keychain.generic_passwords()? {
    ///     let service = item.service.as_deref().unwrap_or_default();
    ///     let password = item.password.as_deref().unwrap_or_default();
    ///     println!("{service} {}", String::from_utf8_lossy(password));
    /// }
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, otherwise as [`Keychain::from_bytes`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_bytes(bytes)
    }

    /// Parses a keychain held in memory. A slice is copied; a `Vec` is taken over.
    ///
    /// ```
    /// use keychainbreaker::Keychain;
    ///
    /// let bytes = std::fs::read("tests/data/test.keychain-db").unwrap();
    /// let keychain = Keychain::from_bytes(bytes)?;
    /// assert!(!keychain.is_unlocked());
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] when the data is not a keychain, [`Error::ParseFailed`] when
    /// its structure is malformed.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let buf = bytes.into();
        let header = FileHeader::parse(&buf)?;
        if !header.is_keychain() {
            return Err(Error::InvalidSignature);
        }
        let mut tables = HashMap::new();
        for offset in header.table_offsets(&buf)? {
            match Table::parse(&buf, offset) {
                Ok(table) => {
                    let _ = tables.entry(table.id).or_insert(table);
                }
                Err(error) => log::debug!(offset, error:%; "table skipped"),
            }
        }
        let schemas = schema::discover(&buf, &tables)?;

        let metadata = tables
            .get(&TableId::METADATA)
            .ok_or_else(|| Reason::from("metadata table not found"))?;
        let db_blob_offset = metadata.offset.saturating_add(METADATA_DB_BLOB_OFFSET);
        let db_blob = DbBlob::parse(&buf, db_blob_offset)?;
        let keychain = Self {
            buf,
            tables,
            schemas,
            db_blob,
            db_blob_offset,
            secrets: None,
        };
        keychain.log_layout(&header);
        Ok(keychain)
    }

    /// The login keychain of the current user, `~/Library/Keychains/login.keychain-db`, or `None`
    /// when the home directory is unknown.
    pub fn default_path() -> Option<PathBuf> {
        std::env::home_dir()
            .filter(|home| !home.as_os_str().is_empty())
            .map(|home| {
                home.join("Library")
                    .join("Keychains")
                    .join("login.keychain-db")
            })
    }

    fn log_layout(&self, header: &FileHeader) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let mut tables: Vec<&Table> = self.tables.values().collect();
        tables.sort_unstable_by_key(|table| table.id);
        for table in tables {
            log::debug!(
                name:% = table.id,
                id:% = hex32(table.id.0),
                records = table.record_offsets.len();
                "table"
            );
        }
        log::debug!(
            version:% = hex32(header.version),
            tables = self.tables.len(),
            blob_version:% = hex32(self.db_blob.version),
            salt_len = self.db_blob.salt.len();
            "parsed keychain"
        );
    }

    /// The records of a table, read through its schema, or `None` when the keychain has no such
    /// table.
    fn table_records(
        &self,
        id: TableId,
    ) -> Result<Option<impl ExactSizeIterator<Item = Result<Record<'_>, Reason>>>, Reason> {
        let Some(table) = self.tables.get(&id) else {
            return Ok(None);
        };
        let schema = self
            .schemas
            .get(&id)
            .ok_or_else(|| format!("no schema for table {id}"))?;
        Ok(Some(table.records(&self.buf, schema)))
    }

    /// The wrapped database key that follows the database blob header.
    fn encrypted_db_key(&self) -> Result<&[u8]> {
        let blob = self.buf.get(self.db_blob_offset..).unwrap_or_default();
        Ok(self.db_blob.ciphertext(blob)?)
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
    /// let keychain = Keychain::open("tests/data/test.keychain-db")?;
    /// assert!(keychain.password_hash()?.starts_with("$keychain$*fc143c45"));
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

    /// The conventional location of this keychain's entropy file, `/var/db/SystemKeys/<SALT>`,
    /// where macOS 26.4 and later store the secret that [`Keychain::unlock_with_entropy`] needs,
    /// one file per keychain. The name is the salt in uppercase hex, the value
    /// `security show-keychain-info -s` prints.
    ///
    /// The directory is readable only by root and only while System Integrity Protection is
    /// disabled. Apple's Technical Note TN3137 says the name, location and format are not an API
    /// and may change.
    ///
    /// ```
    /// # use keychainbreaker::Keychain;
    /// let keychain = Keychain::open("tests/data/test.keychain-db")?;
    /// assert_eq!(
    ///     keychain.entropy_path().to_str(),
    ///     Some("/var/db/SystemKeys/FC143C45CCE245F3E54FBB39141A894E2870DD85"),
    /// );
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    pub fn entropy_path(&self) -> PathBuf {
        entropy::path_for(&self.db_blob.salt)
    }
}

impl TryFrom<Vec<u8>> for Keychain {
    type Error = Error;

    /// Parses a keychain, as [`Keychain::from_bytes`] does.
    fn try_from(bytes: Vec<u8>) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for Keychain {
    type Error = Error;

    /// Parses a copy of a keychain, as [`Keychain::from_bytes`] does.
    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

fn hex32(value: u32) -> impl fmt::Display {
    fmt::from_fn(move |f| write!(f, "0x{value:08X}"))
}
