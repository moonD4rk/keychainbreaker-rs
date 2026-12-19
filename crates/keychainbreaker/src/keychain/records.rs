//! Reading records, and decrypting the secrets they hold.

use super::Keychain;
use super::unlock::Secrets;
use crate::crypto::{decrypt_cbc, unwrap_private_key};
use crate::error::{Reason, Result};
use crate::item::{
    Certificate, CertificateEncoding, CertificateType, GenericPassword, InternetPassword, KeyClass,
    KeyType, PrivateKey,
};
use crate::parse::{KeyBlobHeader, Record, Ssgp, TableId};
use crate::schema::attr;

/// The prefix an unwrapped private key carries before its PKCS#8 data.
const PRIVATE_KEY_PREFIX_LEN: usize = 12;

/// An item, built from a record of the table that stores it.
trait FromRecord: Sized {
    const TABLE: TableId;

    /// Decrypts the secret of `record`. An item without a secret keeps this default.
    fn decrypt(_record: &Record<'_>, _secrets: &Secrets) -> Result<Option<Vec<u8>>, Reason> {
        Ok(None)
    }

    /// Reads the attributes of `record`; `secret` is `None` while the keychain is locked and
    /// when it could not be decrypted.
    fn from_record(record: &Record<'_>, secret: Option<Vec<u8>>) -> Self;
}

impl Keychain {
    /// Every generic password record. While the keychain is locked the records carry their
    /// metadata and no password.
    ///
    /// ```
    /// # use keychainbreaker::Keychain;
    /// let keychain = Keychain::open("tests/data/test.keychain-db")?;
    /// for item in keychain.generic_passwords()? {
    ///     assert!(item.service.is_some());
    ///     assert_eq!(item.password, None);
    /// }
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::ParseFailed`](crate::Error::ParseFailed) when the table has no schema. A record
    /// that cannot be decrypted keeps its metadata and is logged, not returned as an error.
    pub fn generic_passwords(&self) -> Result<Vec<GenericPassword>> {
        self.read()
    }

    /// Every internet password record. While the keychain is locked the records carry their
    /// metadata and no password.
    ///
    /// # Errors
    ///
    /// As [`Keychain::generic_passwords`].
    pub fn internet_passwords(&self) -> Result<Vec<InternetPassword>> {
        self.read()
    }

    /// Every private key record. While the keychain is locked the records carry their metadata
    /// and no key data.
    ///
    /// # Errors
    ///
    /// As [`Keychain::generic_passwords`].
    pub fn private_keys(&self) -> Result<Vec<PrivateKey>> {
        self.read()
    }

    /// Every certificate record. Certificates are not encrypted, so they need no unlock.
    ///
    /// # Errors
    ///
    /// As [`Keychain::generic_passwords`].
    pub fn certificates(&self) -> Result<Vec<Certificate>> {
        self.read()
    }

    fn read<T: FromRecord>(&self) -> Result<Vec<T>> {
        let table = T::TABLE;
        let records = self.well_formed_records(table)?;
        let mut failed = 0_usize;
        let items: Vec<T> = records
            .iter()
            .map(|record| {
                let secret = self.secrets.as_ref().and_then(|secrets| {
                    T::decrypt(record, secrets).unwrap_or_else(|error| {
                        failed += 1;
                        log::debug!(table:%, error:%; "record not decrypted");
                        None
                    })
                });
                T::from_record(record, secret)
            })
            .collect();
        if failed > 0 {
            log::warn!(table:%, failed, total = items.len(); "records not decrypted");
        }
        Ok(items)
    }

    /// Parses the records of a table, skipping malformed ones.
    fn well_formed_records(&self, table: TableId) -> Result<Vec<Record<'_>>> {
        let Some(parsed) = self.table_records(table)? else {
            return Ok(Vec::new());
        };
        let total = parsed.len();
        let records: Vec<_> = parsed
            .filter_map(|record| {
                record
                    .inspect_err(|error| log::debug!(table:%, error:%; "record skipped"))
                    .ok()
            })
            .collect();
        if records.len() < total {
            log::warn!(table:%, skipped = total - records.len(), total; "records skipped");
        }
        Ok(records)
    }
}

impl FromRecord for GenericPassword {
    const TABLE: TableId = TableId::GENERIC_PASSWORD;

    fn decrypt(record: &Record<'_>, secrets: &Secrets) -> Result<Option<Vec<u8>>, Reason> {
        decrypt_password(record, secrets).map(Some)
    }

    fn from_record(record: &Record<'_>, password: Option<Vec<u8>>) -> Self {
        Self {
            service: record.text_attr(attr::SERVICE),
            account: record.text_attr(attr::ACCOUNT),
            password,
            description: record.text_attr(attr::DESCRIPTION),
            comment: record.text_attr(attr::COMMENT),
            creator: record.text_attr(attr::CREATOR),
            item_type: record.text_attr(attr::TYPE),
            print_name: record.text_attr(attr::PRINT_NAME),
            alias: record.text_attr(attr::ALIAS),
            created: record.time_attr(attr::CREATED),
            modified: record.time_attr(attr::MODIFIED),
        }
    }
}

impl FromRecord for InternetPassword {
    const TABLE: TableId = TableId::INTERNET_PASSWORD;

    fn decrypt(record: &Record<'_>, secrets: &Secrets) -> Result<Option<Vec<u8>>, Reason> {
        decrypt_password(record, secrets).map(Some)
    }

    fn from_record(record: &Record<'_>, password: Option<Vec<u8>>) -> Self {
        Self {
            server: record.text_attr(attr::SERVER),
            account: record.text_attr(attr::ACCOUNT),
            password,
            security_domain: record.text_attr(attr::SECURITY_DOMAIN),
            protocol: record.text_attr(attr::PROTOCOL),
            auth_type: record.text_attr(attr::AUTH_TYPE),
            port: record.u32_attr(attr::PORT),
            path: record.text_attr(attr::PATH),
            description: record.text_attr(attr::DESCRIPTION),
            comment: record.text_attr(attr::COMMENT),
            creator: record.text_attr(attr::CREATOR),
            item_type: record.text_attr(attr::TYPE),
            print_name: record.text_attr(attr::PRINT_NAME),
            alias: record.text_attr(attr::ALIAS),
            created: record.time_attr(attr::CREATED),
            modified: record.time_attr(attr::MODIFIED),
        }
    }
}

impl FromRecord for PrivateKey {
    const TABLE: TableId = TableId::PRIVATE_KEY;

    fn decrypt(record: &Record<'_>, secrets: &Secrets) -> Result<Option<Vec<u8>>, Reason> {
        decrypt_private_key(record, secrets).map(Some)
    }

    fn from_record(record: &Record<'_>, data: Option<Vec<u8>>) -> Self {
        Self {
            data,
            print_name: record.text_attr(attr::PRINT_NAME),
            label: record.bytes_attr(attr::LABEL),
            key_class: record.u32_attr(attr::KEY_CLASS).map(KeyClass),
            key_type: record.u32_attr(attr::KEY_TYPE).map(KeyType),
            key_size: record.u32_attr(attr::KEY_SIZE_IN_BITS),
        }
    }
}

impl FromRecord for Certificate {
    const TABLE: TableId = TableId::X509_CERTIFICATE;

    fn from_record(record: &Record<'_>, _: Option<Vec<u8>>) -> Self {
        Self {
            data: record.blob.to_vec(),
            cert_type: record.u32_attr(attr::CERT_TYPE).map(CertificateType),
            encoding: record
                .u32_attr(attr::CERT_ENCODING)
                .map(CertificateEncoding),
            print_name: record.text_attr(attr::CERT_LABEL),
            subject: record.bytes_attr(attr::SUBJECT),
            issuer: record.bytes_attr(attr::ISSUER),
            serial: record.bytes_attr(attr::SERIAL),
        }
    }
}

/// The password of a password record, empty when the record stores no ciphertext.
fn decrypt_password(record: &Record<'_>, secrets: &Secrets) -> Result<Vec<u8>, Reason> {
    let block = Ssgp::parse(record.blob)?;
    if block.ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    let key = secrets
        .record_keys
        .get(block.label)
        .ok_or("no record key for the SSGP label")?;
    decrypt_cbc(key, block.iv, block.ciphertext)
        .map_err(|error| format!("decrypt password: {error}").into())
}

/// The PKCS#8 data of a private key record.
fn decrypt_private_key(record: &Record<'_>, secrets: &Secrets) -> Result<Vec<u8>, Reason> {
    let header = KeyBlobHeader::parse(record.payload)?;
    let wrapped = header.ciphertext(record.payload)?;
    let mut plain = unwrap_private_key(wrapped, &header.iv, &secrets.db_key)?;
    if plain.len() > PRIVATE_KEY_PREFIX_LEN {
        plain = plain.split_off(PRIVATE_KEY_PREFIX_LEN);
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert on a known fixture"
    )]

    use super::*;
    use crate::keychain::unlock::RecordKeys;
    use crate::schema::TableSchema;
    use crate::testing::take_logs;

    const FIXTURE: &[u8] = include_bytes!("../../tests/data/test.keychain-db");

    #[test]
    fn empty_password_is_some_and_empty() {
        let blob = *b"ssgp0123456789abcdefiviviviv";
        let schema = TableSchema::new(Vec::new());
        let record = Record {
            buf: &[],
            blob: &blob,
            payload: &[],
            attr_offsets: Vec::new(),
            schema: &schema,
        };
        let secrets = Secrets {
            db_key: [0; 24],
            record_keys: RecordKeys::new(),
        };
        assert_eq!(
            GenericPassword::decrypt(&record, &secrets).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(Certificate::decrypt(&record, &secrets).unwrap(), None);
    }

    #[test]
    fn undecryptable_records_keep_their_metadata() {
        let mut keychain = Keychain::from_bytes(FIXTURE).unwrap();
        keychain
            .unlock_with_password("keychainbreaker-test")
            .unwrap();
        keychain.secrets.as_mut().unwrap().record_keys.clear();
        drop(take_logs());

        let passwords = keychain.generic_passwords().unwrap();
        assert_eq!(passwords.len(), 2);
        assert!(
            passwords
                .iter()
                .all(|item| item.password.is_none() && item.service.is_some())
        );
        let not_decrypted = "DEBUG record not decrypted table=GenericPassword error=no record key for the SSGP label";
        assert_eq!(
            take_logs(),
            [
                not_decrypted,
                not_decrypted,
                "WARN records not decrypted table=GenericPassword failed=2 total=2",
            ]
        );
    }

    #[test]
    fn malformed_records_are_skipped() {
        let table = &Keychain::from_bytes(FIXTURE).unwrap().tables[&TableId::GENERIC_PASSWORD];
        let at = table.offset + table.record_offsets[0] as usize;
        let mut buf = FIXTURE.to_vec();
        buf[at..at + 4].fill(0);

        let keychain = Keychain::from_bytes(buf).unwrap();
        drop(take_logs());
        assert_eq!(keychain.generic_passwords().unwrap().len(), 1);
        assert_eq!(
            take_logs(),
            [
                "DEBUG record skipped table=GenericPassword error=invalid record size",
                "WARN records skipped table=GenericPassword skipped=1 total=2",
            ]
        );
    }

    #[test]
    fn a_table_without_a_schema_is_an_error() {
        let mut keychain = Keychain::from_bytes(FIXTURE).unwrap();
        drop(keychain.schemas.remove(&TableId::GENERIC_PASSWORD));
        let error = keychain.generic_passwords().unwrap_err();
        assert_eq!(
            error.to_string(),
            "parse failed: no schema for table GenericPassword"
        );
        drop(keychain.tables.remove(&TableId::GENERIC_PASSWORD));
        assert_eq!(keychain.generic_passwords().unwrap(), Vec::new());
    }
}
