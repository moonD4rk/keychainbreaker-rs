//! Reading records, and decrypting the secrets they hold.

use std::collections::HashMap;

use crate::crypto::{Key, decrypt_cbc, unwrap_private_key};
use crate::error::{Error, Reason, Result};
use crate::keychain::Keychain;
use crate::parse::{
    Record, SSGP_LABEL_LEN, TABLE_GENERIC_PASSWORD, TABLE_INTERNET_PASSWORD, TABLE_PRIVATE_KEY,
    TABLE_X509_CERTIFICATE, parse_key_blob_header, parse_record, parse_ssgp, table_name,
};
use crate::schema::attr;
use crate::types::{Certificate, GenericPassword, InternetPassword, PrivateKey};

/// The prefix an unwrapped private key carries before its PKCS#8 data.
const PRIVATE_KEY_PREFIX_LEN: usize = 12;

/// Record keys by the SSGP label (`ssgp` and 16 bytes) of the records they decrypt.
pub(crate) type RecordKeys = HashMap<[u8; SSGP_LABEL_LEN], Key>;

/// The keys a successful unlock recovered.
pub(crate) struct Secrets {
    pub(crate) db_key: Key,
    pub(crate) record_keys: RecordKeys,
}

type Decode<T> = fn(&Record<'_>, Option<&Secrets>) -> (T, Option<Reason>);

impl Keychain {
    /// Every generic password record. While the keychain is locked the records carry their
    /// metadata and no password.
    ///
    /// ```
    /// # use keychainbreaker::Keychain;
    /// let kc = Keychain::open("tests/data/test.keychain-db")?;
    /// for p in kc.generic_passwords()? {
    ///     assert!(!p.service.is_empty());
    ///     assert_eq!(p.password, None);
    /// }
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::ParseFailed`] when the table has no schema. A record that cannot be decrypted
    /// keeps its metadata and is reported to the logger, not as an error.
    pub fn generic_passwords(&self) -> Result<Vec<GenericPassword>> {
        self.extract(TABLE_GENERIC_PASSWORD, decode_generic_password)
    }

    /// Every internet password record. While the keychain is locked the records carry their
    /// metadata and no password.
    ///
    /// # Errors
    ///
    /// As [`Keychain::generic_passwords`].
    pub fn internet_passwords(&self) -> Result<Vec<InternetPassword>> {
        self.extract(TABLE_INTERNET_PASSWORD, decode_internet_password)
    }

    /// Every private key record. While the keychain is locked the records carry their metadata
    /// and no key data.
    ///
    /// # Errors
    ///
    /// As [`Keychain::generic_passwords`].
    pub fn private_keys(&self) -> Result<Vec<PrivateKey>> {
        self.extract(TABLE_PRIVATE_KEY, decode_private_key)
    }

    /// Every certificate record. Certificates are not encrypted, so they need no unlock.
    ///
    /// # Errors
    ///
    /// As [`Keychain::generic_passwords`].
    pub fn certificates(&self) -> Result<Vec<Certificate>> {
        self.extract(TABLE_X509_CERTIFICATE, decode_certificate)
    }

    fn extract<T>(&self, table_id: u32, decode: Decode<T>) -> Result<Vec<T>> {
        let records = self.table_records(table_id)?;
        let secrets = self.secrets.as_ref();
        let mut out = Vec::with_capacity(records.len());
        let mut failed = 0_usize;
        for rec in &records {
            let (value, error) = decode(rec, secrets);
            if let Some(error) = error {
                failed += 1;
                self.logger.debug(
                    "record not decrypted",
                    &[("table", &table_name(table_id)), ("error", &error)],
                );
            }
            out.push(value);
        }
        if failed > 0 {
            self.logger.warn(
                "records not decrypted",
                &[
                    ("table", &table_name(table_id)),
                    ("failed", &failed),
                    ("total", &out.len()),
                ],
            );
        }
        Ok(out)
    }

    /// Parses the records of a table, skipping malformed ones.
    fn table_records(&self, table_id: u32) -> Result<Vec<Record<'_>>> {
        let Some(table) = self.tables.get(&table_id) else {
            return Ok(Vec::new());
        };
        let schema = table.schema.as_ref().ok_or_else(|| {
            Error::ParseFailed(format!("no schema for table {}", table_name(table_id)))
        })?;
        let mut records = Vec::with_capacity(table.record_offsets.len());
        for &off in &table.record_offsets {
            match parse_record(&self.buf, table.offset.saturating_add(off as usize), schema) {
                Ok(rec) => records.push(rec),
                Err(error) => self.logger.debug(
                    "record skipped",
                    &[("table", &table_name(table_id)), ("error", &error)],
                ),
            }
        }
        let total = table.record_offsets.len();
        if records.len() < total {
            self.logger.warn(
                "records skipped",
                &[
                    ("table", &table_name(table_id)),
                    ("skipped", &(total - records.len())),
                    ("total", &total),
                ],
            );
        }
        Ok(records)
    }
}

fn split<T>(result: Result<Option<T>, Reason>) -> (Option<T>, Option<Reason>) {
    match result {
        Ok(value) => (value, None),
        Err(error) => (None, Some(error)),
    }
}

fn decode_generic_password(
    rec: &Record<'_>,
    secrets: Option<&Secrets>,
) -> (GenericPassword, Option<Reason>) {
    let (password, error) = split(decrypt_password(rec, secrets));
    let record = GenericPassword {
        service: rec.text_attr(attr::SERVICE),
        account: rec.text_attr(attr::ACCOUNT),
        password,
        description: rec.text_attr(attr::DESCRIPTION),
        comment: rec.text_attr(attr::COMMENT),
        creator: rec.text_attr(attr::CREATOR),
        type_: rec.text_attr(attr::TYPE),
        print_name: rec.text_attr(attr::PRINT_NAME),
        alias: rec.text_attr(attr::ALIAS),
        created: rec.time_attr(attr::CREATED),
        modified: rec.time_attr(attr::MODIFIED),
    };
    (record, error)
}

fn decode_internet_password(
    rec: &Record<'_>,
    secrets: Option<&Secrets>,
) -> (InternetPassword, Option<Reason>) {
    let (password, error) = split(decrypt_password(rec, secrets));
    let record = InternetPassword {
        server: rec.text_attr(attr::SERVER),
        account: rec.text_attr(attr::ACCOUNT),
        password,
        security_domain: rec.text_attr(attr::SECURITY_DOMAIN),
        protocol: rec.text_attr(attr::PROTOCOL),
        auth_type: rec.text_attr(attr::AUTH_TYPE),
        port: rec.uint32_attr(attr::PORT),
        path: rec.text_attr(attr::PATH),
        description: rec.text_attr(attr::DESCRIPTION),
        comment: rec.text_attr(attr::COMMENT),
        creator: rec.text_attr(attr::CREATOR),
        type_: rec.text_attr(attr::TYPE),
        print_name: rec.text_attr(attr::PRINT_NAME),
        alias: rec.text_attr(attr::ALIAS),
        created: rec.time_attr(attr::CREATED),
        modified: rec.time_attr(attr::MODIFIED),
    };
    (record, error)
}

fn decode_private_key(rec: &Record<'_>, secrets: Option<&Secrets>) -> (PrivateKey, Option<Reason>) {
    let (data, error) = split(decrypt_private_key(rec, secrets));
    let record = PrivateKey {
        data,
        print_name: rec.text_attr(attr::PRINT_NAME),
        label: rec.bytes_attr(attr::LABEL),
        key_class: rec.uint32_attr(attr::KEY_CLASS),
        key_type: rec.uint32_attr(attr::KEY_TYPE),
        key_size: rec.uint32_attr(attr::KEY_SIZE_IN_BITS),
    };
    (record, error)
}

fn decode_certificate(rec: &Record<'_>, _: Option<&Secrets>) -> (Certificate, Option<Reason>) {
    let record = Certificate {
        data: rec.blob.to_vec(),
        type_: rec.uint32_attr(attr::CERT_TYPE),
        encoding: rec.uint32_attr(attr::CERT_ENCODING),
        print_name: rec.text_attr(attr::CERT_LABEL),
        subject: rec.bytes_attr(attr::SUBJECT),
        issuer: rec.bytes_attr(attr::ISSUER),
        serial: rec.bytes_attr(attr::SERIAL),
    };
    (record, None)
}

/// The password of a password record: `None` while locked, empty when the password is empty.
fn decrypt_password(
    rec: &Record<'_>,
    secrets: Option<&Secrets>,
) -> Result<Option<Vec<u8>>, Reason> {
    let Some(secrets) = secrets else {
        return Ok(None);
    };
    let block = parse_ssgp(rec.blob)?;
    if block.ciphertext.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let key = secrets
        .record_keys
        .get(block.label)
        .ok_or("no record key for the SSGP label")?;
    let password = decrypt_cbc(key, block.iv, block.ciphertext)
        .map_err(|e| format!("decrypt password: {e}"))?;
    Ok(Some(password))
}

/// The PKCS#8 data of a private key record, or `None` while locked.
fn decrypt_private_key(
    rec: &Record<'_>,
    secrets: Option<&Secrets>,
) -> Result<Option<Vec<u8>>, Reason> {
    let Some(secrets) = secrets else {
        return Ok(None);
    };
    let header = parse_key_blob_header(rec.payload)?;
    let wrapped = header.ciphertext(rec.payload)?;
    let mut plain = unwrap_private_key(wrapped, &header.iv, &secrets.db_key)?;
    if plain.len() > PRIVATE_KEY_PREFIX_LEN {
        drop(plain.drain(..PRIVATE_KEY_PREFIX_LEN));
    }
    Ok(Some(plain))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert on a known fixture"
    )]

    use super::*;
    use crate::logger::testing::Recorder;
    use crate::schema::TableSchema;

    const FIXTURE: &[u8] = include_bytes!("../tests/data/test.keychain-db");

    fn open(buf: &[u8], logger: &Recorder) -> Keychain {
        Keychain::options()
            .logger(logger.clone())
            .open_bytes(buf)
            .unwrap()
    }

    #[test]
    fn empty_password_is_some_and_empty() {
        let blob = *b"ssgp0123456789abcdefiviviviv";
        let schema = TableSchema::new(Vec::new());
        let rec = Record {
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
            decrypt_password(&rec, Some(&secrets)).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(decrypt_password(&rec, None).unwrap(), None);
    }

    #[test]
    fn undecryptable_records_keep_their_metadata() {
        let logger = Recorder::default();
        let mut kc = open(FIXTURE, &logger);
        kc.unlock_with_password("keychainbreaker-test").unwrap();
        kc.secrets.as_mut().unwrap().record_keys.clear();
        drop(logger.take());

        let passwords = kc.generic_passwords().unwrap();
        assert_eq!(passwords.len(), 2);
        assert!(
            passwords
                .iter()
                .all(|p| p.password.is_none() && !p.service.is_empty())
        );
        let not_decrypted = "DEBUG record not decrypted table=GenericPassword error=no record key for the SSGP label";
        assert_eq!(
            logger.take(),
            [
                not_decrypted,
                not_decrypted,
                "WARN records not decrypted table=GenericPassword failed=2 total=2",
            ]
        );
    }

    #[test]
    fn malformed_records_are_skipped() {
        let table = &open(FIXTURE, &Recorder::default()).tables[&TABLE_GENERIC_PASSWORD];
        let at = table.offset + table.record_offsets[0] as usize;
        let mut buf = FIXTURE.to_vec();
        buf[at..at + 4].fill(0);

        let logger = Recorder::default();
        let kc = open(&buf, &logger);
        drop(logger.take());
        assert_eq!(kc.generic_passwords().unwrap().len(), 1);
        assert_eq!(
            logger.take(),
            [
                "DEBUG record skipped table=GenericPassword error=invalid record size",
                "WARN records skipped table=GenericPassword skipped=1 total=2",
            ]
        );
    }
}
