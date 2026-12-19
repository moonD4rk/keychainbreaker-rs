//! Binary structures of the keychain file. Every read is bounds-checked.

use std::borrow::Cow;
use std::fmt::Write as _;

use crate::crypto::IV_LEN;
use crate::error::Reason;
use crate::schema::TableSchema;

pub(crate) const UINT32_LEN: usize = 4;
const FILE_HEADER_LEN: usize = 20;
const TABLE_DIRECTORY_HEADER_LEN: usize = 8;
const TABLE_HEADER_LEN: usize = 28;
/// Size, number, two unknown words, blob size, reserved.
const RECORD_HEADER_WORDS: usize = 6;
const DB_BLOB_LEN: usize = 92;
const KEY_BLOB_HEADER_LEN: usize = 24;
/// `ssgp` followed by a 16-byte label.
pub(crate) const SSGP_LABEL_LEN: usize = 20;
pub(crate) const SALT_LEN: usize = 20;
pub(crate) const TIME_DATE_LEN: usize = 16;

const KEYCHAIN_SIGNATURE: &[u8; 4] = b"kych";
const SECURE_STORAGE_GROUP: &[u8; 4] = b"ssgp";
const KEY_BLOB_MAGIC: u32 = 0xFADE_0711;

/// Locates the database blob inside the Metadata table.
pub(crate) const METADATA_DB_BLOB_OFFSET: usize = 0x38;
/// Separates the end of a symmetric key blob from the SSGP label it is filed under.
const WRAPPED_KEY_LABEL_GAP: usize = 8;

pub(crate) const TABLE_SCHEMA_INFO: u32 = 0x0000_0000;
pub(crate) const TABLE_SCHEMA_INDEXES: u32 = 0x0000_0001;
pub(crate) const TABLE_SCHEMA_ATTRIBUTES: u32 = 0x0000_0002;
pub(crate) const TABLE_SCHEMA_PARSING_MODULE: u32 = 0x0000_0003;
pub(crate) const TABLE_PUBLIC_KEY: u32 = 0x0000_000F;
pub(crate) const TABLE_PRIVATE_KEY: u32 = 0x0000_0010;
pub(crate) const TABLE_SYMMETRIC_KEY: u32 = 0x0000_0011;
pub(crate) const TABLE_GENERIC_PASSWORD: u32 = 0x8000_0000;
pub(crate) const TABLE_INTERNET_PASSWORD: u32 = 0x8000_0001;
pub(crate) const TABLE_APPLE_SHARE_PASSWORD: u32 = 0x8000_0002;
pub(crate) const TABLE_X509_CERTIFICATE: u32 = 0x8000_1000;
pub(crate) const TABLE_METADATA: u32 = 0x8000_8000;

/// The name of a table ID (a CSSM record type), for diagnostics.
pub(crate) fn table_name(id: u32) -> Cow<'static, str> {
    let name = match id {
        TABLE_SCHEMA_INFO => "SchemaInfo",
        TABLE_SCHEMA_INDEXES => "SchemaIndexes",
        TABLE_SCHEMA_ATTRIBUTES => "SchemaAttributes",
        TABLE_SCHEMA_PARSING_MODULE => "SchemaParsingModule",
        TABLE_PUBLIC_KEY => "PublicKey",
        TABLE_PRIVATE_KEY => "PrivateKey",
        TABLE_SYMMETRIC_KEY => "SymmetricKey",
        TABLE_GENERIC_PASSWORD => "GenericPassword",
        TABLE_INTERNET_PASSWORD => "InternetPassword",
        TABLE_APPLE_SHARE_PASSWORD => "AppleSharePassword",
        TABLE_X509_CERTIFICATE => "X509Certificate",
        TABLE_METADATA => "Metadata",
        _ => return Cow::Owned(format!("Unknown(0x{id:08X})")),
    };
    Cow::Borrowed(name)
}

/// `buf[off..off + n]`, or `None` when that range is not inside `buf`.
pub(crate) fn span(buf: &[u8], off: usize, n: usize) -> Option<&[u8]> {
    buf.get(off..off.checked_add(n)?)
}

pub(crate) fn array<const N: usize>(buf: &[u8], off: usize) -> Option<[u8; N]> {
    buf.get(off..)?.first_chunk().copied()
}

pub(crate) fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    array(buf, off).map(u32::from_be_bytes)
}

fn words(buf: &[u8]) -> impl Iterator<Item = u32> {
    buf.as_chunks().0.iter().copied().map(u32::from_be_bytes)
}

#[derive(Debug)]
pub(crate) struct FileHeader {
    signature: [u8; 4],
    pub(crate) version: u32,
    pub(crate) table_directory_offset: u32,
}

impl FileHeader {
    pub(crate) fn is_keychain(&self) -> bool {
        &self.signature == KEYCHAIN_SIGNATURE
    }
}

pub(crate) fn parse_file_header(buf: &[u8]) -> Result<FileHeader, Reason> {
    span(buf, 0, FILE_HEADER_LEN)
        .and_then(|b| {
            Some(FileHeader {
                signature: array(b, 0)?,
                version: read_u32(b, 4)?,
                table_directory_offset: read_u32(b, 12)?,
            })
        })
        .ok_or_else(|| "file too small for the header".into())
}

/// The absolute offsets of the tables that the directory at `offset` lists.
pub(crate) fn parse_table_directory(buf: &[u8], offset: u32) -> Result<Vec<usize>, Reason> {
    let base = offset as usize;
    let count = base
        .checked_add(UINT32_LEN)
        .and_then(|at| read_u32(buf, at))
        .ok_or("table directory exceeds the file")?;
    let list = buf
        .get(base + TABLE_DIRECTORY_HEADER_LEN..)
        .unwrap_or_default();
    let entries = list
        .get(..(count as usize).saturating_mul(UINT32_LEN))
        .ok_or_else(|| format!("table directory lists {count} tables, more than the file holds"))?;
    Ok(words(entries)
        .filter(|&off| off != 0)
        .filter_map(|off| base.checked_add(off as usize))
        .collect())
}

/// One table of the keychain database, with the schema of its records once schemas are
/// discovered.
#[derive(Debug)]
pub(crate) struct Table {
    pub(crate) id: u32,
    /// Absolute offset of the table in the file.
    pub(crate) offset: usize,
    /// Relative to `offset`.
    pub(crate) record_offsets: Vec<u32>,
    pub(crate) schema: Option<TableSchema>,
}

impl Table {
    /// Parses each record the table lists, through the table's schema.
    pub(crate) fn records<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> Result<impl ExactSizeIterator<Item = Result<Record<'a>, Reason>>, Reason> {
        let schema = self
            .schema
            .as_ref()
            .ok_or_else(|| format!("no schema for table {}", table_name(self.id)))?;
        Ok(self
            .record_offsets
            .iter()
            .map(move |&off| parse_record(buf, self.offset.saturating_add(off as usize), schema)))
    }
}

pub(crate) fn parse_table(buf: &[u8], offset: usize) -> Result<Table, Reason> {
    let (id, count) = span(buf, offset, TABLE_HEADER_LEN)
        .and_then(|header| Some((read_u32(header, 4)?, read_u32(header, 8)?)))
        .ok_or("table header exceeds the file")?;
    let list = buf.get(offset + TABLE_HEADER_LEN..).unwrap_or_default();
    let record_offsets = words(list)
        .take(count as usize)
        .filter(|&off| off != 0 && off.is_multiple_of(4))
        .collect();
    Ok(Table {
        id,
        offset,
        record_offsets,
        schema: None,
    })
}

/// The header of the database blob in the Metadata table, which wraps the database key.
#[derive(Debug)]
pub(crate) struct DbBlob {
    pub(crate) version: u32,
    /// Offset of the wrapped database key from the start of the blob.
    pub(crate) crypto_start: u32,
    pub(crate) total_length: u32,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) iv: [u8; IV_LEN],
}

pub(crate) fn parse_db_blob(buf: &[u8], offset: usize) -> Result<DbBlob, Reason> {
    span(buf, offset, DB_BLOB_LEN)
        .and_then(|b| {
            Some(DbBlob {
                version: read_u32(b, 4)?,
                crypto_start: read_u32(b, 8)?,
                total_length: read_u32(b, 12)?,
                salt: array(b, 44)?,
                iv: array(b, 64)?,
            })
        })
        .ok_or_else(|| "database blob exceeds the file".into())
}

impl DbBlob {
    /// The wrapped database key in `blob`, which starts with the database blob.
    pub(crate) fn ciphertext<'a>(&self, blob: &'a [u8]) -> Result<&'a [u8], Reason> {
        wrapped_key(blob, self.crypto_start, self.total_length)
            .ok_or_else(|| "encrypted database key out of bounds".into())
    }
}

/// The bytes from `crypto_start` to `total_length` of a blob that starts `blob`: where the
/// database blob and every key blob keep their wrapped key.
fn wrapped_key(blob: &[u8], crypto_start: u32, total_length: u32) -> Option<&[u8]> {
    let len = total_length.checked_sub(crypto_start)?;
    span(blob, crypto_start as usize, len as usize).filter(|key| !key.is_empty())
}

/// A Secure Storage Group Password: the encrypted password of a password record, filed under a
/// label that names its record key.
#[derive(Debug)]
pub(crate) struct Ssgp<'a> {
    /// `ssgp` and the 16-byte label: the key of the record keys.
    pub(crate) label: &'a [u8; SSGP_LABEL_LEN],
    pub(crate) iv: &'a [u8; IV_LEN],
    pub(crate) ciphertext: &'a [u8],
}

pub(crate) fn parse_ssgp(buf: &[u8]) -> Result<Ssgp<'_>, Reason> {
    let (label, rest) = buf.split_first_chunk().ok_or("SSGP block too small")?;
    let (iv, ciphertext) = rest.split_first_chunk().ok_or("SSGP block too small")?;
    if !label.starts_with(SECURE_STORAGE_GROUP) {
        let magic = label.get(..SECURE_STORAGE_GROUP.len()).unwrap_or_default();
        return Err(format!("invalid SSGP magic {}", go_quote(magic)).into());
    }
    Ok(Ssgp {
        label,
        iv,
        ciphertext,
    })
}

/// The header of the key blob in a symmetric or private key record, ahead of its wrapped key.
#[derive(Debug)]
pub(crate) struct KeyBlobHeader {
    crypto_start: u32,
    total_length: u32,
    pub(crate) iv: [u8; IV_LEN],
}

pub(crate) fn parse_key_blob_header(buf: &[u8]) -> Result<KeyBlobHeader, Reason> {
    let (magic, header) = span(buf, 0, KEY_BLOB_HEADER_LEN)
        .and_then(|b| {
            let header = KeyBlobHeader {
                crypto_start: read_u32(b, 8)?,
                total_length: read_u32(b, 12)?,
                iv: array(b, 16)?,
            };
            Some((read_u32(b, 0)?, header))
        })
        .ok_or("key blob too small")?;
    if magic != KEY_BLOB_MAGIC {
        return Err(format!("unexpected key blob magic 0x{magic:08X}").into());
    }
    Ok(header)
}

impl KeyBlobHeader {
    /// The wrapped key in `blob`, which starts with this header.
    pub(crate) fn ciphertext<'a>(&self, blob: &'a [u8]) -> Result<&'a [u8], Reason> {
        wrapped_key(blob, self.crypto_start, self.total_length)
            .ok_or_else(|| "wrapped key out of bounds".into())
    }

    /// The SSGP label that a symmetric key in `buf` is filed under.
    pub(crate) fn ssgp_label<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8; SSGP_LABEL_LEN]> {
        let at = (self.total_length as usize).checked_add(WRAPPED_KEY_LABEL_GAP)?;
        buf.get(at..)?
            .first_chunk()
            .filter(|label: &&[u8; SSGP_LABEL_LEN]| label.starts_with(SECURE_STORAGE_GROUP))
    }
}

/// One row of a table, read through the table's schema.
#[derive(Debug)]
pub(crate) struct Record<'a> {
    /// The whole record.
    pub(crate) buf: &'a [u8],
    /// The blob area after the header; empty when absent or truncated.
    pub(crate) blob: &'a [u8],
    /// Everything after the header: the blob and the attribute data.
    pub(crate) payload: &'a [u8],
    /// 1-based offsets of the attribute values, in schema order.
    pub(crate) attr_offsets: Vec<u32>,
    pub(crate) schema: &'a TableSchema,
}

pub(crate) fn parse_record<'a>(
    buf: &'a [u8],
    offset: usize,
    schema: &'a TableSchema,
) -> Result<Record<'a>, Reason> {
    let size = read_u32(buf, offset).ok_or("record offset exceeds the file")?;
    let record = span(buf, offset, size as usize)
        .filter(|_| size != 0)
        .ok_or("invalid record size")?;
    let header_len = (RECORD_HEADER_WORDS + schema.attrs.len()) * UINT32_LEN;
    let (header, payload) = record.split_at_checked(header_len).ok_or_else(|| {
        format!(
            "record too small for its header: need {header_len} bytes, have {}",
            record.len()
        )
    })?;
    let blob_size = read_u32(header, 16).unwrap_or_default();
    Ok(Record {
        buf: record,
        blob: payload.get(..blob_size as usize).unwrap_or_default(),
        payload,
        attr_offsets: words(header).skip(RECORD_HEADER_WORDS).collect(),
        schema,
    })
}

/// Quotes bytes the way Go's `%q` does, so messages match the reference.
fn go_quote(bytes: &[u8]) -> String {
    let mut quoted = String::from('"');
    for &b in bytes {
        match b {
            b'"' => quoted.push_str("\\\""),
            b'\\' => quoted.push_str("\\\\"),
            0x07 => quoted.push_str("\\a"),
            0x08 => quoted.push_str("\\b"),
            0x0C => quoted.push_str("\\f"),
            b'\n' => quoted.push_str("\\n"),
            b'\r' => quoted.push_str("\\r"),
            b'\t' => quoted.push_str("\\t"),
            0x0B => quoted.push_str("\\v"),
            0x20..=0x7E => quoted.push(char::from(b)),
            _ => {
                let _ = write!(quoted, "\\x{b:02x}");
            }
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert on known fixtures"
    )]

    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../tests/data/test.keychain-db");

    #[test]
    fn span_checks_bounds() {
        let buf = b"0123456789";
        assert_eq!(span(buf, 2, 3), Some(&b"234"[..]));
        assert_eq!(span(buf, 7, 3), Some(&b"789"[..]));
        assert_eq!(span(buf, 10, 0), Some(&b""[..]));
        assert_eq!(span(buf, 8, 3), None);
        assert_eq!(span(buf, 2, usize::MAX), None);
        assert_eq!(span(buf, usize::MAX, 1), None);
    }

    #[test]
    fn file_header() {
        let header = parse_file_header(FIXTURE).unwrap();
        assert!(header.is_keychain());
        assert_eq!(header.version, 0x0001_0000);
        assert_eq!(header.table_directory_offset, 20);

        assert!(parse_file_header(&[1, 2, 3]).is_err());
        assert!(parse_file_header(&FIXTURE[..FILE_HEADER_LEN - 1]).is_err());
    }

    fn directory_offset() -> u32 {
        parse_file_header(FIXTURE).unwrap().table_directory_offset
    }

    #[test]
    fn table_directory() {
        let offsets = parse_table_directory(FIXTURE, directory_offset()).unwrap();
        assert_eq!(offsets.len(), 12);
        for off in offsets {
            assert_eq!(parse_table(FIXTURE, off).unwrap().offset, off);
        }

        let mut buf = FIXTURE.to_vec();
        buf[FILE_HEADER_LEN + UINT32_LEN..FILE_HEADER_LEN + 2 * UINT32_LEN]
            .copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_table_directory(&buf, directory_offset()).is_err());
        assert!(parse_table_directory(&buf, u32::MAX).is_err());
    }

    #[test]
    fn table_caps_record_count() {
        let mut buf = vec![0_u8; TABLE_HEADER_LEN + 2 * UINT32_LEN];
        buf[4..8].copy_from_slice(&TABLE_GENERIC_PASSWORD.to_be_bytes());
        buf[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        buf[TABLE_HEADER_LEN..TABLE_HEADER_LEN + 4].copy_from_slice(&8_u32.to_be_bytes());
        buf[TABLE_HEADER_LEN + 4..].copy_from_slice(&3_u32.to_be_bytes());

        let table = parse_table(&buf, 0).unwrap();
        assert_eq!(table.id, TABLE_GENERIC_PASSWORD);
        assert_eq!(table.record_offsets, [8]);
        assert!(parse_table(&buf, buf.len()).is_err());
    }

    #[test]
    fn db_blob() {
        let meta = parse_table_directory(FIXTURE, directory_offset())
            .unwrap()
            .into_iter()
            .map(|off| parse_table(FIXTURE, off).unwrap())
            .find(|t| t.id == TABLE_METADATA)
            .unwrap();
        let blob = parse_db_blob(FIXTURE, meta.offset + METADATA_DB_BLOB_OFFSET).unwrap();
        assert_eq!(blob.version, 0x0000_0100);
        assert_eq!(blob.crypto_start, 120);
        assert_eq!(blob.total_length, 168);
        assert_eq!(
            hex::encode(blob.salt),
            "fc143c45cce245f3e54fbb39141a894e2870dd85"
        );

        assert!(parse_db_blob(FIXTURE, FIXTURE.len() - DB_BLOB_LEN + 1).is_err());
    }

    #[test]
    fn ssgp() {
        let buf = b"ssgp0123456789abcdefivivivivencrypted";
        let block = parse_ssgp(buf).unwrap();
        assert_eq!(block.label, b"ssgp0123456789abcdef");
        assert_eq!(block.iv, b"iviviviv");
        assert_eq!(block.ciphertext, b"encrypted");

        assert!(parse_ssgp(&buf[..27]).is_err());
        assert_eq!(
            parse_ssgp(b"\0\0\x01p0123456789abcdefiviviviv").unwrap_err(),
            Reason::from(r#"invalid SSGP magic "\x00\x00\x01p""#)
        );
    }

    #[test]
    fn key_blob_header() {
        let mut buf = vec![0_u8; KEY_BLOB_HEADER_LEN + 8];
        buf[0..4].copy_from_slice(&KEY_BLOB_MAGIC.to_be_bytes());
        buf[8..12].copy_from_slice(&24_u32.to_be_bytes());
        buf[12..16].copy_from_slice(&32_u32.to_be_bytes());
        buf[16..24].copy_from_slice(b"iviviviv");
        buf[24..].copy_from_slice(b"wrapped!");

        let mut header = parse_key_blob_header(&buf).unwrap();
        assert_eq!(&header.iv, b"iviviviv");
        assert_eq!(header.ciphertext(&buf).unwrap(), b"wrapped!");

        header.total_length = 33;
        assert!(header.ciphertext(&buf).is_err());
        header.total_length = header.crypto_start;
        assert!(header.ciphertext(&buf).is_err());

        assert!(parse_key_blob_header(&buf[..KEY_BLOB_HEADER_LEN - 1]).is_err());
        buf[0] = 0;
        assert!(parse_key_blob_header(&buf).is_err());
    }

    #[test]
    fn record_rejects_bad_sizes() {
        let schema = TableSchema::new(vec![crate::schema::AttrDef::new(
            "a",
            crate::schema::Format::UInt32,
        )]);
        let mut buf = vec![0_u8; 64];
        assert!(parse_record(&buf, 0, &schema).is_err(), "zero size");

        buf[..4].copy_from_slice(&65_u32.to_be_bytes());
        assert!(parse_record(&buf, 0, &schema).is_err(), "size past the end");

        buf[..4].copy_from_slice(&8_u32.to_be_bytes());
        assert!(
            parse_record(&buf, 0, &schema).is_err(),
            "size smaller than the header"
        );

        assert!(
            parse_record(&buf, buf.len(), &schema).is_err(),
            "offset past the end"
        );
    }
}
