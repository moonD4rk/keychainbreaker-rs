//! Binary structures of the keychain file. Every read is bounds-checked.

use std::fmt::{self, Write as _};

use crate::crypto::IV_LEN;
use crate::error::Reason;
use crate::schema::TableSchema;

pub(crate) const U32_LEN: usize = size_of::<u32>();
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

/// Identifies a table of the keychain database: a CSSM record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct TableId(pub(crate) u32);

impl TableId {
    pub(crate) const SCHEMA_INFO: Self = Self(0x0000_0000);
    const SCHEMA_INDEXES: Self = Self(0x0000_0001);
    pub(crate) const SCHEMA_ATTRIBUTES: Self = Self(0x0000_0002);
    const SCHEMA_PARSING_MODULE: Self = Self(0x0000_0003);
    const PUBLIC_KEY: Self = Self(0x0000_000F);
    pub(crate) const PRIVATE_KEY: Self = Self(0x0000_0010);
    pub(crate) const SYMMETRIC_KEY: Self = Self(0x0000_0011);
    pub(crate) const GENERIC_PASSWORD: Self = Self(0x8000_0000);
    pub(crate) const INTERNET_PASSWORD: Self = Self(0x8000_0001);
    const APPLE_SHARE_PASSWORD: Self = Self(0x8000_0002);
    pub(crate) const X509_CERTIFICATE: Self = Self(0x8000_1000);
    pub(crate) const METADATA: Self = Self(0x8000_8000);
}

/// The table's name, for log records and error messages.
impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::SCHEMA_INFO => "SchemaInfo",
            Self::SCHEMA_INDEXES => "SchemaIndexes",
            Self::SCHEMA_ATTRIBUTES => "SchemaAttributes",
            Self::SCHEMA_PARSING_MODULE => "SchemaParsingModule",
            Self::PUBLIC_KEY => "PublicKey",
            Self::PRIVATE_KEY => "PrivateKey",
            Self::SYMMETRIC_KEY => "SymmetricKey",
            Self::GENERIC_PASSWORD => "GenericPassword",
            Self::INTERNET_PASSWORD => "InternetPassword",
            Self::APPLE_SHARE_PASSWORD => "AppleSharePassword",
            Self::X509_CERTIFICATE => "X509Certificate",
            Self::METADATA => "Metadata",
            Self(id) => return write!(f, "Unknown(0x{id:08X})"),
        };
        f.write_str(name)
    }
}

/// `buf[offset..offset + len]`, or `None` when that range is not inside `buf`.
pub(crate) fn span(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    buf.get(offset..offset.checked_add(len)?)
}

pub(crate) fn array<const N: usize>(buf: &[u8], offset: usize) -> Option<[u8; N]> {
    buf.get(offset..)?.first_chunk().copied()
}

pub(crate) fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    array(buf, offset).map(u32::from_be_bytes)
}

fn words(buf: &[u8]) -> impl Iterator<Item = u32> {
    buf.as_chunks().0.iter().copied().map(u32::from_be_bytes)
}

#[derive(Debug)]
pub(crate) struct FileHeader {
    signature: [u8; 4],
    pub(crate) version: u32,
    table_directory_offset: u32,
}

impl FileHeader {
    pub(crate) fn parse(buf: &[u8]) -> Result<Self, Reason> {
        span(buf, 0, FILE_HEADER_LEN)
            .and_then(|header| {
                Some(Self {
                    signature: array(header, 0)?,
                    version: read_u32(header, 4)?,
                    table_directory_offset: read_u32(header, 12)?,
                })
            })
            .ok_or_else(|| "file too small for the header".into())
    }

    pub(crate) fn is_keychain(&self) -> bool {
        &self.signature == KEYCHAIN_SIGNATURE
    }

    /// The absolute offsets of the tables that the header's directory lists.
    pub(crate) fn table_offsets(&self, buf: &[u8]) -> Result<Vec<usize>, Reason> {
        let base = self.table_directory_offset as usize;
        let count = base
            .checked_add(U32_LEN)
            .and_then(|at| read_u32(buf, at))
            .ok_or("table directory exceeds the file")?;
        let list = buf
            .get(base + TABLE_DIRECTORY_HEADER_LEN..)
            .unwrap_or_default();
        let entries = list
            .get(..(count as usize).saturating_mul(U32_LEN))
            .ok_or_else(|| {
                format!("table directory lists {count} tables, more than the file holds")
            })?;
        Ok(words(entries)
            .filter(|&offset| offset != 0)
            .filter_map(|offset| base.checked_add(offset as usize))
            .collect())
    }
}

/// One table of the keychain database.
#[derive(Debug)]
pub(crate) struct Table {
    pub(crate) id: TableId,
    /// Absolute offset of the table in the file.
    pub(crate) offset: usize,
    /// Relative to `offset`.
    pub(crate) record_offsets: Vec<u32>,
}

impl Table {
    pub(crate) fn parse(buf: &[u8], offset: usize) -> Result<Self, Reason> {
        let (id, count) = span(buf, offset, TABLE_HEADER_LEN)
            .and_then(|header| Some((read_u32(header, 4)?, read_u32(header, 8)?)))
            .ok_or("table header exceeds the file")?;
        let list = buf.get(offset + TABLE_HEADER_LEN..).unwrap_or_default();
        let record_offsets = words(list)
            .take(count as usize)
            .filter(|&offset| offset != 0 && offset.is_multiple_of(4))
            .collect();
        Ok(Self {
            id: TableId(id),
            offset,
            record_offsets,
        })
    }

    /// Parses each record the table lists, through `schema`.
    pub(crate) fn records<'a>(
        &'a self,
        buf: &'a [u8],
        schema: &'a TableSchema,
    ) -> impl ExactSizeIterator<Item = Result<Record<'a>, Reason>> {
        self.record_offsets.iter().map(move |&offset| {
            Record::parse(buf, self.offset.saturating_add(offset as usize), schema)
        })
    }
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

impl DbBlob {
    pub(crate) fn parse(buf: &[u8], offset: usize) -> Result<Self, Reason> {
        span(buf, offset, DB_BLOB_LEN)
            .and_then(|blob| {
                Some(Self {
                    version: read_u32(blob, 4)?,
                    crypto_start: read_u32(blob, 8)?,
                    total_length: read_u32(blob, 12)?,
                    salt: array(blob, 44)?,
                    iv: array(blob, 64)?,
                })
            })
            .ok_or_else(|| "database blob exceeds the file".into())
    }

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

impl<'a> Ssgp<'a> {
    pub(crate) fn parse(buf: &'a [u8]) -> Result<Self, Reason> {
        let (label, rest) = buf.split_first_chunk().ok_or("SSGP block too small")?;
        let (iv, ciphertext) = rest.split_first_chunk().ok_or("SSGP block too small")?;
        if !label.starts_with(SECURE_STORAGE_GROUP) {
            let magic = label.get(..SECURE_STORAGE_GROUP.len()).unwrap_or_default();
            return Err(format!("invalid SSGP magic {}", go_quote(magic)).into());
        }
        Ok(Self {
            label,
            iv,
            ciphertext,
        })
    }
}

/// The header of the key blob in a symmetric or private key record, ahead of its wrapped key.
#[derive(Debug)]
pub(crate) struct KeyBlobHeader {
    crypto_start: u32,
    total_length: u32,
    pub(crate) iv: [u8; IV_LEN],
}

impl KeyBlobHeader {
    pub(crate) fn parse(buf: &[u8]) -> Result<Self, Reason> {
        let (magic, header) = span(buf, 0, KEY_BLOB_HEADER_LEN)
            .and_then(|blob| {
                let header = Self {
                    crypto_start: read_u32(blob, 8)?,
                    total_length: read_u32(blob, 12)?,
                    iv: array(blob, 16)?,
                };
                Some((read_u32(blob, 0)?, header))
            })
            .ok_or("key blob too small")?;
        if magic != KEY_BLOB_MAGIC {
            return Err(format!("unexpected key blob magic 0x{magic:08X}").into());
        }
        Ok(header)
    }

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
    /// 1-based offsets of the attribute values, in schema order; 0 for an attribute the record
    /// does not have.
    pub(crate) attr_offsets: Vec<u32>,
    pub(crate) schema: &'a TableSchema,
}

impl<'a> Record<'a> {
    pub(crate) fn parse(
        buf: &'a [u8],
        offset: usize,
        schema: &'a TableSchema,
    ) -> Result<Self, Reason> {
        let size = read_u32(buf, offset).ok_or("record offset exceeds the file")?;
        let record = span(buf, offset, size as usize)
            .filter(|_| size != 0)
            .ok_or("invalid record size")?;
        let header_len = (RECORD_HEADER_WORDS + schema.attrs.len()) * U32_LEN;
        let (header, payload) = record.split_at_checked(header_len).ok_or_else(|| {
            format!(
                "record too small for its header: need {header_len} bytes, have {}",
                record.len()
            )
        })?;
        let blob_size = read_u32(header, 16).unwrap_or_default();
        Ok(Self {
            buf: record,
            blob: payload.get(..blob_size as usize).unwrap_or_default(),
            payload,
            attr_offsets: words(header).skip(RECORD_HEADER_WORDS).collect(),
            schema,
        })
    }
}

/// Quotes bytes the way Go's `%q` does, so messages match the reference.
fn go_quote(bytes: &[u8]) -> String {
    let mut quoted = String::from('"');
    for &byte in bytes {
        match byte {
            b'"' => quoted.push_str("\\\""),
            b'\\' => quoted.push_str("\\\\"),
            0x07 => quoted.push_str("\\a"),
            0x08 => quoted.push_str("\\b"),
            0x0C => quoted.push_str("\\f"),
            b'\n' => quoted.push_str("\\n"),
            b'\r' => quoted.push_str("\\r"),
            b'\t' => quoted.push_str("\\t"),
            0x0B => quoted.push_str("\\v"),
            0x20..=0x7E => quoted.push(char::from(byte)),
            _ => {
                let _ = write!(quoted, "\\x{byte:02x}");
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
    fn table_id_names_itself() {
        assert_eq!(TableId::GENERIC_PASSWORD.to_string(), "GenericPassword");
        assert_eq!(TableId(0x1234).to_string(), "Unknown(0x00001234)");
    }

    #[test]
    fn file_header() {
        let header = FileHeader::parse(FIXTURE).unwrap();
        assert!(header.is_keychain());
        assert_eq!(header.version, 0x0001_0000);
        assert_eq!(header.table_directory_offset, 20);

        assert!(FileHeader::parse(&[1, 2, 3]).is_err());
        assert!(FileHeader::parse(&FIXTURE[..FILE_HEADER_LEN - 1]).is_err());
    }

    #[test]
    fn table_directory() {
        let mut header = FileHeader::parse(FIXTURE).unwrap();
        let offsets = header.table_offsets(FIXTURE).unwrap();
        assert_eq!(offsets.len(), 12);
        for offset in offsets {
            assert_eq!(Table::parse(FIXTURE, offset).unwrap().offset, offset);
        }

        let mut buf = FIXTURE.to_vec();
        buf[FILE_HEADER_LEN + U32_LEN..FILE_HEADER_LEN + 2 * U32_LEN]
            .copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(header.table_offsets(&buf).is_err());
        header.table_directory_offset = u32::MAX;
        assert!(header.table_offsets(&buf).is_err());
    }

    #[test]
    fn table_caps_record_count() {
        let mut buf = vec![0_u8; TABLE_HEADER_LEN + 2 * U32_LEN];
        buf[4..8].copy_from_slice(&TableId::GENERIC_PASSWORD.0.to_be_bytes());
        buf[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        buf[TABLE_HEADER_LEN..TABLE_HEADER_LEN + 4].copy_from_slice(&8_u32.to_be_bytes());
        buf[TABLE_HEADER_LEN + 4..].copy_from_slice(&3_u32.to_be_bytes());

        let table = Table::parse(&buf, 0).unwrap();
        assert_eq!(table.id, TableId::GENERIC_PASSWORD);
        assert_eq!(table.record_offsets, [8]);
        assert!(Table::parse(&buf, buf.len()).is_err());
    }

    #[test]
    fn db_blob() {
        let metadata = FileHeader::parse(FIXTURE)
            .unwrap()
            .table_offsets(FIXTURE)
            .unwrap()
            .into_iter()
            .map(|offset| Table::parse(FIXTURE, offset).unwrap())
            .find(|table| table.id == TableId::METADATA)
            .unwrap();
        let blob = DbBlob::parse(FIXTURE, metadata.offset + METADATA_DB_BLOB_OFFSET).unwrap();
        assert_eq!(blob.version, 0x0000_0100);
        assert_eq!(blob.crypto_start, 120);
        assert_eq!(blob.total_length, 168);
        assert_eq!(
            hex::encode(blob.salt),
            "fc143c45cce245f3e54fbb39141a894e2870dd85"
        );

        assert!(DbBlob::parse(FIXTURE, FIXTURE.len() - DB_BLOB_LEN + 1).is_err());
    }

    #[test]
    fn ssgp() {
        let buf = b"ssgp0123456789abcdefivivivivencrypted";
        let block = Ssgp::parse(buf).unwrap();
        assert_eq!(block.label, b"ssgp0123456789abcdef");
        assert_eq!(block.iv, b"iviviviv");
        assert_eq!(block.ciphertext, b"encrypted");

        assert!(Ssgp::parse(&buf[..27]).is_err());
        assert_eq!(
            Ssgp::parse(b"\0\0\x01p0123456789abcdefiviviviv").unwrap_err(),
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

        let mut header = KeyBlobHeader::parse(&buf).unwrap();
        assert_eq!(&header.iv, b"iviviviv");
        assert_eq!(header.ciphertext(&buf).unwrap(), b"wrapped!");

        header.total_length = 33;
        assert!(header.ciphertext(&buf).is_err());
        header.total_length = header.crypto_start;
        assert!(header.ciphertext(&buf).is_err());

        assert!(KeyBlobHeader::parse(&buf[..KEY_BLOB_HEADER_LEN - 1]).is_err());
        buf[0] = 0;
        assert!(KeyBlobHeader::parse(&buf).is_err());
    }

    #[test]
    fn record_rejects_bad_sizes() {
        let schema = TableSchema::new(vec![crate::schema::AttrDef::new(
            "a",
            crate::schema::Format::UInt32,
        )]);
        let mut buf = vec![0_u8; 64];
        assert!(Record::parse(&buf, 0, &schema).is_err(), "zero size");

        buf[..4].copy_from_slice(&65_u32.to_be_bytes());
        assert!(
            Record::parse(&buf, 0, &schema).is_err(),
            "size past the end"
        );

        buf[..4].copy_from_slice(&8_u32.to_be_bytes());
        assert!(
            Record::parse(&buf, 0, &schema).is_err(),
            "size smaller than the header"
        );

        assert!(
            Record::parse(&buf, buf.len(), &schema).is_err(),
            "offset past the end"
        );
    }
}
