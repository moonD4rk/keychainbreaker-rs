//! Schema discovery, and attribute decoding by the format the file itself declares.

use std::collections::HashMap;
use std::iter;

use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::error::Reason;
use crate::parse::{Record, TIME_DATE_LEN, Table, TableId, U32_LEN, read_u32, span};

/// Attribute names. Most are four-character codes; `PrintName`, `Alias` and the key attributes
/// are names.
pub(crate) mod attr {
    pub(crate) const SERVICE: &str = "svce";
    pub(crate) const ACCOUNT: &str = "acct";
    pub(crate) const DESCRIPTION: &str = "desc";
    pub(crate) const COMMENT: &str = "icmt";
    pub(crate) const CREATOR: &str = "crtr";
    pub(crate) const TYPE: &str = "type";
    pub(crate) const PRINT_NAME: &str = "PrintName";
    pub(crate) const ALIAS: &str = "Alias";
    pub(crate) const CREATED: &str = "cdat";
    pub(crate) const MODIFIED: &str = "mdat";
    pub(crate) const SERVER: &str = "srvr";
    pub(crate) const SECURITY_DOMAIN: &str = "sdmn";
    pub(crate) const PROTOCOL: &str = "ptcl";
    pub(crate) const AUTH_TYPE: &str = "atyp";
    pub(crate) const PORT: &str = "port";
    pub(crate) const PATH: &str = "path";
    pub(crate) const LABEL: &str = "Label";
    pub(crate) const KEY_CLASS: &str = "KeyClass";
    pub(crate) const KEY_TYPE: &str = "KeyType";
    pub(crate) const KEY_SIZE_IN_BITS: &str = "KeySizeInBits";
    pub(crate) const CERT_TYPE: &str = "ctyp";
    pub(crate) const CERT_ENCODING: &str = "cenc";
    /// The certificate table's print name.
    pub(crate) const CERT_LABEL: &str = "labl";
    pub(crate) const SUBJECT: &str = "subj";
    pub(crate) const ISSUER: &str = "issu";
    pub(crate) const SERIAL: &str = "snbr";

    pub(super) const RELATION_ID: &str = "RelationID";
    pub(super) const ATTRIBUTE_ID: &str = "AttributeID";
    pub(super) const ATTRIBUTE_NAME_FORMAT: &str = "AttributeNameFormat";
    pub(super) const ATTRIBUTE_NAME: &str = "AttributeName";
    pub(super) const ATTRIBUTE_NAME_ID: &str = "AttributeNameID";
    pub(super) const ATTRIBUTE_FORMAT: &str = "AttributeFormat";
}

/// An attribute format (`CSSM_DB_ATTRIBUTE_FORMAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    String,
    SInt32,
    UInt32,
    TimeDate,
    Blob,
    Other,
}

impl From<u32> for Format {
    fn from(code: u32) -> Self {
        match code {
            0 => Self::String,
            1 => Self::SInt32,
            2 => Self::UInt32,
            5 => Self::TimeDate,
            6 => Self::Blob,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttrDef {
    pub(crate) name: String,
    pub(crate) format: Format,
}

impl AttrDef {
    pub(crate) fn new(name: impl Into<String>, format: Format) -> Self {
        Self {
            name: name.into(),
            format,
        }
    }
}

/// A table's attributes in record order.
#[derive(Debug, Clone)]
pub(crate) struct TableSchema {
    pub(crate) attrs: Vec<AttrDef>,
    index: HashMap<String, usize>,
}

impl TableSchema {
    pub(crate) fn new(attrs: Vec<AttrDef>) -> Self {
        let index = attrs
            .iter()
            .enumerate()
            .map(|(position, attr)| (attr.name.clone(), position))
            .collect();
        Self { attrs, index }
    }

    /// The format of the named attribute and its position in the record.
    fn get(&self, name: &str) -> Option<(Format, usize)> {
        let position = *self.index.get(name)?;
        Some((self.attrs.get(position)?.format, position))
    }
}

/// The schema of the SchemaAttributes table, which holds the schema of every other table.
fn schema_attributes_schema() -> TableSchema {
    TableSchema::new(
        [
            (attr::RELATION_ID, Format::UInt32),
            (attr::ATTRIBUTE_ID, Format::UInt32),
            (attr::ATTRIBUTE_NAME_FORMAT, Format::UInt32),
            (attr::ATTRIBUTE_NAME, Format::String),
            (attr::ATTRIBUTE_NAME_ID, Format::Blob),
            (attr::ATTRIBUTE_FORMAT, Format::UInt32),
        ]
        .map(|(name, format)| AttrDef::new(name, format))
        .into(),
    )
}

/// Reads the SchemaAttributes table, which holds the schema of every other table.
pub(crate) fn discover(
    buf: &[u8],
    tables: &HashMap<TableId, Table>,
) -> Result<HashMap<TableId, TableSchema>, Reason> {
    let attributes = tables.get(&TableId::SCHEMA_ATTRIBUTES).ok_or_else(|| {
        format!(
            "SchemaAttributes table (0x{:08X}) not found",
            TableId::SCHEMA_ATTRIBUTES.0
        )
    })?;
    let bootstrap = schema_attributes_schema();
    let mut discovered: HashMap<TableId, Vec<AttrDef>> = HashMap::new();
    for record in attributes.records(buf, &bootstrap).flatten() {
        let relation = TableId(record.u32_attr(attr::RELATION_ID).unwrap_or_default());
        if relation == TableId::SCHEMA_INFO {
            continue;
        }
        let format = record.u32_attr(attr::ATTRIBUTE_FORMAT).unwrap_or_default();
        discovered.entry(relation).or_default().push(AttrDef {
            name: attr_name(&record),
            format: format.into(),
        });
    }
    Ok(discovered
        .into_iter()
        .map(|(id, attrs)| (id, TableSchema::new(attrs)))
        .collect())
}

/// Prefers the four-character code in `AttributeID` and falls back to the `AttributeName` string.
fn attr_name(record: &Record<'_>) -> String {
    let id = record.u32_attr(attr::ATTRIBUTE_ID).unwrap_or_default();
    let code = id.to_be_bytes();
    if code.iter().all(|byte| matches!(byte, 0x20..=0x7E)) {
        return code.into_iter().map(char::from).collect();
    }
    record
        .text_attr(attr::ATTRIBUTE_NAME)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("attr_0x{id:08x}"))
}

/// A `TimeDate` value, stored as `YYYYMMDDhhmmssZ` and padded with NUL bytes.
const TIME_FORMAT: &[BorrowedFormatItem<'_>] =
    format_description!("[year][month][day][hour][minute][second]Z");

/// Attribute values by name. An attribute is `None` when the record does not have it, when it
/// has another format, or when its value lies outside the record.
impl Record<'_> {
    /// The format of the named attribute and the offset of its value in the record.
    fn attr(&self, name: &str) -> Option<(Format, usize)> {
        let (format, position) = self.schema.get(name)?;
        let offset = (*self.attr_offsets.get(position)? as usize).checked_sub(1)?;
        Some((format, offset))
    }

    /// The value of a string or blob attribute, which is stored after its length.
    fn length_prefixed(&self, offset: usize) -> Option<&[u8]> {
        let len = read_u32(self.buf, offset)?;
        span(self.buf, offset.checked_add(U32_LEN)?, len as usize)
    }

    /// A string or blob attribute.
    pub(crate) fn bytes_attr(&self, name: &str) -> Option<Vec<u8>> {
        match self.attr(name)? {
            (Format::String | Format::Blob, offset) => {
                self.length_prefixed(offset).map(<[u8]>::to_vec)
            }
            _ => None,
        }
    }

    /// A string or blob attribute as text, or an integer attribute as its four-character code.
    pub(crate) fn text_attr(&self, name: &str) -> Option<String> {
        let raw = match self.attr(name)? {
            (Format::String | Format::Blob, offset) => self.length_prefixed(offset)?,
            (Format::UInt32 | Format::SInt32, offset) => span(self.buf, offset, U32_LEN)?,
            _ => return None,
        };
        Some(text(trim_nul(raw)))
    }

    pub(crate) fn u32_attr(&self, name: &str) -> Option<u32> {
        match self.attr(name)? {
            (Format::UInt32 | Format::SInt32, offset) => read_u32(self.buf, offset),
            _ => None,
        }
    }

    pub(crate) fn time_attr(&self, name: &str) -> Option<OffsetDateTime> {
        let (Format::TimeDate, offset) = self.attr(name)? else {
            return None;
        };
        let value = core::str::from_utf8(trim_nul(span(self.buf, offset, TIME_DATE_LEN)?)).ok()?;
        PrimitiveDateTime::parse(value, TIME_FORMAT)
            .ok()
            .map(PrimitiveDateTime::assume_utc)
    }
}

const fn trim_nul(mut bytes: &[u8]) -> &[u8] {
    while let [rest @ .., 0] = bytes {
        bytes = rest;
    }
    bytes
}

/// Decodes text as Go's JSON encoder reads a Go string: each invalid byte becomes U+FFFD.
pub(crate) fn text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(iter::repeat_n(
            char::REPLACEMENT_CHARACTER,
            chunk.invalid().len(),
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert on known fixtures"
    )]

    use time::macros::datetime;

    use super::*;
    use crate::parse::FileHeader;

    const FIXTURE: &[u8] = include_bytes!("../tests/data/test.keychain-db");

    fn fixture_schemas() -> HashMap<TableId, TableSchema> {
        let tables = FileHeader::parse(FIXTURE)
            .unwrap()
            .table_offsets(FIXTURE)
            .unwrap()
            .into_iter()
            .map(|offset| Table::parse(FIXTURE, offset).unwrap())
            .map(|table| (table.id, table))
            .collect();
        discover(FIXTURE, &tables).unwrap()
    }

    // The bootstrap schema once listed five SchemaAttributes columns instead of six, so every
    // format read as 0 and AuthType came back as its length prefix.
    #[test]
    fn discover_reads_formats() {
        let schemas = fixture_schemas();
        let cases = [
            (TableId::GENERIC_PASSWORD, attr::SERVICE, Format::Blob),
            (TableId::GENERIC_PASSWORD, attr::PRINT_NAME, Format::Blob),
            (TableId::GENERIC_PASSWORD, attr::CREATED, Format::TimeDate),
            (TableId::GENERIC_PASSWORD, attr::CREATOR, Format::UInt32),
            (TableId::INTERNET_PASSWORD, attr::AUTH_TYPE, Format::Blob),
            (TableId::INTERNET_PASSWORD, attr::PROTOCOL, Format::UInt32),
            (TableId::INTERNET_PASSWORD, attr::PORT, Format::UInt32),
            (TableId::PRIVATE_KEY, attr::LABEL, Format::Blob),
            (TableId::PRIVATE_KEY, attr::KEY_SIZE_IN_BITS, Format::UInt32),
            (TableId::X509_CERTIFICATE, attr::SUBJECT, Format::Blob),
        ];
        for (table, name, format) in cases {
            assert_eq!(
                schemas[&table].get(name).map(|(format, _)| format),
                Some(format),
                "{table}.{name}"
            );
        }
        assert_eq!(schemas[&TableId::GENERIC_PASSWORD].attrs.len(), 16);
    }

    /// Lays out one value per attribute the way a keychain record stores it, after a header of
    /// zeros.
    fn record_buf(values: &[Option<&[u8]>]) -> (Vec<u8>, Vec<u32>) {
        let mut buf = vec![0_u8; (6 + values.len()) * U32_LEN];
        let offsets = values
            .iter()
            .map(|value| {
                value.map_or(0, |value| {
                    let offset = u32::try_from(buf.len()).unwrap() + 1;
                    buf.extend_from_slice(value);
                    offset
                })
            })
            .collect();
        (buf, offsets)
    }

    fn length_prefixed(value: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn attribute_decoding_follows_the_format() {
        let schema = TableSchema::new(vec![
            AttrDef::new("blob", Format::Blob),
            AttrDef::new("string", Format::String),
            AttrDef::new("code", Format::UInt32),
            AttrDef::new("time", Format::TimeDate),
            AttrDef::new("empty", Format::Blob),
            AttrDef::new("absent", Format::Blob),
        ]);
        let (buf, attr_offsets) = record_buf(&[
            Some(&length_prefixed(b"dflt")),
            Some(&length_prefixed(b"name\0\0")),
            Some(b"htps"),
            Some(b"20260327153643Z\0"),
            Some(&length_prefixed(b"")),
            None,
        ]);
        let record = Record {
            buf: &buf,
            blob: &[],
            payload: &[],
            attr_offsets,
            schema: &schema,
        };

        assert_eq!(record.text_attr("blob").as_deref(), Some("dflt"));
        assert_eq!(record.bytes_attr("blob").as_deref(), Some(&b"dflt"[..]));
        assert_eq!(record.text_attr("string").as_deref(), Some("name"));
        assert_eq!(record.text_attr("code").as_deref(), Some("htps"));
        assert_eq!(record.u32_attr("code"), Some(0x6874_7073));
        assert_eq!(
            record.time_attr("time"),
            Some(datetime!(2026-03-27 15:36:43 UTC))
        );

        assert_eq!(record.u32_attr("blob"), None, "a blob is not an integer");
        assert_eq!(record.bytes_attr("code"), None, "an integer is not a blob");
        assert_eq!(record.time_attr("blob"), None, "a blob is not a time");
        assert_eq!(record.text_attr("empty").as_deref(), Some(""));
        assert_eq!(record.bytes_attr("empty").as_deref(), Some(&b""[..]));
        assert_eq!(record.text_attr("absent"), None);
        assert_eq!(record.text_attr("unknown"), None);
    }

    #[test]
    fn attribute_decoding_stays_in_bounds() {
        let schema = TableSchema::new(vec![AttrDef::new("blob", Format::Blob)]);
        let (buf, mut attr_offsets) = record_buf(&[Some(&[0xFF, 0xFF, 0xFF, 0xFF, b'x'])]);
        let len = u32::try_from(buf.len()).unwrap();
        let mut record = Record {
            buf: &buf,
            blob: &[],
            payload: &[],
            attr_offsets: attr_offsets.clone(),
            schema: &schema,
        };
        assert_eq!(record.text_attr("blob"), None);
        assert_eq!(record.bytes_attr("blob"), None);

        attr_offsets[0] = len + 10;
        record.attr_offsets = attr_offsets;
        assert_eq!(record.text_attr("blob"), None);
    }

    #[test]
    fn text_replaces_each_invalid_byte() {
        assert_eq!(text(b"ok"), "ok");
        assert_eq!(text(&[0xFF, b'a']), "\u{FFFD}a");
        assert_eq!(text(&[0xF0, 0x9F, 0x98, b'a']), "\u{FFFD}\u{FFFD}\u{FFFD}a");
        assert_eq!(trim_nul(b"abc\0\0"), b"abc");
        assert_eq!(trim_nul(b"\0"), b"");
    }
}
