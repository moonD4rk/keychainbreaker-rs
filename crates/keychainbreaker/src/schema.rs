//! Schema discovery, and attribute decoding by the format the file itself declares.

use std::collections::HashMap;
use std::iter;

use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::error::Reason;
use crate::parse::{
    Record, TABLE_SCHEMA_ATTRIBUTES, TABLE_SCHEMA_INFO, TIME_DATE_LEN, Table, UINT32_LEN,
    parse_record, read_u32, span,
};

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
            .map(|(i, a)| (a.name.clone(), i))
            .collect();
        Self { attrs, index }
    }

    /// The format of the named attribute and its position in the record.
    fn get(&self, name: &str) -> Option<(Format, usize)> {
        let i = *self.index.get(name)?;
        Some((self.attrs.get(i)?.format, i))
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

/// Reads the SchemaAttributes table and gives every table the schema of its records.
pub(crate) fn attach_schemas(buf: &[u8], tables: &mut HashMap<u32, Table>) -> Result<(), Reason> {
    let bootstrap = schema_attributes_schema();
    let attrs_table = tables.get(&TABLE_SCHEMA_ATTRIBUTES).ok_or_else(|| {
        format!("SchemaAttributes table (0x{TABLE_SCHEMA_ATTRIBUTES:08X}) not found")
    })?;
    let mut discovered: HashMap<u32, Vec<AttrDef>> = HashMap::new();
    for &off in &attrs_table.record_offsets {
        let offset = attrs_table.offset.saturating_add(off as usize);
        let Ok(rec) = parse_record(buf, offset, &bootstrap) else {
            continue;
        };
        let relation = rec.uint32_attr(attr::RELATION_ID);
        if relation == TABLE_SCHEMA_INFO {
            continue;
        }
        discovered.entry(relation).or_default().push(AttrDef {
            name: attr_name(&rec),
            format: rec.uint32_attr(attr::ATTRIBUTE_FORMAT).into(),
        });
    }

    if let Some(attrs_table) = tables.get_mut(&TABLE_SCHEMA_ATTRIBUTES) {
        attrs_table.schema = Some(bootstrap);
    }
    for (id, attrs) in discovered {
        if let Some(table) = tables.get_mut(&id) {
            table.schema = Some(TableSchema::new(attrs));
        }
    }
    Ok(())
}

/// Prefers the four-character code in `AttributeID` and falls back to the `AttributeName` string.
fn attr_name(rec: &Record<'_>) -> String {
    let id = rec.uint32_attr(attr::ATTRIBUTE_ID);
    let code = id.to_be_bytes();
    if code.iter().all(|b| matches!(b, 0x20..=0x7E)) {
        return code.into_iter().map(char::from).collect();
    }
    match rec.text_attr(attr::ATTRIBUTE_NAME) {
        name if name.is_empty() => format!("attr_0x{id:08x}"),
        name => name,
    }
}

/// A `TimeDate` value, stored as `YYYYMMDDhhmmssZ` and padded with NUL bytes.
const TIME_FORMAT: &[BorrowedFormatItem<'_>] =
    format_description!("[year][month][day][hour][minute][second]Z");

impl Record<'_> {
    /// The format of the named attribute and the offset of its value in the record.
    fn attr(&self, name: &str) -> Option<(Format, usize)> {
        let (format, i) = self.schema.get(name)?;
        let pos = (*self.attr_offsets.get(i)? as usize).checked_sub(1)?;
        Some((format, pos))
    }

    /// The value of a string or blob attribute, which is stored after its length.
    fn length_prefixed(&self, pos: usize) -> &[u8] {
        read_u32(self.buf, pos)
            .and_then(|n| span(self.buf, pos + UINT32_LEN, n as usize))
            .unwrap_or_default()
    }

    /// A string or blob attribute; empty when the record has none.
    pub(crate) fn bytes_attr(&self, name: &str) -> Vec<u8> {
        match self.attr(name) {
            Some((Format::String | Format::Blob, pos)) => self.length_prefixed(pos).to_vec(),
            _ => Vec::new(),
        }
    }

    /// A string or blob attribute as text, or an integer attribute as its four-character code.
    pub(crate) fn text_attr(&self, name: &str) -> String {
        let raw = match self.attr(name) {
            Some((Format::String | Format::Blob, pos)) => self.length_prefixed(pos),
            Some((Format::UInt32 | Format::SInt32, pos)) => {
                span(self.buf, pos, UINT32_LEN).unwrap_or_default()
            }
            _ => &[],
        };
        text(trim_nul(raw))
    }

    pub(crate) fn uint32_attr(&self, name: &str) -> u32 {
        match self.attr(name) {
            Some((Format::UInt32 | Format::SInt32, pos)) => {
                read_u32(self.buf, pos).unwrap_or_default()
            }
            _ => 0,
        }
    }

    pub(crate) fn time_attr(&self, name: &str) -> Option<OffsetDateTime> {
        let (Format::TimeDate, pos) = self.attr(name)? else {
            return None;
        };
        let value = core::str::from_utf8(trim_nul(span(self.buf, pos, TIME_DATE_LEN)?)).ok()?;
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
    use crate::Keychain;
    use crate::parse::{
        TABLE_GENERIC_PASSWORD, TABLE_INTERNET_PASSWORD, TABLE_PRIVATE_KEY, TABLE_X509_CERTIFICATE,
        table_name,
    };

    const FIXTURE: &[u8] = include_bytes!("../tests/data/test.keychain-db");

    // The bootstrap schema once listed five SchemaAttributes columns instead of six, so every
    // format read as 0 and AuthType came back as its length prefix.
    #[test]
    fn attach_schemas_reads_formats() {
        let kc = Keychain::open_bytes(FIXTURE).unwrap();
        let cases = [
            (TABLE_GENERIC_PASSWORD, attr::SERVICE, Format::Blob),
            (TABLE_GENERIC_PASSWORD, attr::PRINT_NAME, Format::Blob),
            (TABLE_GENERIC_PASSWORD, attr::CREATED, Format::TimeDate),
            (TABLE_GENERIC_PASSWORD, attr::CREATOR, Format::UInt32),
            (TABLE_INTERNET_PASSWORD, attr::AUTH_TYPE, Format::Blob),
            (TABLE_INTERNET_PASSWORD, attr::PROTOCOL, Format::UInt32),
            (TABLE_INTERNET_PASSWORD, attr::PORT, Format::UInt32),
            (TABLE_PRIVATE_KEY, attr::LABEL, Format::Blob),
            (TABLE_PRIVATE_KEY, attr::KEY_SIZE_IN_BITS, Format::UInt32),
            (TABLE_X509_CERTIFICATE, attr::SUBJECT, Format::Blob),
        ];
        for (table, name, format) in cases {
            let schema = kc.tables[&table].schema.as_ref().unwrap();
            assert_eq!(
                schema.get(name).map(|(format, _)| format),
                Some(format),
                "{}.{name}",
                table_name(table)
            );
        }
        let generic = kc.tables[&TABLE_GENERIC_PASSWORD].schema.as_ref().unwrap();
        assert_eq!(generic.attrs.len(), 16);
    }

    /// Lays out one value per attribute the way a keychain record stores it, after a header of
    /// zeros.
    fn record_buf(values: &[Option<&[u8]>]) -> (Vec<u8>, Vec<u32>) {
        let mut buf = vec![0_u8; (6 + values.len()) * UINT32_LEN];
        let offsets = values
            .iter()
            .map(|value| {
                value.map_or(0, |v| {
                    let offset = u32::try_from(buf.len()).unwrap() + 1;
                    buf.extend_from_slice(v);
                    offset
                })
            })
            .collect();
        (buf, offsets)
    }

    fn length_prefixed(s: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(s.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(s);
        out
    }

    #[test]
    fn attribute_decoding_follows_the_format() {
        let schema = TableSchema::new(vec![
            AttrDef::new("blob", Format::Blob),
            AttrDef::new("string", Format::String),
            AttrDef::new("code", Format::UInt32),
            AttrDef::new("time", Format::TimeDate),
            AttrDef::new("absent", Format::Blob),
        ]);
        let (buf, attr_offsets) = record_buf(&[
            Some(&length_prefixed(b"dflt")),
            Some(&length_prefixed(b"name\0\0")),
            Some(b"htps"),
            Some(b"20260327153643Z\0"),
            None,
        ]);
        let rec = Record {
            buf: &buf,
            blob: &[],
            payload: &[],
            attr_offsets,
            schema: &schema,
        };

        assert_eq!(rec.text_attr("blob"), "dflt");
        assert_eq!(rec.bytes_attr("blob"), b"dflt");
        assert_eq!(rec.text_attr("string"), "name");
        assert_eq!(rec.text_attr("code"), "htps");
        assert_eq!(rec.uint32_attr("code"), 0x6874_7073);
        assert_eq!(
            rec.time_attr("time"),
            Some(datetime!(2026-03-27 15:36:43 UTC))
        );

        assert_eq!(rec.uint32_attr("blob"), 0, "a blob is not an integer");
        assert_eq!(rec.bytes_attr("code"), b"", "an integer is not a blob");
        assert_eq!(rec.time_attr("blob"), None, "a blob is not a time");
        assert_eq!(rec.text_attr("absent"), "");
        assert_eq!(rec.text_attr("unknown"), "");
    }

    #[test]
    fn attribute_decoding_stays_in_bounds() {
        let schema = TableSchema::new(vec![AttrDef::new("blob", Format::Blob)]);
        let (buf, mut attr_offsets) = record_buf(&[Some(&[0xFF, 0xFF, 0xFF, 0xFF, b'x'])]);
        let len = u32::try_from(buf.len()).unwrap();
        let mut rec = Record {
            buf: &buf,
            blob: &[],
            payload: &[],
            attr_offsets: attr_offsets.clone(),
            schema: &schema,
        };
        assert_eq!(rec.text_attr("blob"), "");
        assert_eq!(rec.bytes_attr("blob"), b"");

        attr_offsets[0] = len + 10;
        rec.attr_offsets = attr_offsets;
        assert_eq!(rec.text_attr("blob"), "");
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
