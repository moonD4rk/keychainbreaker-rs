//! JSON written byte for byte as Go's `json.MarshalIndent(v, "", "  ")` writes it.

use std::io::{self, Write};

use serde::Serialize;
use serde_json::ser::{Formatter, PrettyFormatter};

pub(crate) fn to_vec_pretty<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    let formatter = GoFormatter(PrettyFormatter::new());
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out, formatter,
    ))?;
    Ok(out)
}

/// Escapes what Go escapes beyond JSON's minimum: `<`, `>` and `&` for HTML, U+2028 and U+2029
/// for JavaScript, and U+FFFD, which stands for a byte that is not UTF-8.
struct GoFormatter(PrettyFormatter<'static>);

const GO_ESCAPED: [char; 6] = ['<', '>', '&', '\u{2028}', '\u{2029}', '\u{FFFD}'];

impl Formatter for GoFormatter {
    fn begin_array<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_array(writer)
    }

    fn end_array<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array(writer)
    }

    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_array_value(writer, first)
    }

    fn end_array_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array_value(writer)
    }

    fn begin_object<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object(writer)
    }

    fn end_object<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object(writer)
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_object_key(writer, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object_value(writer)
    }

    fn end_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object_value(writer)
    }

    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut rest = fragment;
        while let Some(at) = rest.find(GO_ESCAPED) {
            let Some((plain, escaped)) = rest.split_at_checked(at) else {
                break;
            };
            writer.write_all(plain.as_bytes())?;
            let mut chars = escaped.chars();
            if let Some(c) = chars.next() {
                write!(writer, "\\u{:04x}", u32::from(c))?;
            }
            rest = chars.as_str();
        }
        writer.write_all(rest.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "tests assert on known values")]

    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn escapes_as_go_does() {
        let value = BTreeMap::from([(
            "k",
            "<a href=\"x\">&</a>\u{2028}\u{2029}\u{FFFD}\x08\x0C\n\x01\x7Fé",
        )]);
        assert_eq!(
            String::from_utf8(to_vec_pretty(&value).unwrap()).unwrap(),
            "{\n  \"k\": \"\\u003ca href=\\\"x\\\"\\u003e\\u0026\\u003c/a\\u003e\\u2028\\u2029\\\
             ufffd\\b\\f\\n\\u0001\x7Fé\"\n}"
        );
    }

    #[test]
    fn indents_as_go_does() {
        let value = BTreeMap::from([("a", vec![BTreeMap::<&str, u32>::new()]), ("b", vec![])]);
        assert_eq!(
            String::from_utf8(to_vec_pretty(&value).unwrap()).unwrap(),
            "{\n  \"a\": [\n    {}\n  ],\n  \"b\": []\n}"
        );
    }
}
