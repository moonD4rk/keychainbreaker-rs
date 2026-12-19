//! Diagnostics in the format of Go's `log/slog` text handler without the time, as the Go CLI
//! writes them.

use std::fmt::{self, Write as _};

use keychainbreaker::Logger;

/// Writes each event to stderr as one `level=... msg=... key=value` line.
pub(crate) struct TextLogger;

impl Logger for TextLogger {
    fn debug(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        stderr!("{}", format_line("DEBUG", msg, fields));
    }

    fn warn(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        stderr!("{}", format_line("WARN", msg, fields));
    }
}

fn format_line(level: &str, msg: &str, fields: &[(&str, &dyn fmt::Display)]) -> String {
    let mut line = format!("level={level} msg=");
    append_value(&mut line, msg);
    for (key, value) in fields {
        let _ = write!(line, " {key}=");
        append_value(&mut line, &value.to_string());
    }
    line.push('\n');
    line
}

/// Appends a value bare when it is a plain token, and quoted otherwise.
fn append_value(line: &mut String, value: &str) {
    if needs_quoting(value) {
        quote(line, value);
    } else {
        line.push_str(value);
    }
}

fn needs_quoting(value: &str) -> bool {
    value.is_empty()
        || value.chars().any(|c| match c {
            '\\' => false,
            ' ' | '=' | '"' => true,
            c if c.is_ascii() => c.is_ascii_control() && c != '\x7F',
            c => c == char::REPLACEMENT_CHARACTER || !is_print(c),
        })
}

/// Quotes as Go's `strconv.Quote` does.
fn quote(line: &mut String, value: &str) {
    line.push('"');
    for c in value.chars() {
        let _ = match c {
            '"' => line.write_str("\\\""),
            '\\' => line.write_str("\\\\"),
            '\x07' => line.write_str("\\a"),
            '\x08' => line.write_str("\\b"),
            '\x0C' => line.write_str("\\f"),
            '\n' => line.write_str("\\n"),
            '\r' => line.write_str("\\r"),
            '\t' => line.write_str("\\t"),
            '\x0B' => line.write_str("\\v"),
            c if c.is_ascii_control() => write!(line, "\\x{:02x}", u32::from(c)),
            c if is_print(c) => line.write_char(c),
            c if u32::from(c) < 0x1_0000 => write!(line, "\\u{:04x}", u32::from(c)),
            c => write!(line, "\\U{:08x}", u32::from(c)),
        };
    }
    line.push('"');
}

/// Approximates Go's `unicode.IsPrint`, which has no counterpart in `std`.
const fn is_print(c: char) -> bool {
    c == ' ' || !(c.is_whitespace() || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_values_stay_bare() {
        let fields: [(&str, &dyn fmt::Display); 2] = [("id", &"0x80000000"), ("records", &2)];
        assert_eq!(
            format_line("DEBUG", "table", &fields),
            "level=DEBUG msg=table id=0x80000000 records=2\n"
        );
    }

    #[test]
    fn values_that_would_break_the_line_are_quoted() {
        let fields: [(&str, &dyn fmt::Display); 4] = [
            ("error", &"invalid record size"),
            ("empty", &""),
            ("eq", &"a=b"),
            ("path", &r"C:\dir"),
        ];
        assert_eq!(
            format_line("WARN", "records skipped", &fields),
            "level=WARN msg=\"records skipped\" error=\"invalid record size\" empty=\"\" \
             eq=\"a=b\" path=C:\\dir\n"
        );
    }

    #[test]
    fn quoting_matches_strconv_quote() {
        let mut line = String::new();
        quote(
            &mut line,
            "q\"\\\x07\x08\x0C\n\r\t\x0B\x01\x7F\u{A0}é\u{FFFD}",
        );
        assert_eq!(line, r#""q\"\\\a\b\f\n\r\t\v\x01\x7f\u00a0é�""#);
        assert!(needs_quoting("\u{FFFD}"));
        assert!(needs_quoting("\u{A0}"));
        assert!(!needs_quoting("é\x7F"));
    }
}
