//! The entropy files that protect login keychains on macOS 26.4 and later.

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use roxmltree::{Document, Node, ParsingOptions};

use crate::error::{Error, Result};

/// Where macOS 26.4 and later keep login keychain entropy files. It is a fixed macOS path, so it
/// is always joined with `/`, whatever the host's separator.
const SYSTEM_KEYS_DIR: &str = "/var/db/SystemKeys";

/// The entropy file of the keychain with this salt: its name is the salt in uppercase hex.
pub(crate) fn path_for(salt: &[u8]) -> PathBuf {
    PathBuf::from(format!("{SYSTEM_KEYS_DIR}/{}", hex::encode_upper(salt)))
}

/// Extracts the raw secret from the contents of an entropy file.
///
/// The file is an XML property list whose single `<data>` element holds the base64-encoded
/// secret, 32 bytes on current macOS. The format is not a stable API.
///
/// # Errors
///
/// [`Error::InvalidEntropy`] when `plist` is not such a property list.
pub fn decode_entropy(plist: &[u8]) -> Result<Vec<u8>> {
    const PARSE: &str = "parse entropy plist";
    let text =
        core::str::from_utf8(plist).map_err(|error| Error::invalid_entropy_from(PARSE, error))?;
    let options = ParsingOptions {
        allow_dtd: true,
        nodes_limit: 1024,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(text, options)
        .map_err(|error| Error::invalid_entropy_from(PARSE, error))?;
    let encoded: String = doc
        .root_element()
        .children()
        .find(|node| node.has_tag_name("data"))
        .into_iter()
        .flat_map(|data| data.children())
        .filter(Node::is_text)
        .filter_map(|node| node.text())
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    if encoded.is_empty() {
        return Err(Error::invalid_entropy("entropy plist has no data element"));
    }
    STANDARD
        .decode(encoded)
        .map_err(|error| Error::invalid_entropy_from("decode entropy", error))
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "tests assert on known fixtures")]

    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<data>
AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
</data>
</plist>"#;

    #[test]
    fn decodes_an_entropy_plist() {
        let secret = decode_entropy(SAMPLE.as_bytes()).unwrap();
        assert_eq!(secret, (0..32).collect::<Vec<u8>>());
    }

    #[test]
    fn rejects_bad_input() {
        for (name, input) in [
            ("not a plist", "just text"),
            ("no data", r#"<plist version="1.0"><dict/></plist>"#),
            (
                "bad base64",
                r#"<plist version="1.0"><data>!!!!</data></plist>"#,
            ),
        ] {
            assert!(
                matches!(
                    decode_entropy(input.as_bytes()),
                    Err(Error::InvalidEntropy { .. })
                ),
                "{name}"
            );
        }
        assert!(decode_entropy(&[0xFF]).is_err());
    }

    #[test]
    fn keeps_the_decoding_error_as_the_source() {
        use std::error::Error as _;

        let error =
            decode_entropy(br#"<plist version="1.0"><data>!!!!</data></plist>"#).unwrap_err();
        assert_eq!(error.to_string(), "decode entropy");
        assert!(error.source().unwrap().is::<base64::DecodeError>());

        let error = decode_entropy(br#"<plist version="1.0"><dict/></plist>"#).unwrap_err();
        assert_eq!(error.to_string(), "entropy plist has no data element");
        assert!(error.source().is_none());
    }
}
