//! The JSON document the dump command writes.

use std::iter;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use keychainbreaker::{Certificate, GenericPassword, InternetPassword, PrivateKey};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

#[derive(Serialize)]
pub(crate) struct Dump {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) generic_passwords: Vec<GenericPasswordJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) internet_passwords: Vec<InternetPasswordJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) private_keys: Vec<PrivateKeyJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) certificates: Vec<CertificateJson>,
}

#[derive(Serialize)]
pub(crate) struct GenericPasswordJson {
    #[serde(skip_serializing_if = "String::is_empty")]
    service: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    account: String,
    #[serde(flatten)]
    password: PasswordText,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    comment: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    creator: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    item_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    print_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modified_at: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct InternetPasswordJson {
    #[serde(skip_serializing_if = "String::is_empty")]
    server: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    account: String,
    #[serde(flatten)]
    password: PasswordText,
    #[serde(skip_serializing_if = "String::is_empty")]
    security_domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    protocol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    auth_type: String,
    #[serde(skip_serializing_if = "is_zero")]
    port: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    comment: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    creator: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    item_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    print_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modified_at: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct PrivateKeyJson {
    #[serde(flatten)]
    data: BlobText,
    #[serde(skip_serializing_if = "String::is_empty")]
    print_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    label_hex: String,
    #[serde(skip_serializing_if = "is_zero")]
    key_class: u32,
    #[serde(skip_serializing_if = "is_zero")]
    key_type: u32,
    #[serde(skip_serializing_if = "is_zero")]
    key_size: u32,
}

#[derive(Serialize)]
pub(crate) struct CertificateJson {
    #[serde(flatten)]
    data: BlobText,
    #[serde(rename = "type", skip_serializing_if = "is_zero")]
    cert_type: u32,
    #[serde(skip_serializing_if = "is_zero")]
    encoding: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    print_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    subject_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    issuer_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    serial_hex: String,
}

/// A secret as text, with hex and base64 alongside because it need not be UTF-8.
#[derive(Default, Serialize)]
struct PasswordText {
    #[serde(skip_serializing_if = "String::is_empty")]
    password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hex_password: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base64_password: String,
}

#[derive(Default, Serialize)]
struct BlobText {
    #[serde(skip_serializing_if = "String::is_empty")]
    data_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    data_base64: String,
}

impl PasswordText {
    fn new(secret: Option<&[u8]>) -> Self {
        match secret {
            Some(secret) if !secret.is_empty() => Self {
                password: text(secret),
                hex_password: hex::encode(secret),
                base64_password: STANDARD.encode(secret),
            },
            _ => Self::default(),
        }
    }
}

impl BlobText {
    fn new(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self::default();
        }
        Self {
            data_hex: hex::encode(data),
            data_base64: STANDARD.encode(data),
        }
    }
}

impl From<GenericPassword> for GenericPasswordJson {
    fn from(item: GenericPassword) -> Self {
        Self {
            service: item.service.unwrap_or_default(),
            account: item.account.unwrap_or_default(),
            password: PasswordText::new(item.password.as_deref()),
            description: item.description.unwrap_or_default(),
            comment: item.comment.unwrap_or_default(),
            creator: item.creator.unwrap_or_default(),
            item_type: item.item_type.unwrap_or_default(),
            print_name: item.print_name.unwrap_or_default(),
            alias: item.alias.unwrap_or_default(),
            created_at: timestamp(item.created),
            modified_at: timestamp(item.modified),
        }
    }
}

impl From<InternetPassword> for InternetPasswordJson {
    fn from(item: InternetPassword) -> Self {
        Self {
            server: item.server.unwrap_or_default(),
            account: item.account.unwrap_or_default(),
            password: PasswordText::new(item.password.as_deref()),
            security_domain: item.security_domain.unwrap_or_default(),
            protocol: item.protocol.unwrap_or_default(),
            auth_type: item.auth_type.unwrap_or_default(),
            port: item.port.unwrap_or_default(),
            path: item.path.unwrap_or_default(),
            description: item.description.unwrap_or_default(),
            comment: item.comment.unwrap_or_default(),
            creator: item.creator.unwrap_or_default(),
            item_type: item.item_type.unwrap_or_default(),
            print_name: item.print_name.unwrap_or_default(),
            alias: item.alias.unwrap_or_default(),
            created_at: timestamp(item.created),
            modified_at: timestamp(item.modified),
        }
    }
}

impl From<PrivateKey> for PrivateKeyJson {
    fn from(key: PrivateKey) -> Self {
        Self {
            data: BlobText::new(key.data.as_deref().unwrap_or_default()),
            print_name: key.print_name.unwrap_or_default(),
            label_hex: hex::encode(key.label.unwrap_or_default()),
            key_class: key.key_class.map_or(0, |class| class.0),
            key_type: key.key_type.map_or(0, |algorithm| algorithm.0),
            key_size: key.key_size.unwrap_or_default(),
        }
    }
}

impl From<Certificate> for CertificateJson {
    fn from(certificate: Certificate) -> Self {
        Self {
            data: BlobText::new(&certificate.data),
            cert_type: certificate.cert_type.map_or(0, |kind| kind.0),
            encoding: certificate.encoding.map_or(0, |encoding| encoding.0),
            print_name: certificate.print_name.unwrap_or_default(),
            subject_hex: hex::encode(certificate.subject.unwrap_or_default()),
            issuer_hex: hex::encode(certificate.issuer.unwrap_or_default()),
            serial_hex: hex::encode(certificate.serial.unwrap_or_default()),
        }
    }
}

const fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn timestamp(time: Option<OffsetDateTime>) -> Option<String> {
    time?.format(&Rfc3339).ok()
}

/// Decodes text as Go converts bytes to a string for JSON: each invalid byte becomes U+FFFD.
fn text(bytes: &[u8]) -> String {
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
    #![expect(clippy::unwrap_used, reason = "tests assert on known values")]

    use keychainbreaker::CertificateType;
    use time::macros::datetime;

    use super::*;
    use crate::json::to_vec_pretty;

    fn json(value: &impl Serialize) -> String {
        String::from_utf8(to_vec_pretty(value).unwrap()).unwrap()
    }

    #[test]
    fn password_text() {
        let text = PasswordText::new(Some(b"password#123"));
        assert_eq!(text.password, "password#123");
        assert_eq!(text.hex_password, "70617373776f726423313233");
        assert_eq!(text.base64_password, "cGFzc3dvcmQjMTIz");
        assert_eq!(json(&PasswordText::new(None)), "{}");
        assert_eq!(json(&PasswordText::new(Some(b""))), "{}");
    }

    #[test]
    fn generic_password_json() {
        let mut item = GenericPassword::default();
        item.service = Some("moond4rk.com".into());
        item.account = Some("admin".into());
        item.password = Some(vec![0xFF, b'a']);
        item.comment = Some(String::new());
        item.created = Some(datetime!(2026-03-27 15:51:00 UTC));
        assert_eq!(
            json(&GenericPasswordJson::from(item)),
            r#"{
  "service": "moond4rk.com",
  "account": "admin",
  "password": "\ufffda",
  "hex_password": "ff61",
  "base64_password": "/2E=",
  "created_at": "2026-03-27T15:51:00Z"
}"#
        );
    }

    #[test]
    fn locked_records_omit_secrets_and_missing_times() {
        let mut internet = InternetPassword::default();
        internet.server = Some("moond4rk.com".into());
        internet.port = Some(443);
        let mut key = PrivateKey::default();
        key.print_name = Some("key".into());
        key.key_size = Some(0);
        let dump = Dump {
            generic_passwords: Vec::new(),
            internet_passwords: vec![internet.into()],
            private_keys: vec![key.into()],
            certificates: Vec::new(),
        };
        assert_eq!(
            json(&dump),
            r#"{
  "internet_passwords": [
    {
      "server": "moond4rk.com",
      "port": 443
    }
  ],
  "private_keys": [
    {
      "print_name": "key"
    }
  ]
}"#
        );
    }

    #[test]
    fn certificate_json() {
        let mut cert = Certificate::default();
        cert.data = vec![0x30, 0x82];
        cert.cert_type = Some(CertificateType::X509_V3);
        cert.print_name = Some("cert".into());
        cert.subject = Some(vec![0x01]);
        cert.issuer = Some(Vec::new());
        cert.serial = Some(vec![0x02]);
        assert_eq!(
            json(&CertificateJson::from(cert)),
            r#"{
  "data_hex": "3082",
  "data_base64": "MII=",
  "type": 3,
  "print_name": "cert",
  "subject_hex": "01",
  "serial_hex": "02"
}"#
        );
    }

    #[test]
    fn text_replaces_each_invalid_byte() {
        assert_eq!(text(&[0xF0, 0x9F, 0x98, b'a']), "\u{FFFD}\u{FFFD}\u{FFFD}a");
    }
}
