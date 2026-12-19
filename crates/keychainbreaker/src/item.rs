//! The items a keychain holds: passwords, private keys and certificates.
//!
//! An attribute is `None` when the record does not have it. `Debug` output never shows a
//! password or a private key.

use std::fmt;

use time::OffsetDateTime;

/// An application password, such as a browser's Safe Storage key or a Wi-Fi password.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenericPassword {
    /// The service the password is for.
    pub service: Option<String>,
    /// The account name.
    pub account: Option<String>,
    /// `None` while the keychain is locked and when the record cannot be decrypted. An empty
    /// password is `Some` and empty.
    pub password: Option<Vec<u8>>,
    /// The kind of password, such as `application password`.
    pub description: Option<String>,
    /// A free-form comment.
    pub comment: Option<String>,
    /// The creator, a four-character code.
    pub creator: Option<String>,
    /// The item type, a four-character code.
    pub item_type: Option<String>,
    /// The name the record is shown under.
    pub print_name: Option<String>,
    /// An alternative name.
    pub alias: Option<String>,
    /// When the record was created.
    pub created: Option<OffsetDateTime>,
    /// When the record was last modified.
    pub modified: Option<OffsetDateTime>,
}

impl fmt::Debug for GenericPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericPassword")
            .field("service", &self.service)
            .field("account", &self.account)
            .field("password", &self.password.as_ref().map(|_| Redacted))
            .field("description", &self.description)
            .field("comment", &self.comment)
            .field("creator", &self.creator)
            .field("item_type", &self.item_type)
            .field("print_name", &self.print_name)
            .field("alias", &self.alias)
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}

/// A password for a network service, such as a website, a server or a file share.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InternetPassword {
    /// The server host name.
    pub server: Option<String>,
    /// The account name.
    pub account: Option<String>,
    /// `None` while the keychain is locked and when the record cannot be decrypted. An empty
    /// password is `Some` and empty.
    pub password: Option<Vec<u8>>,
    /// The security domain, or realm.
    pub security_domain: Option<String>,
    /// The protocol, a four-character code such as `htps` or `smb `.
    pub protocol: Option<String>,
    /// The authentication type, a four-character code such as `dflt`.
    pub auth_type: Option<String>,
    /// The port number; 0 stands for the protocol's default port.
    pub port: Option<u32>,
    /// The path on the server.
    pub path: Option<String>,
    /// The kind of password, such as `Internet password`.
    pub description: Option<String>,
    /// A free-form comment.
    pub comment: Option<String>,
    /// The creator, a four-character code.
    pub creator: Option<String>,
    /// The item type, a four-character code.
    pub item_type: Option<String>,
    /// The name the record is shown under.
    pub print_name: Option<String>,
    /// An alternative name.
    pub alias: Option<String>,
    /// When the record was created.
    pub created: Option<OffsetDateTime>,
    /// When the record was last modified.
    pub modified: Option<OffsetDateTime>,
}

impl fmt::Debug for InternetPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternetPassword")
            .field("server", &self.server)
            .field("account", &self.account)
            .field("password", &self.password.as_ref().map(|_| Redacted))
            .field("security_domain", &self.security_domain)
            .field("protocol", &self.protocol)
            .field("auth_type", &self.auth_type)
            .field("port", &self.port)
            .field("path", &self.path)
            .field("description", &self.description)
            .field("comment", &self.comment)
            .field("creator", &self.creator)
            .field("item_type", &self.item_type)
            .field("print_name", &self.print_name)
            .field("alias", &self.alias)
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}

/// A private key stored in the keychain.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrivateKey {
    /// The PKCS#8 key; `None` while the keychain is locked and when the record cannot be
    /// decrypted.
    pub data: Option<Vec<u8>>,
    /// The name the record is shown under.
    pub print_name: Option<String>,
    /// Usually the SHA-1 hash of the public key.
    pub label: Option<Vec<u8>>,
    /// Whether the key is public, private or symmetric.
    pub key_class: Option<KeyClass>,
    /// The algorithm the key is for.
    pub key_type: Option<KeyType>,
    /// The key size in bits.
    pub key_size: Option<u32>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("data", &self.data.as_ref().map(|_| Redacted))
            .field("print_name", &self.print_name)
            .field("label", &self.label)
            .field("key_class", &self.key_class)
            .field("key_type", &self.key_type)
            .field("key_size", &self.key_size)
            .finish()
    }
}

/// An X.509 certificate. Certificates are not encrypted, so they are complete even while the
/// keychain is locked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Certificate {
    /// The encoded certificate, DER for an X.509 certificate.
    pub data: Vec<u8>,
    /// The kind of certificate.
    pub cert_type: Option<CertificateType>,
    /// How `data` is encoded.
    pub encoding: Option<CertificateEncoding>,
    /// The name the record is shown under.
    pub print_name: Option<String>,
    /// The DER-encoded subject name.
    pub subject: Option<Vec<u8>>,
    /// The DER-encoded issuer name.
    pub issuer: Option<Vec<u8>>,
    /// The serial number.
    pub serial: Option<Vec<u8>>,
}

/// The class of a key, as the CSSM record type that stores such keys. The field is the raw
/// value, so a class without a constant here is kept as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyClass(pub u32);

impl KeyClass {
    /// A public key.
    pub const PUBLIC: Self = Self(15);
    /// A private key.
    pub const PRIVATE: Self = Self(16);
    /// A symmetric key.
    pub const SYMMETRIC: Self = Self(17);
}

/// The algorithm of a key (`CSSM_ALGORITHMS`). The field is the raw value, so an algorithm
/// without a constant here is kept as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyType(pub u32);

impl KeyType {
    /// Diffie-Hellman.
    pub const DH: Self = Self(2);
    /// RSA.
    pub const RSA: Self = Self(42);
    /// DSA.
    pub const DSA: Self = Self(43);
    /// Elliptic curve.
    pub const ECDSA: Self = Self(73);
}

/// The kind of a certificate (`CSSM_CERT_TYPE`). The field is the raw value, so a kind without
/// a constant here is kept as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateType(pub u32);

impl CertificateType {
    /// X.509 version 1.
    pub const X509_V1: Self = Self(1);
    /// X.509 version 2.
    pub const X509_V2: Self = Self(2);
    /// X.509 version 3.
    pub const X509_V3: Self = Self(3);
}

/// The encoding of a certificate (`CSSM_CERT_ENCODING`). The field is the raw value, so an
/// encoding without a constant here is kept as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateEncoding(pub u32);

impl CertificateEncoding {
    /// BER.
    pub const BER: Self = Self(2);
    /// DER.
    pub const DER: Self = Self(3);
}

/// Stands in for a secret in `Debug` output, which shows whether it is present but never its
/// bytes.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets() {
        let password = GenericPassword {
            account: Some("admin".into()),
            password: Some(b"hunter2".to_vec()),
            ..GenericPassword::default()
        };
        let shown = format!("{password:?}");
        assert!(shown.contains(r#"account: Some("admin")"#), "{shown}");
        assert!(shown.contains("password: Some([REDACTED])"), "{shown}");

        let key = PrivateKey {
            data: Some(vec![0x30, 0x82]),
            ..PrivateKey::default()
        };
        assert!(format!("{key:?}").contains("data: Some([REDACTED])"));
        assert!(format!("{:?}", PrivateKey::default()).contains("data: None"));
    }
}
