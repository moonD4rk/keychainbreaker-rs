//! The records a keychain holds.

use time::OffsetDateTime;

/// An application password, such as a browser's Safe Storage key or a Wi-Fi password.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenericPassword {
    /// The service the password is for.
    pub service: String,
    /// The account name.
    pub account: String,
    /// `None` while the keychain is locked and when the record cannot be decrypted. An empty
    /// password is `Some` and empty.
    pub password: Option<Vec<u8>>,
    /// The kind of password, such as `application password`.
    pub description: String,
    /// A free-form comment.
    pub comment: String,
    /// A four-character code.
    pub creator: String,
    /// A four-character code.
    pub type_: String,
    /// The name the record is shown under.
    pub print_name: String,
    /// An alternative name.
    pub alias: String,
    /// When the record was created.
    pub created: Option<OffsetDateTime>,
    /// When the record was last modified.
    pub modified: Option<OffsetDateTime>,
}

/// A password for a network service, such as a website, a server or a file share.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InternetPassword {
    /// The server host name.
    pub server: String,
    /// The account name.
    pub account: String,
    /// `None` while the keychain is locked and when the record cannot be decrypted. An empty
    /// password is `Some` and empty.
    pub password: Option<Vec<u8>>,
    /// The security domain, or realm.
    pub security_domain: String,
    /// A four-character code, such as `htps` or `smb `.
    pub protocol: String,
    /// A four-character code, such as `dflt`.
    pub auth_type: String,
    /// The port number.
    pub port: u32,
    /// The path on the server.
    pub path: String,
    /// The kind of password, such as `Internet password`.
    pub description: String,
    /// A free-form comment.
    pub comment: String,
    /// A four-character code.
    pub creator: String,
    /// A four-character code.
    pub type_: String,
    /// The name the record is shown under.
    pub print_name: String,
    /// An alternative name.
    pub alias: String,
    /// When the record was created.
    pub created: Option<OffsetDateTime>,
    /// When the record was last modified.
    pub modified: Option<OffsetDateTime>,
}

/// A private key stored in the keychain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrivateKey {
    /// The PKCS#8 key; `None` while the keychain is locked and when the record cannot be
    /// decrypted.
    pub data: Option<Vec<u8>>,
    /// The name the record is shown under.
    pub print_name: String,
    /// Usually the SHA-1 hash of the public key.
    pub label: Vec<u8>,
    /// The CSSM key class.
    pub key_class: u32,
    /// The CSSM algorithm.
    pub key_type: u32,
    /// The key size in bits.
    pub key_size: u32,
}

/// An X.509 certificate. Certificates are not encrypted, so they are complete even while the
/// keychain is locked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Certificate {
    /// The DER-encoded certificate.
    pub data: Vec<u8>,
    /// The CSSM certificate type.
    pub type_: u32,
    /// The CSSM certificate encoding.
    pub encoding: u32,
    /// The name the record is shown under.
    pub print_name: String,
    /// The DER-encoded subject name.
    pub subject: Vec<u8>,
    /// The DER-encoded issuer name.
    pub issuer: Vec<u8>,
    /// The serial number.
    pub serial: Vec<u8>,
}
