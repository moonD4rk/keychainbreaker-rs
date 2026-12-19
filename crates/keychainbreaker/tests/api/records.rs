use keychainbreaker::{GenericPassword, InternetPassword};
use rsa::RsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{SECRET, open, unlocked};

/// The generic passwords of the fixture, sorted by service and without their timestamps.
fn want_generic_passwords(password: Option<&[u8]>) -> Vec<GenericPassword> {
    let mut hack = GenericPassword::default();
    hack.service = "HackBrowserData".into();
    hack.account = "admin".into();
    hack.password = password.map(<[u8]>::to_vec);
    hack.print_name = "HackBrowserData".into();

    let mut site = GenericPassword::default();
    site.service = "moond4rk.com".into();
    site.account = "admin".into();
    site.password = password.map(<[u8]>::to_vec);
    site.description = "application password".into();
    site.comment = "test generic password".into();
    site.creator = "mD4k".into();
    site.type_ = "note".into();
    site.print_name = "moond4rk.com".into();

    vec![hack, site]
}

/// The internet passwords of the fixture, sorted by port and without their timestamps.
fn want_internet_passwords() -> Vec<InternetPassword> {
    let mut https = InternetPassword::default();
    https.server = "moond4rk.com".into();
    https.account = "admin".into();
    https.password = Some(SECRET.to_vec());
    https.security_domain = "moond4rk.com".into();
    https.protocol = "htps".into();
    https.auth_type = "dflt".into();
    https.port = 443;
    https.path = "/login".into();
    https.description = "Internet password".into();
    https.comment = "test internet password".into();
    https.creator = "mD4k".into();
    https.type_ = "note".into();
    https.print_name = "moond4rk.com".into();

    let mut smb = InternetPassword::default();
    smb.server = "moond4rk.com".into();
    smb.account = "admin".into();
    smb.password = Some(SECRET.to_vec());
    smb.protocol = "smb ".into();
    smb.auth_type = "dflt".into();
    smb.port = 445;
    smb.print_name = "moond4rk.com".into();

    vec![https, smb]
}

/// Sorts the records and clears their timestamps, once checked, so the rest compares exactly.
fn generic_without_times(mut passwords: Vec<GenericPassword>) -> Vec<GenericPassword> {
    passwords.sort_by(|a, b| a.service.cmp(&b.service));
    for p in &mut passwords {
        assert!(p.created.take().is_some(), "{}", p.service);
        assert!(p.modified.take().is_some(), "{}", p.service);
    }
    passwords
}

fn internet_without_times(mut passwords: Vec<InternetPassword>) -> Vec<InternetPassword> {
    passwords.sort_by_key(|p| p.port);
    for p in &mut passwords {
        assert!(p.created.take().is_some(), "{}", p.protocol);
        assert!(p.modified.take().is_some(), "{}", p.protocol);
    }
    passwords
}

#[test]
fn generic_passwords() {
    let passwords = unlocked().generic_passwords().unwrap();
    assert_eq!(
        generic_without_times(passwords),
        want_generic_passwords(Some(SECRET))
    );
}

#[test]
fn internet_passwords() {
    let passwords = unlocked().internet_passwords().unwrap();
    assert_eq!(internet_without_times(passwords), want_internet_passwords());
}

#[test]
fn private_keys() {
    let keys = unlocked().private_keys().unwrap();
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    assert_eq!(key.print_name, "93B7C5C0");
    assert_eq!(key.label.len(), 20);
    assert_eq!(key.key_class, 16);
    assert_eq!(key.key_type, 42);
    assert_eq!(key.key_size, 2048);

    let parsed = RsaPrivateKey::from_pkcs8_der(key.data.as_deref().unwrap()).unwrap();
    assert_eq!(parsed.n().bits(), 2048);
    parsed.validate().unwrap();
}

#[test]
fn certificates_need_no_unlock() {
    let certs = open().certificates().unwrap();
    assert_eq!(certs.len(), 1);
    let cert = &certs[0];
    assert_eq!(cert.print_name, "keychainbreaker-test");

    let (_, parsed) = X509Certificate::from_der(&cert.data).unwrap();
    let common_name = parsed.subject().iter_common_name().next().unwrap();
    assert_eq!(common_name.as_str().unwrap(), "keychainbreaker-test");
    assert_eq!(parsed.subject().as_raw(), cert.subject);
    assert_eq!(parsed.issuer().as_raw(), cert.issuer);
    assert_eq!(parsed.raw_serial(), cert.serial);
}

#[test]
fn locked_keychain_returns_metadata() {
    let kc = open();

    let generic = kc.generic_passwords().unwrap();
    assert_eq!(generic_without_times(generic), want_generic_passwords(None));

    let internet = kc.internet_passwords().unwrap();
    assert_eq!(internet.len(), 2);
    for p in internet {
        assert_eq!(p.password, None);
        assert_eq!(p.auth_type, "dflt");
    }

    let keys = kc.private_keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].data, None);
    assert_eq!(keys[0].label.len(), 20);
}
