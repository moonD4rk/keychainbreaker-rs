use keychainbreaker::{Error, MASTER_KEY_LEN, decode_entropy};

use crate::{PASSWORD, SECRET, master_key, open, unlocked};

#[test]
fn unlock_with_password_or_key() {
    let key = master_key();
    let mut by_password = open();
    by_password.unlock_with_password(PASSWORD).unwrap();
    let mut by_key = open();
    by_key.unlock_with_key(&key).unwrap();

    for kc in [by_password, by_key] {
        assert!(kc.is_unlocked());
        for p in kc.generic_passwords().unwrap() {
            assert_eq!(p.password.as_deref(), Some(SECRET), "{}", p.service);
        }
    }
}

#[test]
fn unlock_rejects_wrong_credentials() {
    let mut kc = open();
    let err = kc.unlock_with_password("wrong-password").unwrap_err();
    assert!(matches!(err, Error::WrongKey), "{err:?}");
    let err = kc.unlock_with_key(&[0; MASTER_KEY_LEN]).unwrap_err();
    assert!(matches!(err, Error::WrongKey), "{err:?}");
    assert!(!kc.is_unlocked());
}

#[test]
fn unlock_can_be_retried() {
    let mut kc = open();
    assert!(kc.unlock_with_password("wrong-password").is_err());
    kc.unlock_with_password(PASSWORD).unwrap();
    assert!(kc.is_unlocked());
}

#[test]
fn failed_unlock_keeps_an_earlier_unlock() {
    let mut kc = unlocked();
    assert!(kc.unlock_with_password("wrong-password").is_err());
    assert!(kc.is_unlocked());
    let passwords = kc.generic_passwords().unwrap();
    assert_eq!(passwords[0].password.as_deref(), Some(SECRET));
}

// Folding entropy into a keychain that has none yields the wrong master key, so the two paths are
// distinct. The fixture is such a keychain.
#[test]
fn unlock_with_entropy_rejects_a_plain_keychain() {
    let mut kc = open();
    let err = kc.unlock_with_entropy(PASSWORD, &[0; 32]).unwrap_err();
    assert!(matches!(err, Error::WrongKey), "{err:?}");
    assert!(!kc.is_unlocked());
}

#[test]
fn unlock_with_entropy_rejects_empty_entropy() {
    let err = open().unlock_with_entropy(PASSWORD, &[]).unwrap_err();
    assert!(matches!(err, Error::InvalidEntropy(_)), "{err:?}");
}

#[test]
fn entropy_path_names_the_salt() {
    assert_eq!(
        open().entropy_path().to_str(),
        Some("/var/db/SystemKeys/FC143C45CCE245F3E54FBB39141A894E2870DD85")
    );
}

#[test]
fn decoded_entropy_unlocks_through_the_entropy_path() {
    let plist =
        b"<plist version=\"1.0\"><data>AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=</data></plist>";
    let entropy = decode_entropy(plist).unwrap();
    assert_eq!(entropy.len(), 32);
    let err = open().unlock_with_entropy(PASSWORD, &entropy).unwrap_err();
    assert!(matches!(err, Error::WrongKey), "{err:?}");
}
