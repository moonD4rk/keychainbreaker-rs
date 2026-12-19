use std::path::Path;
use std::{io, thread};

use keychainbreaker::{Error, Keychain};

use crate::testing::take_logs;
use crate::{PASSWORD, fixture, master_key, open};

#[test]
fn opens_locked() {
    assert!(!open().is_unlocked());
}

#[test]
fn open_reports_a_missing_file() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("missing.keychain-db");
    let error = Keychain::open(&path).unwrap_err();
    assert!(
        matches!(&error, Error::Io { path: failed, source } if failed == &path && source.kind() == io::ErrorKind::NotFound),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        format!("failed to read {}", path.display())
    );
}

#[test]
fn from_bytes_rejects_empty_input() {
    for bytes in [Vec::new(), b"kych".to_vec()] {
        let error = Keychain::from_bytes(bytes).unwrap_err();
        assert!(matches!(error, Error::ParseFailed(_)), "{error:?}");
    }
}

#[test]
fn from_bytes_copies_a_slice() {
    let mut bytes = fixture();
    let keychain = Keychain::from_bytes(bytes.as_slice()).unwrap();
    bytes.fill(0);
    assert_eq!(keychain.generic_passwords().unwrap().len(), 2);
}

#[test]
fn try_from_parses_as_from_bytes_does() {
    let bytes = fixture();
    let borrowed = Keychain::try_from(bytes.as_slice()).unwrap();
    let owned = Keychain::try_from(bytes).unwrap();
    assert_eq!(
        borrowed.password_hash().unwrap(),
        owned.password_hash().unwrap()
    );
    let error = Keychain::try_from(vec![0; 64]).unwrap_err();
    assert!(matches!(error, Error::InvalidSignature), "{error:?}");
}

#[test]
fn from_bytes_rejects_an_invalid_signature() {
    let error = Keychain::from_bytes(vec![0; 64]).unwrap_err();
    assert!(matches!(error, Error::InvalidSignature), "{error:?}");
}

// A table count far beyond the file once sized an allocation before any bounds check.
#[test]
fn from_bytes_rejects_an_oversized_table_directory() {
    for count in [0x00FF_FFFF_u32, u32::MAX] {
        let mut bytes = fixture();
        bytes[24..28].copy_from_slice(&count.to_be_bytes());
        let error = Keychain::from_bytes(bytes).unwrap_err();
        assert!(matches!(error, Error::ParseFailed(_)), "{error:?}");
    }
}

#[test]
fn password_hash() {
    assert_eq!(
        open().password_hash().unwrap(),
        "$keychain$*fc143c45cce245f3e54fbb39141a894e2870dd85*26bca3823a0555be*07821bf723083271da09a3147cb6d73e415d7707099efc3273b36b01c975162bd388f4c5229979e556b74ec1ee3c7cdf"
    );
}

#[test]
fn default_path_is_under_home() {
    let path = Keychain::default_path();
    match std::env::home_dir().filter(|home| !home.as_os_str().is_empty()) {
        Some(home) => assert_eq!(
            path,
            Some(
                home.join("Library")
                    .join("Keychains")
                    .join("login.keychain-db")
            )
        ),
        None => assert_eq!(path, None),
    }
}

// The same events, fields and order as the Go reference logs.
#[test]
fn logs_the_reference_events() {
    drop(take_logs());
    let mut keychain = open();
    keychain.unlock_with_password(PASSWORD).unwrap();
    assert_eq!(
        take_logs(),
        [
            "DEBUG table name=SchemaInfo id=0x00000000 records=12",
            "DEBUG table name=SchemaIndexes id=0x00000001 records=90",
            "DEBUG table name=SchemaAttributes id=0x00000002 records=164",
            "DEBUG table name=SchemaParsingModule id=0x00000003 records=0",
            "DEBUG table name=PublicKey id=0x0000000F records=0",
            "DEBUG table name=PrivateKey id=0x00000010 records=1",
            "DEBUG table name=SymmetricKey id=0x00000011 records=4",
            "DEBUG table name=GenericPassword id=0x80000000 records=2",
            "DEBUG table name=InternetPassword id=0x80000001 records=2",
            "DEBUG table name=AppleSharePassword id=0x80000002 records=0",
            "DEBUG table name=X509Certificate id=0x80001000 records=1",
            "DEBUG table name=Metadata id=0x80008000 records=1",
            "DEBUG parsed keychain version=0x00010000 tables=12 blob_version=0x00000100 salt_len=20",
            "DEBUG recovered record keys keys=4 records=4",
            "DEBUG unlocked record_keys=4",
        ]
    );
}

#[test]
fn keychain_is_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Keychain>();

    let key = master_key();
    let mut shared = open();
    shared.unlock_with_key(&key).unwrap();
    thread::scope(|scope| {
        for _ in 0..8 {
            let _own = scope.spawn(|| {
                let mut keychain = open();
                keychain.unlock_with_key(&key).unwrap();
                assert_eq!(keychain.internet_passwords().unwrap().len(), 2);
            });
            let _shared = scope.spawn(|| {
                assert_eq!(shared.generic_passwords().unwrap().len(), 2);
                assert_eq!(shared.private_keys().unwrap().len(), 1);
            });
        }
    });
}
