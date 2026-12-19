use std::path::Path;
use std::sync::Arc;
use std::{io, thread};

use keychainbreaker::{Error, Keychain, default_keychain_path};

use crate::{FIXTURE_PATH, PASSWORD, Recorder, fixture, master_key, open};

#[test]
fn opens_locked() {
    let kc = open();
    assert!(!kc.is_unlocked());
}

#[test]
fn open_reports_a_missing_file() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("missing.keychain-db");
    let err = Keychain::open(&path).unwrap_err();
    assert!(
        matches!(&err, Error::Io { path: p, source } if p == &path && source.kind() == io::ErrorKind::NotFound),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!("failed to read {}", path.display())
    );
}

#[test]
fn open_bytes_rejects_empty_input() {
    for buf in [Vec::new(), b"kych".to_vec()] {
        let err = Keychain::open_bytes(buf).unwrap_err();
        assert!(matches!(err, Error::ParseFailed(_)), "{err:?}");
    }
}

#[test]
fn open_bytes_copies_a_slice() {
    let mut buf = fixture();
    let kc = Keychain::open_bytes(buf.as_slice()).unwrap();
    buf.fill(0);
    assert_eq!(kc.generic_passwords().unwrap().len(), 2);
}

#[test]
fn open_rejects_an_invalid_signature() {
    let err = Keychain::open_bytes(vec![0; 64]).unwrap_err();
    assert!(matches!(err, Error::InvalidSignature), "{err:?}");
}

// A table count far beyond the file once sized an allocation before any bounds check.
#[test]
fn open_rejects_an_oversized_table_directory() {
    for count in [0x00FF_FFFF_u32, u32::MAX] {
        let mut buf = fixture();
        buf[24..28].copy_from_slice(&count.to_be_bytes());
        let err = Keychain::open_bytes(buf).unwrap_err();
        assert!(matches!(err, Error::ParseFailed(_)), "{err:?}");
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
fn default_keychain_path_is_under_home() {
    let path = default_keychain_path();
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
fn logger_receives_the_reference_events() {
    let logger = Arc::new(Recorder::default());
    let mut kc = Keychain::options()
        .logger(Arc::clone(&logger))
        .open(FIXTURE_PATH)
        .unwrap();
    kc.unlock_with_password(PASSWORD).unwrap();
    assert_eq!(
        logger.lines(),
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
    thread::scope(|s| {
        for _ in 0..8 {
            let _own = s.spawn(|| {
                let mut kc = open();
                kc.unlock_with_key(&key).unwrap();
                assert_eq!(kc.internet_passwords().unwrap().len(), 2);
            });
            let _shared = s.spawn(|| {
                assert_eq!(shared.generic_passwords().unwrap().len(), 2);
                assert_eq!(shared.private_keys().unwrap().len(), 1);
            });
        }
    });
}
