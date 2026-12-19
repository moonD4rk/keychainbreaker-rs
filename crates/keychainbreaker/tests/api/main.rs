//! Tests of the public API against `tests/data/test.keychain-db`, a keychain whose records are
//! known.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests assert on a known fixture"
)]

mod keychain;
mod records;
mod robustness;
mod unlock;

use std::fmt::{self, Write as _};
use std::sync::Mutex;

use keychainbreaker::{Keychain, Logger, MASTER_KEY_LEN};

const FIXTURE_PATH: &str = "tests/data/test.keychain-db";
const PASSWORD: &str = "keychainbreaker-test";
/// What PBKDF2-HMAC-SHA1 derives from [`PASSWORD`].
const MASTER_KEY_HEX: &str = "4557eb716bbf20200945109cf3b884af9aca72e890e47c07";
/// The password every record of the fixture holds.
const SECRET: &[u8] = b"password#123";

fn fixture() -> Vec<u8> {
    std::fs::read(FIXTURE_PATH).unwrap()
}

fn master_key() -> [u8; MASTER_KEY_LEN] {
    let mut key = [0; MASTER_KEY_LEN];
    hex::decode_to_slice(MASTER_KEY_HEX, &mut key).unwrap();
    key
}

fn open() -> Keychain {
    Keychain::open(FIXTURE_PATH).unwrap()
}

fn unlocked() -> Keychain {
    let mut kc = open();
    kc.unlock_with_password(PASSWORD).unwrap();
    kc
}

/// Records every event as `LEVEL msg key=value ...`.
#[derive(Debug, Default)]
struct Recorder(Mutex<Vec<String>>);

impl Recorder {
    fn record(&self, level: &str, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        let mut line = format!("{level} {msg}");
        for (key, value) in fields {
            let _ = write!(line, " {key}={value}");
        }
        self.0.lock().unwrap().push(line);
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl Logger for Recorder {
    fn debug(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        self.record("DEBUG", msg, fields);
    }

    fn warn(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        self.record("WARN", msg, fields);
    }
}
