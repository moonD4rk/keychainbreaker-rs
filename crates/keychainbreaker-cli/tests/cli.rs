//! Runs the `keychainbreaker` binary against the library's fixture.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests assert on a known fixture"
)]

use std::fs;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../keychainbreaker/tests/data/test.keychain-db"
);
const PASSWORD: &str = "keychainbreaker-test";
const KEY: &str = "4557eb716bbf20200945109cf3b884af9aca72e890e47c07";
const SECRET: &str = "password#123";

/// What the Go CLI writes for the fixture; the Rust CLI must write the same bytes. A Windows
/// checkout may have turned its line endings into CRLF.
fn golden_dump() -> String {
    include_str!("data/dump.json").replace("\r\n", "\n")
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn succeeded(&self) -> bool {
        self.code == Some(0)
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap()
    }
}

fn run_in(dir: &Path, stdin: &str, args: &[&str]) -> Run {
    let output = cargo_bin_cmd!("keychainbreaker")
        .current_dir(dir)
        .args(args)
        .write_stdin(stdin)
        .output()
        .unwrap();
    Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn run(args: &[&str]) -> Run {
    run_in(Path::new(env!("CARGO_TARGET_TMPDIR")), "", args)
}

fn dump_to_stdout(args: &[&str]) -> Run {
    let mut all = vec!["dump", "-f", FIXTURE, "-o", "-"];
    all.extend_from_slice(args);
    run(&all)
}

fn assert_secrets(dump: &Value, secret: Option<&str>) {
    for table in ["generic_passwords", "internet_passwords"] {
        let records = dump[table].as_array().unwrap();
        assert_eq!(records.len(), 2, "{table}");
        for record in records {
            assert_eq!(record["password"].as_str(), secret, "{table}: {record}");
        }
    }
}

#[test]
fn dump_writes_a_private_file() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("keychain_dump.json"), "stale").unwrap();

    let output = run_in(
        dir.path(),
        &format!("{PASSWORD}\n"),
        &["dump", "-f", FIXTURE, "--password-stdin"],
    );
    assert!(output.succeeded(), "{}", output.stderr);
    assert_eq!(output.stdout, "");
    assert!(output.stderr.contains(&format!("Keychain: {FIXTURE}\n")));
    assert!(output.stderr.ends_with("Output: keychain_dump.json\n"));
    assert!(!output.stderr.contains("metadata only"));

    let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1, "the temp file must be renamed into place");
    let path = dir.path().join("keychain_dump.json");
    assert_eq!(fs::read_to_string(&path).unwrap(), golden_dump());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn dump_logs_as_the_go_cli_does() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_in(
        dir.path(),
        "",
        &[
            "-v", "dump", "-f", FIXTURE, "-p", PASSWORD, "-o", "out.json",
        ],
    );
    assert!(output.succeeded(), "{}", output.stderr);
    let want = format!(
        "Keychain: {FIXTURE}
level=DEBUG msg=table name=SchemaInfo id=0x00000000 records=12
level=DEBUG msg=table name=SchemaIndexes id=0x00000001 records=90
level=DEBUG msg=table name=SchemaAttributes id=0x00000002 records=164
level=DEBUG msg=table name=SchemaParsingModule id=0x00000003 records=0
level=DEBUG msg=table name=PublicKey id=0x0000000F records=0
level=DEBUG msg=table name=PrivateKey id=0x00000010 records=1
level=DEBUG msg=table name=SymmetricKey id=0x00000011 records=4
level=DEBUG msg=table name=GenericPassword id=0x80000000 records=2
level=DEBUG msg=table name=InternetPassword id=0x80000001 records=2
level=DEBUG msg=table name=AppleSharePassword id=0x80000002 records=0
level=DEBUG msg=table name=X509Certificate id=0x80001000 records=1
level=DEBUG msg=table name=Metadata id=0x80008000 records=1
level=DEBUG msg=\"parsed keychain\" version=0x00010000 tables=12 blob_version=0x00000100 salt_len=20
level=DEBUG msg=\"recovered record keys\" keys=4 records=4
level=DEBUG msg=unlocked record_keys=4
Extracted:
  Generic passwords:  2
  Internet passwords: 2
  Private keys:       1
  Certificates:       1
Output: out.json
"
    );
    assert_eq!(output.stderr, want);
}

#[test]
fn dump_to_stdout_with_key() {
    for key in [KEY, &format!("0x{KEY}")] {
        let output = dump_to_stdout(&["--key", key]);
        assert!(output.succeeded(), "{}", output.stderr);
        assert_eq!(output.stdout, golden_dump());
        assert_secrets(&output.json(), Some(SECRET));
        assert!(!output.stderr.contains("Output:"));
    }
}

#[test]
fn dump_with_wrong_password_exports_metadata() {
    let output = dump_to_stdout(&["-p", "wrong"]);
    assert!(output.succeeded(), "{}", output.stderr);
    assert!(output.stderr.contains("Warning: wrong key or password"));
    assert!(
        output
            .stderr
            .contains("Generic passwords:  2 (metadata only)")
    );
    assert_secrets(&output.json(), None);
}

// The fixture is not entropy-protected, so an entropy file cannot unlock it: the metadata-only
// export proves --entropy reaches unlock_with_entropy.
#[test]
fn dump_with_entropy_file_exports_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let entropy = dir.path().join("entropy.plist");
    let zeros = "AAAA".repeat(8);
    fs::write(
        &entropy,
        format!("<plist version=\"1.0\"><data>{zeros}</data></plist>"),
    )
    .unwrap();

    let output = dump_to_stdout(&["-p", PASSWORD, "--entropy", entropy.to_str().unwrap()]);
    assert!(output.succeeded(), "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("Generic passwords:  2 (metadata only)")
    );
    assert_secrets(&output.json(), None);
}

#[test]
fn dump_rejects_an_unreadable_entropy_file() {
    let output = dump_to_stdout(&["-p", PASSWORD, "--entropy", "missing.plist"]);
    assert_eq!(output.code, Some(1));
    assert_eq!(output.stdout, "");
    assert!(
        output.stderr.contains("Error: read missing.plist: "),
        "{}",
        output.stderr
    );
}

#[test]
fn dump_rejects_malformed_keys() {
    for (key, want) in [
        ("not hex", "Error: decode --key: "),
        (&KEY[..46], "Error: master key is 23 bytes, want 24"),
    ] {
        let output = dump_to_stdout(&["--key", key]);
        assert_eq!(output.code, Some(1), "{key}");
        assert_eq!(output.stdout, "", "{key}");
        assert!(output.stderr.contains(want), "{key}: {}", output.stderr);
    }
}

#[test]
fn dump_rejects_conflicting_credentials() {
    let conflicts: [&[&str]; 3] = [
        &["-p", PASSWORD, "-k", KEY],
        &["--password-stdin", "-k", KEY],
        &["-k", KEY, "--entropy", "x"],
    ];
    for args in conflicts {
        let output = dump_to_stdout(args);
        assert_eq!(output.code, Some(2), "{args:?}");
        assert_eq!(output.stdout, "", "{args:?}");
        assert!(
            output.stderr.contains("cannot be used with"),
            "{}",
            output.stderr
        );
    }
    let output = dump_to_stdout(&["-p", PASSWORD, "--password-stdin"]);
    assert_eq!(output.code, Some(2));
}

#[test]
fn dump_needs_a_credential_without_a_terminal() {
    let output = dump_to_stdout(&[]);
    assert_eq!(output.code, Some(1));
    assert_eq!(output.stdout, "");
    assert!(
        output.stderr.contains("--password-stdin"),
        "{}",
        output.stderr
    );
}

// Under `sudo -u other` SUDO_UID names the invoking user, but only root may hand a file over.
#[test]
fn dump_ignores_sudo_ids_unless_root() {
    let dir = tempfile::tempdir().unwrap();
    let output = cargo_bin_cmd!("keychainbreaker")
        .current_dir(dir.path())
        .args(["dump", "-f", FIXTURE, "-k", KEY])
        .env("SUDO_UID", "0")
        .env("SUDO_GID", "0")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        !String::from_utf8(output.stderr)
            .unwrap()
            .contains("Warning")
    );
}

#[test]
fn hash_prints_the_hash() {
    let output = run(&["hash", "-f", FIXTURE]);
    assert!(output.succeeded(), "{}", output.stderr);
    assert_eq!(
        output.stdout,
        "$keychain$*fc143c45cce245f3e54fbb39141a894e2870dd85*26bca3823a0555be*07821bf723083271da09a3147cb6d73e415d7707099efc3273b36b01c975162bd388f4c5229979e556b74ec1ee3c7cdf\n"
    );
    assert_eq!(output.stderr, format!("Keychain: {FIXTURE}\n"));
}

#[test]
fn hash_takes_no_credentials() {
    let output = run(&["hash", "-f", FIXTURE, "-p", PASSWORD]);
    assert_eq!(output.code, Some(2));
    assert!(
        output.stderr.contains("unexpected argument"),
        "{}",
        output.stderr
    );
}

#[test]
fn verbose_logs_go_to_stderr() {
    let output = run(&["hash", "-f", FIXTURE, "-v"]);
    assert!(output.succeeded(), "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("level=DEBUG msg=table name=Metadata id=0x80008000 records=1\n")
    );
    assert!(!output.stderr.contains("time="));
    assert!(!output.stdout.contains("level="));
}

#[test]
fn version() {
    let output = run(&["version"]);
    assert!(output.succeeded(), "{}", output.stderr);
    let lines: Vec<_> = output.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", output.stdout);
    assert_eq!(
        lines[0],
        concat!("keychainbreaker ", env!("CARGO_PKG_VERSION"))
    );
    assert!(lines[1].starts_with("  commit: "), "{}", lines[1]);
    assert!(lines[2].starts_with("  built:  "), "{}", lines[2]);
}
