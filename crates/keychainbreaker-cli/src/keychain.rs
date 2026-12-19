//! Opening the keychain, and unlocking it with the credential the flags give.

use std::io::{self, IsTerminal as _, Read};
use std::path::Path;
use std::{fmt, fs};

use anyhow::{Context as _, Result, anyhow, bail};
use keychainbreaker::{Keychain, MASTER_KEY_LEN, decode_entropy, default_keychain_path};

use crate::cli::Credentials;
use crate::logger::TextLogger;

/// Opens the keychain at `file`, or the login keychain, after naming it on stderr.
pub(crate) fn open_keychain(file: Option<&Path>, verbose: bool) -> Result<Keychain> {
    let path = match file.filter(|path| !path.as_os_str().is_empty()) {
        Some(path) => path.to_path_buf(),
        None => default_keychain_path().context("locate the login keychain: no home directory")?,
    };
    stderrln!("Keychain: {}", path.display());
    let options = Keychain::options();
    let options = if verbose {
        options.logger(TextLogger)
    } else {
        options
    };
    Ok(options.open(&path)?)
}

/// Unlocks with the credential the flags give. A wrong or unusable credential leaves the
/// keychain locked with a warning, so the metadata of every record still exports.
pub(crate) fn unlock_or_warn(kc: &mut Keychain, credentials: &Credentials) -> Result<()> {
    match credentials.unlock(kc) {
        Err(err) if is_wrong_key(&err) => {
            stderrln!("Warning: {err}; exporting metadata only");
            Ok(())
        }
        result => result,
    }
}

fn is_wrong_key(err: &anyhow::Error) -> bool {
    err.is::<EntropyUnreadable>()
        || matches!(err.downcast_ref(), Some(keychainbreaker::Error::WrongKey))
}

impl Credentials {
    fn unlock(&self, kc: &mut Keychain) -> Result<()> {
        if let Some(key) = &self.key {
            return Ok(kc.unlock_with_key(&parse_key(key)?)?);
        }
        let password = self.read_password()?;
        self.unlock_with_password(kc, &password)
    }

    fn read_password(&self) -> Result<Vec<u8>> {
        match (&self.password, self.password_stdin) {
            (Some(password), _) => Ok(password.clone().into_bytes()),
            (None, true) => read_password_from(io::stdin().lock()),
            (None, false) => prompt_password(),
        }
    }

    /// Tries the password alone, then folds in the entropy file that macOS 26.4 and later
    /// require. An explicit `--entropy` is used directly; otherwise the file is read from its
    /// conventional path only after the password alone fails, so older keychains never touch it.
    fn unlock_with_password(&self, kc: &mut Keychain, password: &[u8]) -> Result<()> {
        if let Some(path) = &self.entropy {
            let entropy = read_entropy_file(path)?;
            return Ok(kc.unlock_with_entropy(password, &entropy)?);
        }
        let wrong_key = match kc.unlock_with_password(password) {
            Err(err @ keychainbreaker::Error::WrongKey) => err,
            result => return Ok(result?),
        };
        match read_entropy_file(&kc.entropy_path()) {
            Ok(entropy) => Ok(kc.unlock_with_entropy(password, &entropy)?),
            Err(err) if is_not_found(&err) => Err(wrong_key.into()),
            Err(read_error) => Err(EntropyUnreadable {
                wrong_key,
                read_error,
            }
            .into()),
        }
    }
}

fn parse_key(key: &str) -> Result<[u8; MASTER_KEY_LEN]> {
    let key = key.trim();
    let bytes = hex::decode(key.strip_prefix("0x").unwrap_or(key)).context("decode --key")?;
    <[u8; MASTER_KEY_LEN]>::try_from(bytes)
        .map_err(|bytes| anyhow!("master key is {} bytes, want {MASTER_KEY_LEN}", bytes.len()))
}

fn read_entropy_file(path: &Path) -> Result<Vec<u8>> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    decode_entropy(&data).with_context(|| path.display().to_string())
}

fn is_not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<io::Error>()
        .is_some_and(|err| err.kind() == io::ErrorKind::NotFound)
}

/// The password alone failed and the entropy file could not be read. Unless the process is root
/// with SIP off, every entropy file is unreadable, so a wrong password looks like this too.
#[derive(Debug)]
struct EntropyUnreadable {
    wrong_key: keychainbreaker::Error,
    read_error: anyhow::Error,
}

impl fmt::Display for EntropyUnreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}; if the password is right, this may be a macOS 26.4+ login keychain whose \
             entropy file could not be read ({:#}): run as root with SIP disabled, or pass \
             --entropy",
            self.wrong_key, self.read_error
        )
    }
}

impl std::error::Error for EntropyUnreadable {}

/// Reads a password from `input`, without one line ending.
fn read_password_from(mut input: impl Read) -> Result<Vec<u8>> {
    let mut password = Vec::new();
    let _len = input
        .read_to_end(&mut password)
        .context("read password from stdin")?;
    if password.last() == Some(&b'\n') {
        let _newline = password.pop();
    }
    if password.last() == Some(&b'\r') {
        let _return = password.pop();
    }
    Ok(password)
}

fn prompt_password() -> Result<Vec<u8>> {
    if !io::stdin().is_terminal() {
        bail!("no password: stdin is not a terminal, use --password-stdin or --key");
    }
    stderr!("Enter keychain password: ");
    let config = rpassword::ConfigBuilder::new()
        .output_writer(io::stderr())
        .build();
    let password = rpassword::read_password_with_config(config).context("read password")?;
    Ok(password.into_bytes())
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "tests assert on known values")]

    use super::*;

    #[test]
    fn read_password_from_trims_one_line_ending() {
        for (input, want) in [
            ("pw", "pw"),
            ("pw\n", "pw"),
            ("pw\r\n", "pw"),
            ("pw \n", "pw "),
            ("pw\n\n", "pw\n"),
            ("", ""),
            ("two\nl\n", "two\nl"),
        ] {
            assert_eq!(
                read_password_from(input.as_bytes()).unwrap(),
                want.as_bytes(),
                "{input:?}"
            );
        }
    }

    #[test]
    fn parse_key_accepts_hex_with_or_without_prefix() {
        let hex = "4557eb716bbf20200945109cf3b884af9aca72e890e47c07";
        let key = parse_key(hex).unwrap();
        assert_eq!(parse_key(&format!(" 0x{hex}\n")).unwrap(), key);

        let err = parse_key("not hex").unwrap_err();
        assert!(format!("{err:#}").starts_with("decode --key: "), "{err:#}");
        let err = parse_key(&hex[..46]).unwrap_err();
        assert_eq!(err.to_string(), "master key is 23 bytes, want 24");
    }
}
