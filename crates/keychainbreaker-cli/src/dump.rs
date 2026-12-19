//! The `dump` command.

use std::io::{self, Write as _};
use std::path::Path;

use anyhow::{Context as _, Result};
use keychainbreaker::Keychain;

use crate::cli::DumpArgs;
use crate::json;
use crate::keychain::{open_keychain, unlock_or_warn};
use crate::records::Dump;

const STDOUT_PATH: &str = "-";

pub(crate) fn run(args: &DumpArgs) -> Result<()> {
    let mut keychain = open_keychain(args.file.as_deref())?;
    unlock_or_warn(&mut keychain, &args.credentials)?;

    let dump = collect(&keychain)?;
    let mut data = json::to_vec_pretty(&dump).context("encode JSON")?;
    data.push(b'\n');

    let output = (args.output.as_os_str() != STDOUT_PATH).then_some(args.output.as_path());
    output
        .map_or_else(
            || write_stdout(&data),
            |path| write_private_file(path, &data),
        )
        .context("write output")?;
    print_summary(&dump, keychain.is_unlocked(), output).unwrap_or_default();
    Ok(())
}

fn collect(keychain: &Keychain) -> Result<Dump> {
    Ok(Dump {
        generic_passwords: keychain
            .generic_passwords()
            .context("read generic passwords")?
            .into_iter()
            .map(Into::into)
            .collect(),
        internet_passwords: keychain
            .internet_passwords()
            .context("read internet passwords")?
            .into_iter()
            .map(Into::into)
            .collect(),
        private_keys: keychain
            .private_keys()
            .context("read private keys")?
            .into_iter()
            .map(Into::into)
            .collect(),
        certificates: keychain
            .certificates()
            .context("read certificates")?
            .into_iter()
            .map(Into::into)
            .collect(),
    })
}

fn write_stdout(data: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(data)?;
    stdout.flush()
}

/// Renames a 0600 temp file into place, so the secrets are never readable by others or
/// half-written. Under sudo the file goes to the invoking user before the rename.
fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().unwrap_or(path.as_os_str());
    let mut file = tempfile::Builder::new()
        .prefix(&format!(".{}.", name.display()))
        .tempfile_in(dir)?;
    file.write_all(data)?;
    #[cfg(unix)]
    if let Err(error) = chown_to_sudo_user(file.as_file()) {
        stderrln!(
            "Warning: could not restore ownership of {}: {error}",
            path.display()
        );
    }
    drop(file.persist(path)?);
    Ok(())
}

/// Hands `file` to the user who invoked sudo, so a dump written as root is not left owned by
/// root. Under `sudo -u other` the process is not root and may not give the file away.
#[cfg(unix)]
fn chown_to_sudo_user(file: &std::fs::File) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, fchown};

    // A new file belongs to the effective user, which tells whether the process is root.
    if file.metadata()?.uid() != 0 {
        return Ok(());
    }
    let id = |name| std::env::var(name).ok()?.parse::<u32>().ok();
    match (id("SUDO_UID"), id("SUDO_GID")) {
        (Some(uid), Some(gid)) => fchown(file, Some(uid), Some(gid)),
        _ => Ok(()),
    }
}

fn print_summary(dump: &Dump, unlocked: bool, output: Option<&Path>) -> io::Result<()> {
    let note = if unlocked { "" } else { " (metadata only)" };
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "Extracted:")?;
    writeln!(
        stderr,
        "  Generic passwords:  {}{note}",
        dump.generic_passwords.len()
    )?;
    writeln!(
        stderr,
        "  Internet passwords: {}{note}",
        dump.internet_passwords.len()
    )?;
    writeln!(
        stderr,
        "  Private keys:       {}{note}",
        dump.private_keys.len()
    )?;
    writeln!(stderr, "  Certificates:       {}", dump.certificates.len())?;
    if let Some(output) = output {
        writeln!(stderr, "Output: {}", output.display())?;
    }
    Ok(())
}
