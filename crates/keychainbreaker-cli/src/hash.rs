//! The `hash` command.

use std::io::{self, Write as _};

use anyhow::Result;

use crate::cli::HashArgs;
use crate::keychain::open_keychain;

pub(crate) fn run(args: &HashArgs) -> Result<()> {
    let keychain = open_keychain(args.file.as_deref())?;
    let hash = keychain.password_hash()?;
    writeln!(io::stdout(), "{hash}")?;
    Ok(())
}
