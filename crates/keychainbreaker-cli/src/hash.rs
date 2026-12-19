//! The `hash` command.

use std::io::{self, Write as _};

use anyhow::Result;

use crate::cli::HashArgs;
use crate::keychain::open_keychain;

pub(crate) fn run(args: &HashArgs, verbose: bool) -> Result<()> {
    let kc = open_keychain(args.file.as_deref(), verbose)?;
    let hash = kc.password_hash()?;
    writeln!(io::stdout(), "{hash}")?;
    Ok(())
}
