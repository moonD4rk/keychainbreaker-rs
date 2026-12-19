//! The `version` command.

use std::io::{self, Write as _};

use anyhow::Result;

/// The commit the binary was built from and its time, which `build.rs` records when it can.
const COMMIT: Option<&str> = option_env!("KEYCHAINBREAKER_COMMIT");
const COMMIT_TIME: Option<&str> = option_env!("KEYCHAINBREAKER_COMMIT_TIME");

pub(crate) fn run() -> Result<()> {
    writeln!(
        io::stdout(),
        "keychainbreaker {}\n  commit: {}\n  built:  {}",
        env!("CARGO_PKG_VERSION"),
        COMMIT.unwrap_or("none"),
        COMMIT_TIME.unwrap_or("unknown"),
    )?;
    Ok(())
}
