//! The `keychainbreaker` command: extracts passwords, private keys and certificates from macOS
//! Keychain files.

/// Writes to stderr like `eprint!`, but drops a failed write instead of panicking.
macro_rules! stderr {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        write!(::std::io::stderr(), $($arg)*).unwrap_or_default();
    }};
}

/// Writes a line to stderr like `eprintln!`, but drops a failed write instead of panicking.
macro_rules! stderrln {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        writeln!(::std::io::stderr(), $($arg)*).unwrap_or_default();
    }};
}

mod cli;
mod dump;
mod hash;
mod json;
mod keychain;
mod logger;
mod records;
mod version;

use std::process::ExitCode;

use clap::Parser as _;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.verbose {
        logger::enable();
    }
    let result = match &cli.command {
        Command::Dump(args) => dump::run(args),
        Command::Hash(args) => hash::run(args),
        Command::Version => version::run(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            stderrln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}
