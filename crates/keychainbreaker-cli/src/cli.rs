//! Command-line arguments.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

const ABOUT: &str = "keychainbreaker extracts passwords, private keys and certificates from
macOS Keychain files (login.keychain-db).";

const DUMP_ABOUT: &str =
    "Export generic and internet passwords, private keys and certificates to JSON.

Without --password, --password-stdin or --key the password is prompted for.
A wrong or unusable credential still exports the metadata of every record.";

const HASH_ABOUT: &str = "Print the keychain password hash in the format hashcat (mode 23100) and
John the Ripper accept. No password is needed.

The hash cannot be cracked for a macOS 26.4+ login keychain, whose master
key also depends on its entropy file; use dump --entropy or dump --key.";

/// Extract credentials from macOS Keychain files
#[derive(Parser)]
#[command(name = "keychainbreaker", long_about = ABOUT)]
pub(crate) struct Cli {
    /// Print diagnostics to stderr
    #[arg(short, long, global = true)]
    pub(crate) verbose: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Export all keychain records to JSON
    #[command(long_about = DUMP_ABOUT)]
    Dump(DumpArgs),

    /// Print the keychain password hash for offline cracking
    #[command(long_about = HASH_ABOUT)]
    Hash(HashArgs),

    /// Print version information
    Version,
}

#[derive(Args)]
pub(crate) struct DumpArgs {
    /// Keychain file [default: ~/Library/Keychains/login.keychain-db]
    #[arg(short, long, value_name = "PATH")]
    pub(crate) file: Option<PathBuf>,

    /// Output file, or "-" for stdout
    #[arg(short, long, value_name = "PATH", default_value = "keychain_dump.json")]
    pub(crate) output: PathBuf,

    #[command(flatten)]
    pub(crate) credentials: Credentials,
}

#[derive(Args)]
pub(crate) struct Credentials {
    /// Keychain password; other local users can see it, prefer --password-stdin or the prompt
    #[arg(short, long, conflicts_with_all = ["password_stdin", "key"])]
    pub(crate) password: Option<String>,

    /// Read the keychain password from stdin
    #[arg(long, conflicts_with = "key")]
    pub(crate) password_stdin: bool,

    /// Hex-encoded 24-byte master key, used instead of the password
    #[arg(short, long, conflicts_with = "entropy")]
    pub(crate) key: Option<String>,

    /// Entropy file for a macOS 26.4+ login keychain [default: auto from /var/db/SystemKeys]
    #[arg(long, value_name = "PATH")]
    pub(crate) entropy: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct HashArgs {
    /// Keychain file [default: ~/Library/Keychains/login.keychain-db]
    #[arg(short, long, value_name = "PATH")]
    pub(crate) file: Option<PathBuf>,
}
