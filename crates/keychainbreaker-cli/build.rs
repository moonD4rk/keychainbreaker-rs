//! Records the commit the binary is built from, and its time, for `keychainbreaker version`.

use std::fs;
use std::path::Path;
use std::process::Command;

const COMMIT_LEN: usize = 8;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let manifest_dir = Path::new(&manifest_dir);

    // A crate from crates.io names its commit in .cargo_vcs_info.json and has no repository.
    if let Some(commit) = packaged_commit(manifest_dir) {
        emit_commit(&commit);
        return;
    }
    let Some(git_dir) = git(manifest_dir, &["rev-parse", "--absolute-git-dir"]) else {
        return;
    };
    println!("cargo::rerun-if-changed={git_dir}/HEAD");
    println!("cargo::rerun-if-changed={git_dir}/logs/HEAD");
    if let Some(commit) = git(manifest_dir, &["rev-parse", "HEAD"]) {
        emit_commit(&commit);
    }
    if let Some(time) = git(
        manifest_dir,
        &[
            "log",
            "-1",
            "--date=format-local:%Y-%m-%dT%H:%M:%SZ",
            "--format=%cd",
        ],
    ) {
        println!("cargo::rustc-env=KEYCHAINBREAKER_COMMIT_TIME={time}");
    }
}

fn emit_commit(commit: &str) {
    let short = commit.get(..COMMIT_LEN).unwrap_or(commit);
    println!("cargo::rustc-env=KEYCHAINBREAKER_COMMIT={short}");
}

fn packaged_commit(manifest_dir: &Path) -> Option<String> {
    let info = fs::read_to_string(manifest_dir.join(".cargo_vcs_info.json")).ok()?;
    let (_, rest) = info.split_once("\"sha1\"")?;
    let (_, rest) = rest.split_once('"')?;
    let (sha1, _) = rest.split_once('"')?;
    Some(sha1.to_owned())
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("TZ", "UTC")
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim().to_owned()).filter(|text| !text.is_empty())
}
