//! Sets `MESHKEEP_CORE_VERSION` for [`CORE_VERSION`](../src/lib.rs): `git describe --tags --always`
//! run in this crate's directory, else the crate version. `MESHKEEP_CORE_VERSION` in the
//! environment overrides both (for builds from an archive with no git history).

use std::path::PathBuf;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn main() {
    println!("cargo:rerun-if-env-changed=MESHKEEP_CORE_VERSION");
    let dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    std::env::set_current_dir(&dir).expect("manifest dir");
    if let Some(gitdir) = git(&["rev-parse", "--absolute-git-dir"]) {
        for p in ["HEAD", "packed-refs", "refs"] {
            println!("cargo:rerun-if-changed={gitdir}/{p}");
        }
    }
    let version = std::env::var("MESHKEEP_CORE_VERSION")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| git(&["describe", "--tags", "--always"]))
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION"));
    println!("cargo:rustc-env=MESHKEEP_CORE_VERSION={version}");
}
