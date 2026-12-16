//! Sets `MESHKEEP_CORE_VERSION` and `MESHKEEP_CORE_COMMIT` for `CORE_VERSION` and `CORE_COMMIT`.
//! Git is used only when this crate's own repository (`../..`) is the enclosing one; otherwise the
//! version is the crate version and the commit is `unknown`. `MESHKEEP_CORE_VERSION` and
//! `MESHKEEP_CORE_COMMIT` in the environment override (for archive builds).

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn env(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn main() {
    let dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    std::env::set_current_dir(&dir).expect("manifest dir");
    let own_repo = git(&["rev-parse", "--show-toplevel"]).is_some_and(|top| {
        match (
            Path::new(&top).canonicalize(),
            dir.join("../..").canonicalize(),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    });
    let (mut describe, mut commit) = (None, None);
    if own_repo {
        describe = git(&["describe", "--tags", "--always", "--abbrev=12"]);
        commit = git(&["rev-parse", "--short=12", "HEAD"]);
        let mut watch = vec![
            "HEAD".to_string(),
            "refs/tags".to_string(),
            "packed-refs".to_string(),
        ];
        if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
            watch.push(r);
        }
        for p in watch {
            if let Some(path) = git(&["rev-parse", "--git-path", &p]) {
                if Path::new(&path).exists() {
                    println!("cargo:rerun-if-changed={path}");
                }
            }
        }
    }
    let version = env("MESHKEEP_CORE_VERSION")
        .or(describe)
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION"));
    let commit = env("MESHKEEP_CORE_COMMIT")
        .or(commit)
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=MESHKEEP_CORE_VERSION={version}");
    println!("cargo:rustc-env=MESHKEEP_CORE_COMMIT={commit}");
}
