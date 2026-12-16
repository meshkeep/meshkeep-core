//! `CORE_VERSION` is set and `CORE_COMMIT` agrees with git when the build is from a git checkout.

use std::process::Command;

#[test]
fn core_version_is_non_empty() {
    assert!(!meshkeep_core::CORE_VERSION.is_empty());
    assert!(meshkeep_core::CORE_VERSION.is_ascii());
    assert!(!meshkeep_core::CORE_COMMIT.is_empty());
}

#[test]
fn core_commit_matches_git() {
    if std::env::var_os("MESHKEEP_CORE_COMMIT").is_some() {
        return;
    }
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
    };
    match git(&["rev-parse", "--show-prefix"]) {
        Ok(o) if o.status.success() && o.stdout == b"crates/meshkeep-core/\n" => {}
        _ => return,
    }
    let Ok(out) = git(&["rev-parse", "--short=12", "HEAD"]) else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let want = String::from_utf8(out.stdout).unwrap();
    assert_eq!(meshkeep_core::CORE_COMMIT, want.trim());
}
