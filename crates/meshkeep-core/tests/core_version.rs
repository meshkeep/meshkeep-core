//! `CORE_VERSION` is set and agrees with `git describe` when the build is from a git checkout.

use std::process::Command;

#[test]
fn core_version_is_non_empty() {
    assert!(!meshkeep_core::CORE_VERSION.is_empty());
    assert!(meshkeep_core::CORE_VERSION.is_ascii());
}

#[test]
fn core_version_matches_git_describe() {
    if std::env::var_os("MESHKEEP_CORE_VERSION").is_some() {
        return;
    }
    let Ok(out) = Command::new("git")
        .args(["describe", "--tags", "--always"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let want = String::from_utf8(out.stdout).unwrap();
    assert_eq!(meshkeep_core::CORE_VERSION, want.trim());
}
