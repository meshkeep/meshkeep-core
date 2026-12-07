//! Meshkeep against OpenRQ's golden vectors, without Java.
//!
//! Reads `vectors/` by default. `RFC6330_VECTORS=<dir>` reads another
//! directory (CI points it at freshly generated vectors); with
//! `RFC6330_LARGE=1` the K' = 56403 case is required too.
//!
//! This suite may not be weakened, skipped or deleted without a new ADR in
//! meshkeep-spec.

use std::collections::BTreeMap;
use std::path::PathBuf;

use meshkeep_rfc6330_conformance::{
    COMMITTED_GROUPS, Case, VectorFile, cases, check_vector, large_cases,
};

const OPENRQ_COMMIT: &str = "45f4437ba96d7e69a6ee05a2e51cf79cda90448e";

fn dir() -> PathBuf {
    match std::env::var_os("RFC6330_VECTORS") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors"),
    }
}

fn large() -> bool {
    std::env::var("RFC6330_LARGE").is_ok_and(|v| v == "1")
}

fn load(group: &str) -> VectorFile {
    let path = dir().join(format!("{group}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: VectorFile =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(file.generator, "OpenRQ");
    assert_eq!(
        file.openrq_commit, OPENRQ_COMMIT,
        "{group}: vectors from another OpenRQ commit"
    );
    assert_eq!(file.group, group);
    file
}

fn run(groups: &[&str], list: Vec<Case>) {
    let mut by_name: BTreeMap<String, Case> =
        list.into_iter().map(|c| (c.name.clone(), c)).collect();
    let mut failures = Vec::new();
    let mut checked = 0;
    for group in groups {
        for v in load(group).cases {
            match by_name.remove(&v.name) {
                Some(c) => {
                    assert_eq!(c.group, *group, "{}: in the wrong vector file", c.name);
                    failures.extend(check_vector(&c, &v));
                    checked += 1;
                }
                None => failures.push(format!(
                    "{}: vector has no case; regenerate vectors",
                    v.name
                )),
            }
        }
    }
    for name in by_name.keys() {
        failures.push(format!("{name}: case has no vector; regenerate vectors"));
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(checked > 0);
}

#[test]
fn golden_vectors() {
    run(COMMITTED_GROUPS, cases());
}

#[test]
fn golden_vectors_large() {
    if !large() {
        // The K' = 56403 vector is generated in CI only (RFC6330_LARGE=1).
        return;
    }
    run(&["large"], large_cases());
}

/// Every group the cases name has a committed vector file, apart from `large`.
#[test]
fn groups_are_committed() {
    for c in cases() {
        assert!(
            COMMITTED_GROUPS.contains(&c.group),
            "{}: group {} not committed",
            c.name,
            c.group
        );
    }
}
