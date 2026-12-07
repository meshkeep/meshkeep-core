//! Meshkeep against OpenRQ's golden vectors, without Java.
//!
//! Reads `vectors/` by default. `RFC6330_VECTORS=<dir>` reads another
//! directory (CI points it at freshly generated vectors); with
//! `RFC6330_RELEASE=1` the release group (K up to 16000, `v*` tags) is
//! required too.
//!
//! This suite may not be weakened, skipped or deleted without a new ADR in
//! meshkeep-spec.

use std::collections::BTreeMap;
use std::path::PathBuf;

use meshkeep_rfc6330_conformance::{
    COMMITTED_GROUPS, Case, RELEASE_GROUP, Vector, VectorFile, cases, check_vector, release_cases,
};

const OPENRQ_COMMIT: &str = "45f4437ba96d7e69a6ee05a2e51cf79cda90448e";

fn dir() -> PathBuf {
    match std::env::var_os("RFC6330_VECTORS") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors"),
    }
}

fn release() -> bool {
    std::env::var("RFC6330_RELEASE").is_ok_and(|v| v == "1")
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
    let mut stats = BTreeMap::new();
    for group in groups {
        for v in load(group).cases {
            match by_name.remove(&v.name) {
                Some(c) => {
                    assert_eq!(c.group, *group, "{}: in the wrong vector file", c.name);
                    tally(&c, &v, &mut stats);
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
    // Decode outcomes by symbols received per block beyond K. Below K+2 a
    // set may fail; OpenRQ and Meshkeep must agree on every set either way.
    for (over, (n, ok)) in &stats {
        println!(
            "received K+{over}: {ok} of {n} sets decode ({} fail)",
            n - ok
        );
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
fn golden_vectors_release() {
    if !release() {
        // Generated in CI on v* tags only (RFC6330_RELEASE=1).
        return;
    }
    run(&[RELEASE_GROUP], release_cases());
}

/// Counts decode sets by symbols received per block beyond K, for sets where
/// every block has the same overhead: (sets, sets that decode).
fn tally(c: &Case, v: &Vector, stats: &mut BTreeMap<u32, (u32, u32)>) {
    for d in &v.decode {
        let mut per_block = BTreeMap::new();
        for (sbn, _) in &d.symbols {
            *per_block.entry(*sbn).or_insert(0u32) += 1;
        }
        let overs: Vec<i64> = (0..c.z)
            .map(|b| i64::from(*per_block.get(&b).unwrap_or(&0)) - i64::from(c.k(b)))
            .collect();
        if overs.iter().all(|o| *o == overs[0] && *o >= 0) {
            let e = stats.entry(overs[0] as u32).or_insert((0, 0));
            e.0 += 1;
            e.1 += u32::from(d.decodable);
        }
    }
}

/// Every group the cases name has a committed vector file.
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
