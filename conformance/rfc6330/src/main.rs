//! Writes the suite's inputs for the OpenRQ harness.
//!
//!   rfc6330 cases [--release]   cases in the harness's line format
//!   rfc6330 symbols [--release] Meshkeep's symbols for every case

use meshkeep_rfc6330_conformance::{Case, case_lines, cases, hex, release_cases};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut list: Vec<Case> = cases();
    if args.iter().any(|a| a == "--release") {
        list.extend(release_cases());
    }
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    match args.first().map(String::as_str) {
        Some("cases") => out.write_all(case_lines(&list).as_bytes()).unwrap(),
        Some("symbols") => {
            for c in &list {
                for ((sbn, esi), data) in c.meshkeep_symbols() {
                    writeln!(out, "sym {} {sbn} {esi} {}", c.name, hex(&data)).unwrap();
                }
            }
        }
        _ => {
            eprintln!("usage: rfc6330 cases|symbols [--release]");
            std::process::exit(2);
        }
    }
}
