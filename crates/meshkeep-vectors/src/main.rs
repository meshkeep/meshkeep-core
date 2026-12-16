//! `meshkeep-vectors [DIR]` writes `v1.json` and `v1.md` into DIR, by default
//! the repository's `vectors/` directory. `--sections` prints the markdown
//! sections alone, for embedding in the spec.

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = match meshkeep_vectors::generate() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("meshkeep-vectors: {e}");
            std::process::exit(1);
        }
    };
    if args.first().map(String::as_str) == Some("--sections") {
        print!("{}", out.sections);
        return;
    }
    let dir = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors"));
    std::fs::create_dir_all(&dir).expect("create output directory");
    std::fs::write(dir.join("v1.json"), &out.json).expect("write v1.json");
    std::fs::write(dir.join("v1.md"), &out.md).expect("write v1.md");
    println!("wrote {} vectors to {}", out.opened.len(), dir.display());
}
