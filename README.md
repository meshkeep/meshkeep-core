# meshkeep-core

The `no_std` Rust core of Meshkeep: guaranteed delivery for MeshCore private channels. Design and specs live in [meshkeep/meshkeep-spec](https://github.com/meshkeep/meshkeep-spec).

This repo holds the `no_std` core: shared types, key derivation, and whole raw packet framing with packet identity and region codes.

- `crates/meshkeep-core`: the library. Features: `alloc`, `std` (implies `alloc`), `raptorq` (implies `alloc`; RFC 6330 FEC in `fec`), `serde`.
- `conformance/rfc6330`: the RFC 6330 conformance suite for `fec`, checked against OpenRQ ([ADR 0028](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/adr/0028-raptorq-licensing.md)). It may not be weakened, skipped or deleted without a new ADR.
- `tools/crosscheck`: independent Python scripts that compute expected test values.

## Test

    cargo test --workspace
    python3 tools/crosscheck/path_reverse.py
    python3 tools/crosscheck/keys.py
    python3 tools/crosscheck/region.py
    python3 tools/crosscheck/envelope.py
    python3 tools/crosscheck/record.py
    (cd conformance/rfc6330 && cargo test --release)

## Version and field-test pin

`meshkeep_core::CORE_VERSION` is `git describe --tags --always --abbrev=12` at build time (`crates/meshkeep-core/build.rs`), and `CORE_COMMIT` is the 12-digit commit. Git is used only when the crate sits in its own repository, else the version is the crate version and the commit is `unknown`; set `MESHKEEP_CORE_VERSION` and `MESHKEEP_CORE_COMMIT` to override for archive builds. `mkhost --version` prints both, and `mkhost depot` logs the same line first.

Field-test builds use tags `fieldtest-core-vN` (N from 1), made only on a `main` commit where CI passed. CI also runs on these tags. To make one, take the full SHA of that commit and run `git tag -a fieldtest-core-vN <full-sha> -m "field test core vN"` then `git push origin fieldtest-core-vN`.

The app (meshkeep-app) pins the core in `rust/Cargo.toml` by git `rev` set to the full SHA of the tag, with the tag name in a comment:

    # fieldtest-core-v1
    meshkeep-core = { git = "https://github.com/meshkeep/meshkeep-core", rev = "<full 40-char sha of fieldtest-core-v1>" }

Cargo does not fetch tags for a git dependency, so the app's `CORE_VERSION` is a bare short SHA while a depot built from the tag shows the tag name. Compare `CORE_COMMIT`: it is identical on both when they are the same commit. The app's build-time check that the `rev` is a tagged commit is done in meshkeep-app.

## Licence

MIT. See [LICENSE](LICENSE).
