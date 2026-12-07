# meshkeep-core

The `no_std` Rust core of Meshkeep: guaranteed delivery for MeshCore private channels. Design and specs live in [meshkeep/meshkeep-spec](https://github.com/meshkeep/meshkeep-spec).

This repo currently holds the workspace skeleton and shared types only. No protocol logic yet.

- `crates/meshkeep-core`: the library. Features: `alloc`, `std` (implies `alloc`), `raptorq` (implies `alloc`), `serde`.
- `tools/crosscheck`: independent Python scripts that compute expected test values.

## Test

    cargo test --workspace
    python3 tools/crosscheck/path_reverse.py

## Licence

MIT. See [LICENSE](LICENSE).
