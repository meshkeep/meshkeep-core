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

## Licence

MIT. See [LICENSE](LICENSE).
