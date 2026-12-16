# meshkeep-core

Meshkeep adds guaranteed delivery to MeshCore private channels for event organisers. Guides for organisers and members: https://meshkeep.github.io/guides/. Design: https://github.com/meshkeep/meshkeep-spec.

The Rust core of Meshkeep: protocol library, host depot and tools.

- `crates/meshkeep-core`: the `no_std` library. Shared types, key derivation, packet framing and identity, the protocol state machines. Features: `alloc`, `std` (implies `alloc`), `raptorq` (implies `alloc`; RFC 6330 FEC in `fec`), `serde`.
- `crates/meshkeep-companion`: client for the MeshCore companion radio protocol (USB serial and TCP).
- `crates/meshkeep-host`: the `mkhost` binary. `mkhost provision` makes a depot config from an invite, `mkhost invite` creates and reissues invites, `mkhost depot` runs a host depot, `mkhost client` joins, sends, watches and shows history. A field-test deployment is in [deploy/field-test](deploy/field-test/README.md).
- `crates/meshkeep-ffi`: C ABI for firmware, as a static library and a cbindgen header.
- `crates/meshkeep-sim`: deterministic simulator for Meshkeep over a MeshCore network.
- `crates/meshkeep-vectors`: test vectors shared with the other repos.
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
