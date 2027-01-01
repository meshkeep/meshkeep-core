# meshkeep-core

The existing radio protocol and host depot implement the earlier MeshCore trials. Their storage receipts record past writes. A promise to keep a complete report through a stated time requires a separate service.

[Local handover design](https://meshkeep.github.io/how-it-works.html) · [Test results](https://meshkeep.github.io/status.html) · [Earlier trial guides](https://meshkeep.github.io/guides/)

The [offline handover reference](crates/meshkeep-handover/README.md) exercises the proposed service using independent host files and simulated messages. It is separate from the earlier trial protocol, host depot and tools below.

- `crates/meshkeep-core`: the `no_std` library. Shared types, key derivation, packet framing and identity, the protocol state machines. Features: `alloc`, `std` (implies `alloc`), `raptorq` (implies `alloc`; RFC 6330 FEC in `fec`), `serde`.
- `crates/meshkeep-companion`: client for the MeshCore companion radio protocol (USB serial and TCP).
- `crates/meshkeep-host`: the `mkhost` binary. `mkhost provision` makes a depot config from an invite, `mkhost invite` creates and reissues invites, `mkhost depot --config` runs a host depot, `mkhost depot info|claim|unlock|list|add|remove|settings|reset --port <serial>` provisions a firmware depot over USB (the password comes from a prompt or `--password-file`), `mkhost client` joins, sends, watches and shows history, and `mkhost radio hello|status|join|leave|send|try-again|watch|report --port <serial or host:port>` drives a Meshkeep companion over USB or TCP. A field-test deployment is in [deploy/field-test](deploy/field-test/README.md).
- `crates/meshkeep-ffi`: C ABI for firmware, as a static library and a cbindgen header.
- `crates/meshkeep-sim`: deterministic simulator for Meshkeep over a MeshCore network.
- `crates/meshkeep-vectors`: test vectors shared with the other repos.
- `conformance/rfc6330`: the RFC 6330 conformance suite for `fec`, checked against OpenRQ ([ADR 0028](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/adr/0028-raptorq-licensing.md)). It may not be weakened, skipped or deleted without a new ADR.
- `tools/crosscheck`: independent Python scripts that compute expected test values.

## Keeping client history

Use a separate state directory for each channel, for example `mkhost client --state ~/.meshkeep-hill --port /dev/ttyUSB0 join "$INVITE"`. Pass the same directory to send, watch, status and history. The default is `~/.meshkeep-client`.

A reissued invite for the same channel keeps your history and pending messages. Joining a different channel in that directory is refused before the client changes the radio. If the saved invite is missing or damaged, preserve the directory and restore its original invite from backup. You can join in a fresh directory while you recover the old one.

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
