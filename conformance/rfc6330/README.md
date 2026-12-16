# RFC 6330 conformance suite

This suite locks in [ADR 0028](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/adr/0028-raptorq-licensing.md): Meshkeep uses a full RFC 6330 implementation, only through its full object-level interface, and never a cut-down or modified variant. Issue: [meshkeep-spec#97](https://github.com/meshkeep/meshkeep-spec/issues/97).

**This suite may not be weakened, skipped or deleted without a new ADR in meshkeep-spec. Reviewers reject a PR that does so without one.** The bounds below are the baseline that rule refers to.

## What is checked against what

All Meshkeep encoding and decoding goes through `meshkeep_core::fec` (`crates/meshkeep-core/src/fec/`), never through `raptorq` directly.

- **Meshkeep against OpenRQ.** [OpenRQ](https://github.com/openrq-team/OpenRQ) (Java, Apache-2.0) is an independent implementation, fetched at a pinned commit at test time and never vendored. For every case both sides must produce the same encoding symbols, byte for byte, for the same OTI and ESIs. Meshkeep decodes OpenRQ's symbols and OpenRQ decodes Meshkeep's, and the two must agree on whether each set of symbols decodes.
- **OpenRQ's vectors against the RFC text.** `reference/rfc6330.py` is a plain encoder written from the RFC alone, with its tables parsed from the RFC text (pinned by SHA-256). It checks every committed symbol for cases with Z, N and Al of 1.
- **Static rules.** `clippy.toml` at the repo root forbids `raptorq` items below the object level. `check-boundary.sh` fails if `raptorq` is named outside `src/fec/`, or if it is anything but the published crate with no `[patch]` or git source. It also reads `cargo metadata` (`check-graph.py`): only `meshkeep-core` may depend on `raptorq`, under any spelling. `probe-boundary.sh` applies each known bypass in a temporary copy and requires the check to fail.

A static check cannot catch everything: a fork published on crates.io under another name, or raptorq source pasted into a member crate with every mention of the name removed. Review catches those.

RFC 6330 publishes no test vectors, so OpenRQ is the oracle.

## Cases

| Group | Parameters |
|---|---|
| `long-messages` | T 90, Z 1, N 1, Al 1, K 1 to 4, ESI 0 to 2K+1 |
| `area-pushes` | Z 1, N 1, Al 1, every T from 2 to 148 (with F = K*T and with a short F), K 1 to 32 at T 2 and T 148, ESI up to 65535 |
| `rfc-coverage` | Z above 1, N above 1 (including N = T/Al), Al 2, 4 and 8, the smallest K' values with and without padding |
| `spread` | T 4, K 33 to 1000 |
| `release` | T 4, K 2000, 4000, 8000 and 16000; tags only, not committed |

Decode sets are tested at exactly K, K+1 and K+2 received symbols per block, with several loss patterns: repair symbols only, random source loss, random choices of K symbols, a burst of lost source symbols, and for long messages each piece lost in turn. Seeds are fixed per case; never change a seed or drop a case to make the suite pass. Below K+2 a correct decoder can fail, so OpenRQ's outcome is recorded and Meshkeep must match it. On the committed vectors, 632 of 633 sets decode at exactly K, and every set at K+1 and K+2 decodes. The golden test prints these counts.

OpenRQ supports only N = 1 and Al = 1. For other values, the harness splits the object into blocks and sub-blocks per RFC 6330 section 4.4.1.2 and codes each sub-block with OpenRQ. This is exact because RaptorQ treats each byte position independently.

## Bounds

| When | What | Why |
|---|---|---|
| Every push to `main` | OpenRQ interop over every committed group, K' up to 1002 | Radios use K up to 32 and other uses modest K. It takes seconds. |
| `v*` tags | The `release` group as well, K up to 16000 | Wider evidence before a release, at a few minutes of OpenRQ time. OpenRQ's cost grows about as K cubed. |
| Every run | Meshkeep alone round-trips K' = 56403, the RFC maximum (`tests/max.rs`, about a second) | OpenRQ would take hours at this size, so this is not an interop check. |

## OpenRQ patch

OpenRQ builds the GAMMA matrix of G_HDPC (RFC 6330 section 5.3.3.3) with alpha^((i-j) mod 256), but the field's powers repeat every 255, so it must be mod 255. As a result, OpenRQ's repair symbols are wrong for every K' from 236 up, where K'+S exceeds 256. The suite found this, and the RFC reference agrees with Meshkeep against unpatched OpenRQ.

`run-openrq.sh` fixes it with a one-line change to `LinearSystem.java` in the pinned OpenRQ commit, applied after each fetch. It fails if the change is not exactly that one line.

## Running

    cargo test --release                                      # committed vectors and K' 56403, no Java
    ./run-openrq.sh check                                     # needs git and a JDK
    ./run-openrq.sh generate                                  # after changing the cases
    python3 -I reference/rfc6330.py rfc6330.txt vectors/*.json

Add `--release` to `run-openrq.sh` for the `release` group. `.github/workflows/rfc6330.yml` runs these steps on every push to `main` and on `v*` tags.
