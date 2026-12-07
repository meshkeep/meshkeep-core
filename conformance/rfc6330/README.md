# RFC 6330 conformance suite

This suite locks in [ADR 0028](https://github.com/meshkeep/meshkeep-spec/blob/main/docs/adr/0028-raptorq-licensing.md): Meshkeep uses a full RFC 6330 implementation, only through its full object-level interface, and never a cut-down or modified variant. Issue: [meshkeep-spec#97](https://github.com/meshkeep/meshkeep-spec/issues/97).

**This suite may not be weakened, skipped or deleted without a new ADR in meshkeep-spec. Reviewers reject a PR that does so without one.**

## What is checked against what

All Meshkeep encoding and decoding goes through `meshkeep_core::fec` (`crates/meshkeep-core/src/fec/`), never through `raptorq` directly. The oracle is [OpenRQ](https://github.com/openrq-team/OpenRQ) (Java, Apache-2.0), an independent implementation, fetched at a pinned commit at test time and never vendored. RFC 6330 publishes no test vectors.

For every case Meshkeep and OpenRQ must agree byte for byte on the encoding symbols for the same OTI and ESIs, and each decodes the other's symbols to the original object, from repair symbols only and from mixed sets with source symbols dropped.

| Group | Parameters |
|---|---|
| `long-messages` | T 90, Z 1, N 1, Al 1, K 1 to 4, ESI 0 to 2K+1 |
| `area-pushes` | Z 1, N 1, Al 1, every T from 2 to 148, K 1 to 32 at T 2 and T 148, ESI up to 65535 |
| `rfc-coverage` | Z above 1 (even and uneven blocks), N above 1 (even and uneven sub-blocks, N = T/Al), Al 2, 4 and 8, K' at its smallest values with and without padding |
| `large` | K' = 56403, one source block, CI only |

The K' padding and the ISI mapping (ISI = ESI for source symbols, ISI = ESI + K' - K for repair symbols, RFC 6330 section 5.3.1) are exercised by every repair symbol where K is not itself a K' value.

OpenRQ supports any Z but fixes N = 1 and Al = 1. For N or Al other than 1 the harness applies the source block and sub-block partitioning of RFC 6330 section 4.4.1.2 itself, then encodes or decodes each sub-block with OpenRQ and joins the sub-symbols. This is exact because RaptorQ acts on each byte position of a symbol independently. For Z above 1 the harness does both and fails if its block partitioning disagrees with OpenRQ's. OpenRQ returns the object's last source symbol without its zero padding; the harness pads it to T bytes.

The static rules (no `raptorq` below the object level, no `raptorq` outside `src/fec/`, the published crate only with no `[patch]` or git source) are enforced by `clippy.toml` at the repo root and `check-boundary.sh`.

## Files

- `src/lib.rs`: the cases, the object generator (xorshift32 from a fixed per-case seed) and the vector checks.
- `src/main.rs`: writes cases and Meshkeep's symbols for the harness.
- `tests/golden.rs`: Meshkeep against the committed vectors, without Java.
- `openrq/Harness.java`: drives OpenRQ.
- `vectors/*.json`: OpenRQ's output for every case except `large`: an object hash, a hash over all listed encoding symbols, the symbols in full for small cases and for every decode set, and whether each set decodes.
- `run-openrq.sh`: fetches and builds OpenRQ, regenerates or checks the vectors and has OpenRQ check Meshkeep's symbols.
- `check-boundary.sh`: the static checks.

## Running

    cargo test --release          # committed vectors, no Java
    ./run-openrq.sh check         # needs git and a JDK
    ./run-openrq.sh generate      # after changing the cases

`--large` adds the K' = 56403 case to either; it is heavy and runs in CI. `.github/workflows/rfc6330.yml` runs everything on every push to `main` and on every `v*` tag.

Seeds are fixed per case (FNV-1a of the case name). Never change a seed or drop a case to make the suite pass.
