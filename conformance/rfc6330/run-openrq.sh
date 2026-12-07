#!/usr/bin/env bash
# Runs the RFC 6330 suite against OpenRQ, the independent implementation.
#
#   ./run-openrq.sh generate   rewrite vectors/ from OpenRQ
#   ./run-openrq.sh check      regenerate into a temp dir, compare with vectors/,
#                              then have OpenRQ check Meshkeep's own symbols
#   add --release to either to include the release group, K up to 16000
#   (minutes of OpenRQ time; CI runs it on v* tags only)
#
# Needs git, a JDK (javac, java) and cargo. OpenRQ is fetched at the pinned
# commit below, never vendored. This suite may not be weakened, skipped or
# deleted without a new ADR in meshkeep-spec.
set -euo pipefail

OPENRQ_REPO=https://github.com/openrq-team/OpenRQ.git
OPENRQ_COMMIT=45f4437ba96d7e69a6ee05a2e51cf79cda90448e

here=$(cd "$(dirname "$0")" && pwd)
mode=${1:-}
tier=${2:-}
usage="usage: $0 generate|check [--release]"
case "$mode" in generate|check) ;; *) echo "$usage" >&2; exit 2 ;; esac
case "$tier" in ""|--release) ;; *) echo "$usage" >&2; exit 2 ;; esac

work="$here/target/openrq"
src="$work/src"
mkdir -p "$work"
if [ ! -d "$src/.git" ]; then
    git init -q "$src"
    git -C "$src" remote add origin "$OPENRQ_REPO"
fi
if [ "$(git -C "$src" rev-parse -q --verify HEAD || true)" != "$OPENRQ_COMMIT" ]; then
    git -C "$src" fetch -q --depth 1 origin "$OPENRQ_COMMIT"
    git -C "$src" checkout -q --detach FETCH_HEAD
fi
got=$(git -C "$src" rev-parse HEAD)
if [ "$got" != "$OPENRQ_COMMIT" ]; then
    echo "OpenRQ at $got, expected $OPENRQ_COMMIT" >&2
    exit 1
fi
echo "OpenRQ $OPENRQ_REPO at $got"

# OpenRQ bug: GAMMA in G_HDPC (RFC 6330 section 5.3.3.3) uses alpha^((i-j) mod 256);
# the RFC's alpha^^(i-j) needs mod 255. It is wrong whenever K'+S > 256, so for
# every K' from 236 up. Fixed here, one line, and checked against
# reference/rfc6330.py, which is written from the RFC text alone.
lin="$src/src/main/net/fec/openrq/LinearSystem.java"
git -C "$src" checkout -q -- src/main/net/fec/openrq/LinearSystem.java
sed -i 's|OctetOps.alphaPower((row - col) % 256)|OctetOps.alphaPower((row - col) % 255)|' "$lin"
if [ "$(git -C "$src" diff --numstat | tr '\t' ' ')" != "1 1 src/main/net/fec/openrq/LinearSystem.java" ]; then
    echo "OpenRQ GAMMA fix did not apply as one line" >&2
    exit 1
fi
echo "OpenRQ patched: GAMMA exponent mod 255 (LinearSystem.java)"

classes="$work/classes"
rm -rf "$classes"
mkdir -p "$classes"
find "$src/src/main" -name '*.java' > "$work/sources.txt"
javac -nowarn -encoding UTF-8 -d "$classes" @"$work/sources.txt" "$here/openrq/Harness.java" 2>&1 | grep -v '^Note:' || true
test -f "$classes/Harness.class"

run() { java -Xss16m -Xmx${HARNESS_HEAP:-2g} -cp "$classes:$src/src/resources" Harness "$@"; }

cd "$here"
cargo build -q --locked --release
bin="$here/target/release/rfc6330"
"$bin" cases > "$work/cases.txt"
"$bin" cases $tier > "$work/cases-all.txt"

if [ "$mode" = generate ]; then
    run generate "$OPENRQ_COMMIT" "$work/cases.txt" "$work/out"
    for g in long-messages area-pushes rfc-coverage spread; do
        cp "$work/out/$g.json" "$here/vectors/$g.json"
    done
    echo "vectors/ updated"
    exit 0
fi

# check: committed vectors must be exactly what OpenRQ produces now.
rm -rf "$work/out"
run generate "$OPENRQ_COMMIT" "$work/cases-all.txt" "$work/out"
for g in long-messages area-pushes rfc-coverage spread; do
    if ! cmp -s "$work/out/$g.json" "$here/vectors/$g.json"; then
        echo "FAIL vectors/$g.json differs from OpenRQ output" >&2
        diff <(head -c 4000 "$here/vectors/$g.json") <(head -c 4000 "$work/out/$g.json") | head -20 >&2 || true
        exit 1
    fi
done
echo "ok: committed vectors match OpenRQ"

# Meshkeep checked against freshly generated vectors, including the release
# group with --release. Meshkeep's symbols must equal OpenRQ's byte for byte.
RFC6330_VECTORS="$work/out" RFC6330_RELEASE=${tier:+1} cargo test -q --locked --release --test golden -- --nocapture

# Meshkeep encodes, OpenRQ compares and decodes. Committed groups only: for
# the release group this would repeat the golden test's computation at
# minutes per case.
"$bin" symbols > "$work/meshkeep-symbols.txt"
run check "$work/cases.txt" "$work/meshkeep-symbols.txt"
