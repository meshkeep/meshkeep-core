#!/usr/bin/env bash
# Runs the RFC 6330 suite against OpenRQ, the independent implementation.
#
#   ./run-openrq.sh generate   rewrite vectors/ from OpenRQ
#   ./run-openrq.sh check      regenerate into a temp dir, compare with vectors/,
#                              then have OpenRQ check Meshkeep's own symbols
#   add --large to either to include the K' = 56403 case (CI only: heavy)
#
# Needs git, a JDK (javac, java) and cargo. OpenRQ is fetched at the pinned
# commit below, never vendored. This suite may not be weakened, skipped or
# deleted without a new ADR in meshkeep-spec.
set -euo pipefail

OPENRQ_REPO=https://github.com/openrq-team/OpenRQ.git
OPENRQ_COMMIT=45f4437ba96d7e69a6ee05a2e51cf79cda90448e

here=$(cd "$(dirname "$0")" && pwd)
mode=${1:-}
large=${2:-}
case "$mode" in generate|check) ;; *) echo "usage: $0 generate|check [--large]" >&2; exit 2 ;; esac
case "$large" in ""|--large) ;; *) echo "usage: $0 generate|check [--large]" >&2; exit 2 ;; esac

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

classes="$work/classes"
rm -rf "$classes"
mkdir -p "$classes"
find "$src/src/main" -name '*.java' > "$work/sources.txt"
javac -nowarn -encoding UTF-8 -d "$classes" @"$work/sources.txt" "$here/openrq/Harness.java" 2>&1 | grep -v '^Note:' || true
test -f "$classes/Harness.class"

run() { java -Xss16m -Xmx${HARNESS_HEAP:-2g} -cp "$classes:$src/src/resources" Harness "$@"; }

cd "$here"
cargo build -q --release
bin="$here/target/release/rfc6330"
"$bin" cases $large > "$work/cases.txt"

if [ "$mode" = generate ]; then
    run generate "$OPENRQ_COMMIT" "$work/cases.txt" "$work/out"
    for g in long-messages area-pushes rfc-coverage; do
        cp "$work/out/$g.json" "$here/vectors/$g.json"
    done
    echo "vectors/ updated"
    exit 0
fi

# check: committed vectors must be exactly what OpenRQ produces now.
rm -rf "$work/out"
run generate "$OPENRQ_COMMIT" "$work/cases.txt" "$work/out"
for g in long-messages area-pushes rfc-coverage; do
    if ! cmp -s "$work/out/$g.json" "$here/vectors/$g.json"; then
        echo "FAIL vectors/$g.json differs from OpenRQ output" >&2
        diff <(head -c 4000 "$here/vectors/$g.json") <(head -c 4000 "$work/out/$g.json") | head -20 >&2 || true
        exit 1
    fi
done
echo "ok: committed vectors match OpenRQ"

# Meshkeep checked against freshly generated vectors (includes large with --large).
RFC6330_VECTORS="$work/out" RFC6330_LARGE=${large:+1} cargo test -q --release --test golden

# Meshkeep encodes, OpenRQ compares and decodes.
"$bin" symbols $large > "$work/meshkeep-symbols.txt"
run check "$work/cases.txt" "$work/meshkeep-symbols.txt"
