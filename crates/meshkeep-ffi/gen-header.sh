#!/usr/bin/env bash
# Regenerates include/meshkeep.h. `--check` fails if the committed header differs.
set -euo pipefail
cd "$(dirname "$0")"
out=include/meshkeep.h
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
cbindgen --config cbindgen.toml --crate meshkeep-ffi --output "$tmp" 2>/dev/null
if [ "${1:-}" = "--check" ]; then
    diff -u "$out" "$tmp" || { echo "include/meshkeep.h is stale: run crates/meshkeep-ffi/gen-header.sh" >&2; exit 1; }
else
    cp "$tmp" "$out"
fi
