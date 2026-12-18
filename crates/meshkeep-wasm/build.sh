#!/usr/bin/env bash
# Builds the web page's module: out/mk.js and out/mk.wasm (wasm-bindgen
# --target web, an ES module with no npm step), and prints their gzipped size.
#
#   build.sh          build into crates/meshkeep-wasm/out
#   build.sh test     run the tests under Node (wasm-bindgen-test)
#   build.sh check N  build, then fail if the gzipped total is over N bytes
#
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli at the
# version pinned in Cargo.toml.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
target=wasm32-unknown-unknown

want="$(sed -nE 's/^wasm-bindgen = "=([0-9.]+)".*/\1/p' "$here/Cargo.toml")"
have="$(wasm-bindgen --version 2>/dev/null | awk '{print $2}')" || true
if [ "$have" != "$want" ]; then
    echo "wasm-bindgen-cli $want needed, found ${have:-none}: cargo install wasm-bindgen-cli --version $want --locked" >&2
    exit 1
fi

if [ "${1:-}" = test ]; then
    cd "$root"
    CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
        cargo test -p meshkeep-wasm --target "$target"
    exit 0
fi

cd "$root"
cargo build -p meshkeep-wasm --release --target "$target"
out="$here/out"
rm -rf "$out"
wasm-bindgen --target web --no-typescript --out-dir "$out" --out-name mk \
    "$root/target/$target/release/meshkeep_wasm.wasm"
mv "$out/mk_bg.wasm" "$out/mk.wasm"
# The glue names the wasm file it loads by default; point it at mk.wasm.
sed -i 's/mk_bg\.wasm/mk.wasm/g' "$out/mk.js"

js=$(gzip -9 -c "$out/mk.js" | wc -c)
wasm=$(gzip -9 -c "$out/mk.wasm" | wc -c)
total=$((js + wasm))
echo "gzipped: mk.js $js B, mk.wasm $wasm B, total $total B"

if [ "${1:-}" = check ]; then
    limit="${2:?limit in bytes}"
    if [ "$total" -gt "$limit" ]; then
        echo "over budget: $total B gzipped, limit $limit B" >&2
        exit 1
    fi
fi
