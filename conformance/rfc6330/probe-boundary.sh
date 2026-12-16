#!/usr/bin/env bash
# Probes for check-boundary.sh (ADR 0028): the current tree must pass, and each
# known bypass, applied in a temporary copy, must make the check fail with the
# expected message. Add a probe whenever a new hole is found. Run from anywhere.
# This script may not be weakened, skipped or deleted without a new ADR in
# meshkeep-spec.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

fresh() { # fresh <name>: new copy of the tree in $tmp/<name>
    mkdir "$tmp/$1"
    rsync -a --exclude target --exclude .git "$root/" "$tmp/$1/"
}
relock() { # refresh lockfiles after a probe edit, so the failure is the graph check's own
    for d in . conformance/rfc6330; do
        (cd "$tmp/$1/$d" && { cargo metadata --offline --format-version 1 || cargo metadata --format-version 1; } >/dev/null 2>&1) || true
    done
}
probe() { # probe <name> <expected text>: edit already applied in $tmp/<name>
    relock "$1"
    if out=$("$tmp/$1/conformance/rfc6330/check-boundary.sh" 2>&1); then
        echo "PROBE FAIL $1: check passed but should have failed"; fail=1
    elif ! grep -qF -- "$2" <<<"$out"; then
        echo "PROBE FAIL $1: check failed without '$2':"; echo "$out"; fail=1
    else
        echo "ok probe $1"
    fi
}

# Baseline: the real tree passes.
if "$root/conformance/rfc6330/check-boundary.sh" >/dev/null; then
    echo "ok baseline"
else
    echo "PROBE FAIL baseline: check fails on the current tree"; fail=1
fi

HOST=crates/meshkeep-host/Cargo.toml
CORE=crates/meshkeep-core/Cargo.toml

# 1. TOML-escaped key in a member manifest.
fresh quoted-key
sed -i 's/^\[dependencies\]$/[dependencies]\n"\\u0072aptorq" = "=2.0.2"/' "$tmp/quoted-key/$HOST"
probe quoted-key "meshkeep-host"

# 2. package = "raptorq" under another key.
fresh package-rename
sed -i 's/^\[dependencies\]$/[dependencies]\nfec = { package = "\\u0072aptorq", version = "=2.0.2" }/' "$tmp/package-rename/$HOST"
probe package-rename "meshkeep-host"

# 3. Rename through the root [workspace.dependencies], inherited by a member.
fresh workspace-deps
printf '\n[workspace.dependencies]\nfec = { package = "raptorq", version = "=2.0.2" }\n' >>"$tmp/workspace-deps/Cargo.toml"
sed -i 's/^\[dependencies\]$/[dependencies]\nfec.workspace = true/' "$tmp/workspace-deps/$HOST"
probe workspace-deps "meshkeep-host"

# 4. Same, as a dev-dependency.
fresh dev-dep
printf '\n[dev-dependencies]\nraptorq = "=2.0.2"\n' >>"$tmp/dev-dep/crates/meshkeep-companion/Cargo.toml"
probe dev-dep "meshkeep-companion"

# 5. The suite crate pulls raptorq in under a rename.
fresh suite-rename
sed -i 's/^\[dependencies\]$/[dependencies]\nfec = { package = "raptorq", version = "=2.0.2" }/' "$tmp/suite-rename/conformance/rfc6330/Cargo.toml"
probe suite-rename "meshkeep-rfc6330-conformance"

# 6. meshkeep-core loosens the pin.
fresh loose-pin
sed -i 's/^raptorq = { version = "=2.0.2"/raptorq = { version = "2"/' "$tmp/loose-pin/$CORE"
probe loose-pin "want =2.0.2"

[ "$fail" = 0 ] && echo "ok: all boundary probes"
exit "$fail"
