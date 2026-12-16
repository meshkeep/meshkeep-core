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

pass_probe() { # pass_probe <name>: edit applied; the check must still pass
    relock "$1"
    if out=$("$tmp/$1/conformance/rfc6330/check-boundary.sh" 2>&1); then
        echo "ok probe $1 (passes)"
    else
        echo "PROBE FAIL $1: check failed but should pass:"; echo "$out"; fail=1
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

# 4. Same, as a renamed dev-dependency.
fresh dev-dep
sed -i 's/^\[dev-dependencies\]$/[dev-dependencies]\nfec = { package = "\\u0072aptorq", version = "=2.0.2" }/' "$tmp/dev-dep/crates/meshkeep-companion/Cargo.toml"
probe dev-dep "meshkeep-companion declares raptorq"

# 5. The suite crate pulls raptorq in under a rename.
fresh suite-rename
sed -i 's/^\[dependencies\]$/[dependencies]\nfec = { package = "raptorq", version = "=2.0.2" }/' "$tmp/suite-rename/conformance/rfc6330/Cargo.toml"
probe suite-rename "meshkeep-rfc6330-conformance"

# 6. meshkeep-core loosens the pin.
fresh loose-pin
sed -i 's/^raptorq = { version = "=2.0.2"/raptorq = { version = "2"/' "$tmp/loose-pin/$CORE"
probe loose-pin "want =2.0.2"

# 7. A real crate reference in source outside fec.
fresh use-raptorq
printf '\nuse raptorq::Encoder as _;\n' >>"$tmp/use-raptorq/crates/meshkeep-host/src/lib.rs"
probe use-raptorq "names raptorq outside"

# 7b. A use split across lines, with an alias.
fresh split-use
printf '\nuse\n    raptorq\n    as rqx;\n' >>"$tmp/split-use/crates/meshkeep-host/src/lib.rs"
probe split-use "names raptorq outside"

# 8. An identifier that merely contains the word must not trip the check.
fresh ident-raptorq
printf '\n#[allow(dead_code)]\nfn without_raptorq_ok() {}\n' >>"$tmp/ident-raptorq/crates/meshkeep-host/src/lib.rs"
pass_probe ident-raptorq

# 9. Source replacement: the registry crate swapped for a vendored copy.
fresh vendored-source
(cd "$tmp/vendored-source" && cargo vendor --offline --versioned-dirs vendor >cfg.txt 2>/dev/null &&
    mkdir .cargo && cp cfg.txt .cargo/config.toml)
probe vendored-source "registry cache"

# 10. A vendored copy under another name, as a path dependency.
fresh renamed-copy
src=$(ls -d "$HOME"/.cargo/registry/src/*/raptorq-2.0.2 | head -n 1)
mkdir "$tmp/renamed-copy/third_party"
cp -r "$src" "$tmp/renamed-copy/third_party/fecq"
sed -i 's/^name = "raptorq"/name = "fecq"/' "$tmp/renamed-copy/third_party/fecq/Cargo.toml"
sed -i 's/^\[dependencies\]$/[dependencies]\nfecq = { path = "..\/..\/third_party\/fecq" }/' "$tmp/renamed-copy/$HOST"
probe renamed-copy "local package outside crates/"

[ "$fail" = 0 ] && echo "ok: all boundary probes"
exit "$fail"
