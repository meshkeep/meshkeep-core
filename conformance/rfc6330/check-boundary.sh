#!/usr/bin/env bash
# Static checks for ADR 0028: RaptorQ only through crates/meshkeep-core/src/fec,
# and only the published raptorq crate, unpatched. Run from anywhere.
# This check may not be weakened, skipped or deleted without a new ADR in
# meshkeep-spec.
set -euo pipefail
cd "$(dirname "$0")/../.."
fail=0
bad() { echo "FAIL $*"; fail=1; }

# 1. Under crates/, only the wrapper and its crate manifest may name raptorq
#    (lower case, as code and manifests spell it; prose "RaptorQ" is fine).
#    The one exception is the Cargo feature gate itself, `feature = "raptorq"`
#    in a cfg attribute, which names the build option and not the crate: those
#    occurrences are removed before the check, so any other mention (a path,
#    a use, an extern crate, a dependency) still fails.
while IFS= read -r f; do
    case "$f" in
        crates/meshkeep-core/src/fec/*|crates/meshkeep-core/Cargo.toml) continue ;;
    esac
    # Also allowed: another crate's Cargo.toml enabling meshkeep-core's own
    # raptorq feature, on the meshkeep-core dependency line only.
    if sed -E -e 's/feature[[:space:]]*=[[:space:]]*"raptorq"//g' \
              -e '/^[[:space:]]*meshkeep-core[[:space:]]*=[[:space:]]*\{.*path[[:space:]]*=[[:space:]]*"\.\.\/meshkeep-core".*features[[:space:]]*=/ { /package[[:space:]]*=/ ! s/features[[:space:]]*=[[:space:]]*\[([^]]*)"raptorq"([^]]*)\]/features = [\1\2]/ }' "$f" | grep -Iq raptorq; then
        bad "$f names raptorq outside crates/meshkeep-core/src/fec/"
    fi
done < <(grep -rIl raptorq crates || true)

# 2. The suite tests only through the wrapper.
if grep -rIqE '^\s*raptorq\s*=' conformance/rfc6330/Cargo.toml ||
    grep -rIqE '\braptorq\b' conformance/rfc6330/src conformance/rfc6330/tests; then
    bad "conformance/rfc6330 uses raptorq directly; test through meshkeep_core::fec"
fi

# 3. No [patch] anywhere, so no crate can be swapped for a modified copy.
while IFS= read -r f; do
    bad "$f has a [patch] section"
done < <(grep -rIl --include=Cargo.toml --include=config --include=config.toml -E '^\s*\[patch' . 2>/dev/null | grep -v '/target/' || true)

# 4. The raptorq dependency is a plain crates.io version: no git, path or extra features.
while IFS= read -r line; do
    bad "raptorq dependency is not a plain crates.io version: $line"
done < <(grep -rIn --include=Cargo.toml -E '^\s*raptorq\s*=.*(git|path|branch|rev|tag|registry|[^-]features)\s*=' crates conformance || true)
if grep -rIn --include=Cargo.toml -E '^\s*\[.*dependencies\.raptorq\]' crates conformance >/dev/null; then
    bad "raptorq declared as a table; use the inline form so this check can read it"
fi

# 5. Every lockfile resolves raptorq from crates.io.
for lock in Cargo.lock conformance/rfc6330/Cargo.lock; do
    [ -f "$lock" ] || { bad "$lock missing"; continue; }
    src=$(awk '/^\[\[package\]\]/{n=""} /^name = /{n=$3} n=="\"raptorq\"" && /^source = /{print $3}' "$lock")
    if [ -z "$src" ]; then
        bad "$lock has no raptorq package"
    elif [ "$src" != '"registry+https://github.com/rust-lang/crates.io-index"' ]; then
        bad "$lock takes raptorq from $src"
    fi
done

# 6. Dependency graph, from cargo metadata (all features, all targets, dev and
#    build deps): only meshkeep-core may depend on raptorq, however the key is
#    spelled or inherited, and it must be the pinned crates.io release. This
#    catches renames, `package = "raptorq"`, TOML-escaped keys and
#    [workspace.dependencies] that the text checks above cannot see.
for dir in . conformance/rfc6330; do
    if ! meta=$(cd "$dir" && cargo metadata --locked --offline --format-version 1 2>&1) &&
        ! meta=$(cd "$dir" && cargo metadata --locked --format-version 1 2>&1); then
        bad "cargo metadata failed in $dir: $(printf '%s' "$meta" | tail -n 1)"
        continue
    fi
    if ! out=$(printf '%s' "$meta" | python3 -I "$PWD/conformance/rfc6330/check-graph.py" "$dir"); then
        printf '%s\n' "$out"
        fail=1
    fi
done

if [ "$fail" = 0 ]; then echo "ok: RaptorQ boundary (ADR 0028)"; fi
exit "$fail"
