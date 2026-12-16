#!/usr/bin/env python3
"""Dependency-graph half of the ADR 0028 boundary check.

Reads `cargo metadata` JSON on stdin (all features, all targets, dev/build
dependencies included) and fails unless:
  - meshkeep-core is the only package with an edge to raptorq, however the
    dependency is spelled (rename, package key, [workspace.dependencies]);
  - every package named raptorq is the crates.io release at the pinned version;
  - meshkeep-core declares raptorq as exactly that pinned version.
Prints one FAIL line per problem. Exit status 1 if any.
"""
import json
import sys

PINNED = "2.0.2"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
OWNER = "meshkeep-core"

meta = json.load(sys.stdin)
label = sys.argv[1] if len(sys.argv) > 1 else "workspace"
repo = sys.argv[2].rstrip("/") if len(sys.argv) > 2 else None
registry = (sys.argv[3].rstrip("/") + "/registry/src/") if len(sys.argv) > 3 else "/registry/src/"
pk = {p["id"]: p for p in meta["packages"]}
problems = []

# Every package must be a registry package whose sources sit in the cargo
# registry cache (so source replacement and vendor directories cannot appear),
# or one of this repo's own: crates/ and the suite crate. Cargo makes any path
# dependency under the workspace root a member, so membership proves nothing:
# a vendored copy under another name is caught by its location.
for i, p in sorted(pk.items()):
    mp = p["manifest_path"]
    if p["source"] is None:
        own = repo is not None and (mp.startswith(repo + "/crates/") or mp == repo + "/conformance/rfc6330/Cargo.toml")
        if not own:
            problems.append(f"{label}: {p['name']} is a local package outside crates/ ({mp})")
    elif p["source"] != CRATES_IO or (registry not in mp if registry.startswith("/registry") else not mp.startswith(registry)):
        problems.append(f"{label}: {p['name']} {p['version']} is not from the crates.io registry cache ({p['source']}, {mp})")

rq_ids = {i for i, p in pk.items() if p["name"] == "raptorq"}
for i in sorted(rq_ids):
    p = pk[i]
    if p["source"] != CRATES_IO or p["version"] != PINNED:
        problems.append(f"{label}: raptorq {p['version']} from {p['source'] or 'a local path'}, want {PINNED} from crates.io")

resolve = meta.get("resolve") or {}
for node in resolve.get("nodes", []):
    name = pk[node["id"]]["name"]
    if any(d["pkg"] in rq_ids for d in node.get("deps", [])) and name != OWNER:
        problems.append(f"{label}: {name} depends on raptorq; only {OWNER} may")

# Declared edges too, so a dependency that is not (yet) resolved still fails.
for p in pk.values():
    for d in p["dependencies"]:
        if d["name"] != "raptorq":
            continue
        if p["name"] != OWNER:
            problems.append(f"{label}: {p['name']} declares raptorq (as {d.get('rename') or 'raptorq'}); only {OWNER} may")
        elif d["req"] != f"={PINNED}" or d.get("source") != CRATES_IO or d.get("path"):
            problems.append(f"{label}: {OWNER} declares raptorq {d['req']} from {d.get('source')}, want ={PINNED} from crates.io")

if not rq_ids and any(p["name"] == OWNER for p in pk.values()):
    problems.append(f"{label}: raptorq is not in the dependency graph at all")

for line in sorted(set(problems)):
    print("FAIL " + line)
sys.exit(1 if problems else 0)
