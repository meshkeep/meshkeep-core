#!/usr/bin/env bash
# Use a disposable checkout of packet-net/dapps at the revision in README.md.
set -eu -o pipefail
cd "$(dirname "$0")/../.."
dapps=$(realpath "${1:?Pass a disposable dapps checkout}")
tests="$dapps/src/dapps/dapps.core.tests"
file="$tests/Integration/DisconnectedTests.cs"
if [ -e "$file" ]; then
  echo "Refusing to overwrite $file" >&2
  exit 1
fi
MESHKEEP_TEST=$(cargo test --locked --release -p meshkeep-host --test e2e --no-run --message-format=json |
  python3 -c 'import json,sys
exe, = [d["executable"] for d in map(json.loads,sys.stdin) if d.get("executable") and d["target"]["name"]=="e2e"]
print(exe)')
export MESHKEEP_TEST
cp spikes/disconnected/DisconnectedTests.cs "$file"
trap 'rm -f -- "$file"' EXIT
cd "$dapps"
dotnet build "$tests/dapps.core.tests.csproj"
"$tests/bin/Debug/net10.0/dapps.core.tests" --filter-class dapps.core.tests.Integration.DisconnectedTests --show-live-output on
