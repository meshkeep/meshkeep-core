#!/bin/sh
# Fail on real time or real waits in test code: any file under a tests/ directory, any tests.rs
# or tests/ module, and any #[cfg(test)] module (from its attribute to the end of the file).
set -eu
cd "$(dirname "$0")/.."
pat='std::thread::sleep|thread::sleep|tokio::time::sleep|Instant::now|SystemTime::now'
fail=0
files=$(git ls-files '*.rs')
for f in $files; do
  case "$f" in
    */tests/*|*/tests.rs) hits=$(grep -nE "$pat" "$f" || true) ;;
    *) hits=$(awk -v pat="$pat" '/#\[cfg\(test\)\]/ {t=1} t && $0 ~ pat {print FNR": "$0}' "$f") ;;
  esac
  if [ -n "$hits" ]; then
    printf '%s\n' "$hits" | sed "s|^|$f:|"
    fail=1
  fi
done
[ "$fail" = 0 ] || { echo "real time or sleeps in test code; use the injected clock" >&2; exit 1; }
