#!/bin/sh
# Fail on real time or real waits in test code: any file under a tests/ directory, any tests.rs
# or tests/ module, and any #[cfg(test)] module (from its attribute to the end of the file).
# Catches imported forms too (`use tokio::time::{sleep, Duration}; sleep(..)`).
# `check-test-clocks.sh --self-test` checks the pattern against known cases.
set -eu
pat='thread::sleep|time::sleep|Instant::now|SystemTime::now|(^|[^_[:alnum:]])sleep(_until)?[[:space:]]*[(]'

if [ "${1:-}" = "--self-test" ]; then
  bad='std::thread::sleep(d);
tokio::time::sleep(d).await;
use tokio::time::{sleep, Duration}; sleep(d).await;
sleep (d);
tokio::time::sleep_until(t).await;
sleep_until(t).await;
let t = Instant::now();
let t = std::time::SystemTime::now();'
  good='clock.sleep_ms(5).await;
fn sleep_ms(&self, ms: u64) {}
let asleep = 1;
// no waits here'
  [ "$(printf '%s\n' "$bad" | grep -cE "$pat")" = 8 ] || { echo "self-test: a bad case is missed" >&2; exit 1; }
  ! printf '%s\n' "$good" | grep -qE "$pat" || { echo "self-test: a good case is flagged" >&2; exit 1; }
  echo "self-test ok"
  exit 0
fi

cd "$(dirname "$0")/.."
fail=0
for f in $(git ls-files '*.rs'); do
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
