#!/bin/sh
# Put RFC 6330 at $1, verified against a pinned SHA-256. Downloads only when the file is missing
# or does not match, so a warm CI cache needs no network. A mismatch after download is an error.
set -eu
dest=${1:?usage: fetch-rfc6330.sh <path>}
sha=87f6da89cc325987cb2910d1c124f74eaeac5c86a83f962cf347c0cc66321ace
ok() { [ -f "$dest" ] && [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ]; }
if ! ok; then
  curl -sSfL --retry 3 -o "$dest" https://www.rfc-editor.org/rfc/rfc6330.txt
  ok || { echo "rfc6330.txt does not match the pinned SHA-256" >&2; exit 1; }
fi
