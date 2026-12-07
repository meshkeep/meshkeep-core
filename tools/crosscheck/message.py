#!/usr/bin/env python3
"""Independent expected values for attempts (wire format section 3, "Retries").

Builds the text record of tools/crosscheck/record.py, sets the attempt byte,
seals it with tools/crosscheck/envelope.py and hashes the payload as
SHA-256(0x06 || payload)[0..8]. The values are asserted here and repeated in
src/message.rs, so a drift on either side fails.
"""

import hashlib
import sys

import envelope
import record

SECRET = bytes(range(16))
GRP_DATA = 0x06

# The values the Rust tests assert: payload and packet hash per attempt.
EXPECTED = {
    0: ("be2a52a825952abc5abf6cd053817044af71bac8007652d88afcf699b2eba77e655576b7b012083afd1154b46650c3a0d9f9f172cd34f698b525189d33ed1f57821403", "1a11afa072d94c7b"),
    1: ("be47e3a772fa056a78b3c9a96b9d92b963ede7c8007652d88afcf699b2eba77e655576b7b012083afd1154b46650c3a0d9f9f1f5c978179906089d29e1674c75dc79e3", "2de31683f327ca48"),
    15: ("be99b77c0f8b685a1d819f77d5ebfe8e67f141c8007652d88afcf699b2eba77e655576b7b012083afd1154b46650c3a0d9f9f123fbb23d6008bf7270ff5954a58101d3", "64796f7c4d4ce66a"),
}
EXPECTED_TAG = "53c9644662cfb265"


def check(name: str, got: str, expected: str) -> None:
    """Exits non-zero on a mismatch, whatever Python's assert mode is."""
    if got != expected:
        print(f"{name}: got {got}, expected {expected}", file=sys.stderr)
        raise SystemExit(1)


def packet_hash(payload: bytes) -> bytes:
    return hashlib.sha256(bytes([GRP_DATA]) + payload).digest()[:8]


if __name__ == "__main__":
    _, base = record.record(
        SECRET,
        kind=1,
        prefix=bytes.fromhex("11223344"),
        epoch=0x1234,
        sequence=7,
        timestamp=1_700_000_000,
        plaintext=b"Meshkeep test message",
    )
    check("tag", base[-8:].hex(), EXPECTED_TAG)

    hashes = set()
    for attempt, (want_payload, want_hash) in EXPECTED.items():
        rec = base[:1] + bytes([attempt]) + base[2:]
        # Same tag and body ciphertext in every attempt.
        check(f"tag_{attempt}", rec[-8:].hex(), EXPECTED_TAG)
        check(f"body_{attempt}", rec[16:].hex(), base[16:].hex())
        payload = envelope.seal(SECRET, rec)
        h = packet_hash(payload)
        check(f"payload_{attempt}", payload.hex(), want_payload)
        check(f"hash_{attempt}", h.hex(), want_hash)
        hashes.add(h)
        print(f"attempt_{attempt}_payload = {payload.hex()}")
        print(f"attempt_{attempt}_hash = {h.hex()}")

    # A new attempt is a new packet hash.
    check("distinct_hashes", str(len(hashes)), str(len(EXPECTED)))
    print("ok")
