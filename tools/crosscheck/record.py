#!/usr/bin/env python3
"""Independent expected values for inner records (wire format section 3).

AES-CTR comes from the cryptography package. HKDF, HMAC and SHA-256 are
written out here with hmac and hashlib, not taken from the Rust code. The
values are asserted here and repeated in src/record.rs, so a drift on either
side fails.
"""

import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = b"meshkeep"
HEADER_LEN = 16
TAG_LEN = 8

# The values the Rust tests assert.
EXPECTED_TEXT_COUNTER_BLOCK = "11223344341207000000110000000000"
EXPECTED_TEXT_RECORD = (
    "11001122334434120700000000f153655ec0c5b8d94426ee37b43fc109ad71cb103db5747353c9644662cfb265"
)
EXPECTED_INVITE_COUNTER_BLOCK = "a1b2c3d4cdab08000000130000000000"
EXPECTED_INVITE_RECORD = (
    "1300a1b2c3d4cdab0800000000f1536558c1674c090256fc0e4e181d71c28d49bcfa691d6d7b6e"
)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def derive(secret: bytes) -> dict:
    prk = hkdf_extract(SALT, secret)
    return {
        "enc": hkdf_expand(prk, b"meshkeep v1 enc", 16),
        "mac": hkdf_expand(prk, b"meshkeep v1 mac", 32),
    }


def header(
    version: int,
    kind: int,
    attempt: int,
    prefix: bytes,
    epoch: int,
    sequence: int,
    timestamp: int,
) -> bytes:
    assert len(prefix) == 4
    return (
        bytes([(version << 4) | kind, attempt])
        + prefix
        + epoch.to_bytes(2, "little")
        + sequence.to_bytes(4, "little")
        + timestamp.to_bytes(4, "little")
    )


def counter_block(
    prefix: bytes, epoch: int, sequence: int, version: int, kind: int, sub: int
) -> bytes:
    """Bytes 0-3 prefix, 4-5 epoch, 6-9 sequence, 10 version and kind,
    11 sub, 12-15 block counter big-endian from 0."""
    return (
        prefix
        + epoch.to_bytes(2, "little")
        + sequence.to_bytes(4, "little")
        + bytes([(version << 4) | kind, sub])
        + bytes(4)
    )


def encrypt_body(key: bytes, block: bytes, plaintext: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CTR(block)).encryptor()
    return cipher.update(plaintext) + cipher.finalize()


def tag(key: bytes, hdr: bytes, ciphertext: bytes) -> bytes:
    """HMAC-SHA256 over the record without its tag, attempt byte set to 0."""
    covered = hdr[0:1] + b"\x00" + hdr[2:] + ciphertext
    return hmac.new(key, covered, hashlib.sha256).digest()[:TAG_LEN]


def record(
    secret: bytes,
    kind: int,
    prefix: bytes,
    epoch: int,
    sequence: int,
    timestamp: int,
    plaintext: bytes,
) -> tuple:
    k = derive(secret)
    hdr = header(1, kind, 0, prefix, epoch, sequence, timestamp)
    block = counter_block(prefix, epoch, sequence, 1, kind, 0)
    ciphertext = encrypt_body(k["enc"], block, plaintext)
    return block, hdr + ciphertext + tag(k["mac"], hdr, ciphertext)


def invite_body(version: int, valid_until: int, depots: list) -> bytes:
    return (
        version.to_bytes(2, "little")
        + valid_until.to_bytes(4, "little")
        + bytes([len(depots)])
        + b"".join(depots)
    )


def check(name: str, got: str, expected: str) -> None:
    """Exits non-zero on a mismatch, whatever Python's assert mode is."""
    if got != expected:
        print(f"{name}: got {got}, expected {expected}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    secret = bytes(range(16))

    text_block, text_record = record(
        secret,
        kind=1,
        prefix=bytes.fromhex("11223344"),
        epoch=0x1234,
        sequence=7,
        timestamp=1_700_000_000,
        plaintext=b"Meshkeep test message",
    )

    body = invite_body(4, 1_800_086_400, [bytes.fromhex("01020304"), bytes.fromhex("05060708")])
    invite_block, invite_record = record(
        secret,
        kind=3,
        prefix=bytes.fromhex("a1b2c3d4"),
        epoch=0xABCD,
        sequence=8,
        timestamp=1_700_000_000,
        plaintext=body,
    )

    # Pin the values the Rust tests assert.
    check("text_counter_block", text_block.hex(), EXPECTED_TEXT_COUNTER_BLOCK)
    check("text_record", text_record.hex(), EXPECTED_TEXT_RECORD)
    check("invite_counter_block", invite_block.hex(), EXPECTED_INVITE_COUNTER_BLOCK)
    check("invite_record", invite_record.hex(), EXPECTED_INVITE_RECORD)

    print(f"text_counter_block = {text_block.hex()}")
    print(f"text_record = {text_record.hex()}")
    print(f"invite_counter_block = {invite_block.hex()}")
    print(f"invite_record = {invite_record.hex()}")
    print("ok")