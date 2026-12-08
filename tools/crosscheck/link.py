#!/usr/bin/env python3
"""Independent expected values for link packets (wire format section 5).

AES-CTR comes from the cryptography package. HKDF, HMAC and SHA-256 are
written out here with hmac and hashlib, not taken from the Rust code. The
values are asserted here and repeated in src/link/mod.rs, so a drift on
either side fails.
"""

import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = b"meshkeep"
MAGIC = 0x6B
VERSION = 1
MAC_LEN = 8

# The values the Rust tests assert.
EXPECTED_ANNOUNCE_COUNTER_BLOCK = "01020304341207000000110000000000"
EXPECTED_STATUS_COUNTER_BLOCK = "01020304341207000000130000000000"
EXPECTED_REPLAY_COUNTER_BLOCK = "01020304341207000000150500000000"
EXPECTED_ANNOUNCE_BODY = "0d0c0b0a0300020004030201efbeadde42a1a2b1b2020102030405060708"
EXPECTED_ANNOUNCE_PACKET = (
    "6b1101020304341207000000507c2679bc2f6a6914c198fd88df2a8bef89d4519f4efd89438151f15292f57b6954b735019b"
)
EXPECTED_STATUS_PACKET = "6b130102030434120700000063571ff84dfd9098f01b342189a0a255"
EXPECTED_LIST_PACKET = (
    "6b14010203043412070000002d6cba1b5e78167fe40fe2679308bfc9f304059bf2919be20cdb"
)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def link_keys(secret: bytes, depot: bytes) -> tuple:
    assert len(depot) == 4
    prk = hmac.new(SALT, secret, hashlib.sha256).digest()
    return (
        hkdf_expand(prk, b"meshkeep link enc" + depot, 16),
        hkdf_expand(prk, b"meshkeep link mac" + depot, 32),
    )


def counter_block(depot: bytes, epoch: int, n: int, kind: int, index: int) -> bytes:
    """Depot ID, store epoch, N, the version and kind byte, the index, and a
    big-endian block counter from 0."""
    return (
        depot
        + epoch.to_bytes(2, "little")
        + n.to_bytes(4, "little")
        + bytes([(VERSION << 4) | kind, index])
        + bytes(4)
    )


def seal(
    secret: bytes,
    depot: bytes,
    epoch: int,
    kind: int,
    n: int,
    index: int,
    body: bytes,
    with_mac: bool = True,
) -> tuple:
    enc, mac_key = link_keys(secret, depot)
    block = counter_block(depot, epoch, n, kind, index)
    cipher = Cipher(algorithms.AES(enc), modes.CTR(block)).encryptor()
    ciphertext = cipher.update(body) + cipher.finalize()
    packet = (
        bytes([MAGIC, (VERSION << 4) | kind])
        + depot
        + epoch.to_bytes(2, "little")
        + n.to_bytes(4, "little")
        + ciphertext
    )
    if with_mac:
        packet += hmac.new(mac_key, packet, hashlib.sha256).digest()[:MAC_LEN]
    return block, packet


def announce_body(path_len: int, path: bytes, prefixes: list) -> bytes:
    """Depot time (4), oldest age (2), held (2), newest index (4),
    fingerprint (4), the via path, then the prefix count and prefixes."""
    return (
        (0x0A0B0C0D).to_bytes(4, "little")
        + (3).to_bytes(2, "little")
        + (2).to_bytes(2, "little")
        + (0x01020304).to_bytes(4, "little")
        + (0xDEADBEEF).to_bytes(4, "little")
        + bytes([path_len])
        + path
        + bytes([len(prefixes)])
        + b"".join(prefixes)
    )


def check(name: str, got, expected) -> None:
    """Exits non-zero on a mismatch, whatever Python's assert mode is."""
    if got != expected:
        print(f"{name}: got {got}, expected {expected}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    secret = bytes(range(16))
    depot = bytes.fromhex("01020304")
    epoch = 0x1234

    announce = announce_body(
        0x42,
        bytes.fromhex("a1a2b1b2"),
        [bytes.fromhex("01020304"), bytes.fromhex("05060708")],
    )
    announce_block, announce_packet = seal(secret, depot, epoch, 1, 7, 0, announce)

    status_body = (
        (0x0A0B0C0D).to_bytes(4, "little")
        + bytes([0, 8])
        + (0x00FF).to_bytes(2, "little")
    )
    _, status_packet = seal(secret, depot, epoch, 3, 7, 0, status_body)

    list_body = (
        bytes([1])
        + (0x20).to_bytes(4, "little")
        + bytes([3])
        + bytes.fromhex("aaaabbbbccccddddeeeeffff")
    )
    _, list_packet = seal(secret, depot, epoch, 4, 7, 0, list_body)

    replay_block, replay_packet = seal(
        secret, depot, epoch, 5, 7, 5, bytes(3) + bytes(range(3, 147)), with_mac=False
    )

    # Pin the values the Rust tests assert.
    check("announce_counter_block", announce_block.hex(), EXPECTED_ANNOUNCE_COUNTER_BLOCK)
    check(
        "status_counter_block",
        counter_block(depot, epoch, 7, 3, 0).hex(),
        EXPECTED_STATUS_COUNTER_BLOCK,
    )
    check("replay_counter_block", replay_block.hex(), EXPECTED_REPLAY_COUNTER_BLOCK)
    check("announce_body", announce.hex(), EXPECTED_ANNOUNCE_BODY)
    check("announce_packet", announce_packet.hex(), EXPECTED_ANNOUNCE_PACKET)
    check("status_packet", status_packet.hex(), EXPECTED_STATUS_PACKET)
    check("list_packet", list_packet.hex(), EXPECTED_LIST_PACKET)

    # Sizes on air from the wire format: announce 38 + P + 4n, status 28,
    # list 26 + 4n, replay 12 + the stored payload.
    check("announce_size", len(announce_packet), 38 + 4 + 2 * 4)
    check("status_size", len(status_packet), 28)
    check("list_size", len(list_packet), 26 + 4 * 3)
    check("replay_size", len(replay_packet), 12 + 147)

    print(f"announce_counter_block = {announce_block.hex()}")
    print(f"announce_body = {announce.hex()}")
    print(f"announce_packet = {announce_packet.hex()}")
    print(f"status_packet = {status_packet.hex()}")
    print(f"list_packet = {list_packet.hex()}")
    print(f"replay_counter_block = {replay_block.hex()}")
    print("ok")
