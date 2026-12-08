#!/usr/bin/env python3
"""Independent expected values for requests and replays (wire format section 5,
"Request (link kind 2)" and "Replay (link kind 5)").

AES-CTR comes from the cryptography package. HKDF, HMAC and SHA-256 are
written out here with hmac and hashlib, not taken from the Rust code. The
values are asserted here and repeated in src/link/request.rs and
src/link/replay.rs, so a drift on either side fails.
"""

import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = b"meshkeep"
MAGIC = 0x6B
VERSION = 1
MAC_LEN = 8

# Request ops.
LIST = 1
GET = 2
CHECK = 3
NEED = 4
PUSH = 5

# The values the Rust tests assert.
EXPECTED_BODY = {
    "list": "0d0c0b0a40012000000020",
    "get": "0403020142a1a2b1b202020102030405060708",
    "check": "4433221142a1a2b1b2030200112233445566778899aabbccddeeff",
    "need": "8877665541a1a2040201030b000000",
    "push": "ccbbaa9943a1a2b1b2c1c2053000000002",
}
EXPECTED_PACKET = {
    "list": "6b12010203043412deadbeef54a57ee4a15976d1e466881e30ea109f3cffdd",
    "get": "6b12010203043412deadbeef5daa77efa3f9f4605664aab03c57154c876bafa3f39f30561e1cd7",
    "check": "6b12010203043412deadbeef1d9a57ffa3f9f4605665aab12f76220dd40ad0804944972a2bc13527c5861cfcf7004e",
    "need": "6b12010203043412deadbeefd1de13bba0f9f4d5e667abba3e5411e200b0b8fd79e324",
    "push": "6b12010203043412deadbeef9512df77a2f9f46056a76ab40e54114983834f34b45cfebdcf",
}
EXPECTED_SIZE = {"list": 31, "get": 39, "check": 47, "need": 35, "push": 37}
EXPECTED_REPLAY = (
    "6b15010203043412deadbeefa6ce6499501456b013f1ac96a96a4b345f0df91b89e8afa2f00f80a7a8d3a0be1a568839455cde3335d70f28f04e141343cdb5c606e77aa8e8bcc7ec05378e8bb8ed11122e12184c0381e97d1518385a81aaca401f2a008e0c152112adf21b30a91cd9c2c394cb096639d3b14f354e47ffe78415ad72fe91d83931433b392db775e17dc7827b4dc3af37c095e1bb5987b46275"
)
EXPECTED_REPLAY_PREFIX = "a46569b5"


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


def counter_block(depot: bytes, epoch: int, n: bytes, kind: int, index: int) -> bytes:
    """Depot ID, store epoch, N, the version and kind byte, the index, and a
    big-endian block counter from 0."""
    assert len(n) == 4
    return (
        depot
        + epoch.to_bytes(2, "little")
        + n
        + bytes([(VERSION << 4) | kind, index])
        + bytes(4)
    )


def seal(
    secret: bytes,
    depot: bytes,
    epoch: int,
    kind: int,
    n: bytes,
    index: int,
    body: bytes,
    with_mac: bool = True,
) -> bytes:
    enc, mac_key = link_keys(secret, depot)
    block = counter_block(depot, epoch, n, kind, index)
    cipher = Cipher(algorithms.AES(enc), modes.CTR(block)).encryptor()
    ciphertext = cipher.update(body) + cipher.finalize()
    packet = (
        bytes([MAGIC, (VERSION << 4) | kind])
        + depot
        + epoch.to_bytes(2, "little")
        + n
        + ciphertext
    )
    if with_mac:
        packet += hmac.new(mac_key, packet, hashlib.sha256).digest()[:MAC_LEN]
    return packet


def request_body(depot_time: int, path_len: int, path: bytes, op: int, args: bytes) -> bytes:
    """Depot time, reply path_len, reply path, op and arguments."""
    return depot_time.to_bytes(4, "little") + bytes([path_len]) + path + bytes([op]) + args


def check(name: str, got, expected) -> None:
    """Exits non-zero on a mismatch, whatever Python's assert mode is."""
    if got != expected:
        print(f"{name}: got {got}, expected {expected}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    secret = bytes(range(16))
    depot = bytes.fromhex("01020304")
    epoch = 0x1234
    tag = bytes.fromhex("deadbeef")

    bodies = {
        "list": (
            0x0A0B0C0D,
            0x40,
            b"",
            LIST,
            (0x20).to_bytes(4, "little") + bytes([32]),
        ),
        "get": (
            0x01020304,
            0x42,
            bytes.fromhex("a1a2b1b2"),
            GET,
            bytes([2]) + bytes.fromhex("0102030405060708"),
        ),
        "check": (
            0x11223344,
            0x42,
            bytes.fromhex("a1a2b1b2"),
            CHECK,
            bytes([2])
            + bytes.fromhex("0011223344556677")
            + bytes.fromhex("8899aabbccddeeff"),
        ),
        "need": (
            0x55667788,
            0x41,
            bytes.fromhex("a1a2"),
            NEED,
            (0x0102).to_bytes(2, "little") + bytes([3]) + (0x0000000B).to_bytes(4, "little"),
        ),
        "push": (
            0x99AABBCC,
            0x43,
            bytes.fromhex("a1a2b1b2c1c2"),
            PUSH,
            (0x30).to_bytes(4, "little") + bytes([2]),
        ),
    }

    # Bodies and packets as the Rust tests assert them.
    for name, (depot_time, path_len, path, op, args) in bodies.items():
        body = request_body(depot_time, path_len, path, op, args)
        packet = seal(secret, depot, epoch, 2, tag, 0, body)
        check(f"{name}_body", body.hex(), EXPECTED_BODY[name])
        check(f"{name}_packet", packet.hex(), EXPECTED_PACKET[name])
        check(f"{name}_size", len(packet), EXPECTED_SIZE[name])

    # Sizes from the wire format: list 31 + R, get 27 + R + 4n,
    # check 27 + R + 8n, need 33 + R, push 31 + R.
    check("list_size_formula", EXPECTED_SIZE["list"], 31 + 0)
    check("get_size_formula", EXPECTED_SIZE["get"], 27 + 4 + 4 * 2)
    check("check_size_formula", EXPECTED_SIZE["check"], 27 + 4 + 8 * 2)
    check("need_size_formula", EXPECTED_SIZE["need"], 33 + 2)
    check("push_size_formula", EXPECTED_SIZE["push"], 31 + 6)

    # A `since` that is not a multiple of 16 is not a value a sender may
    # build; the Rust encoder refuses it. Here only the formulas are pinned.
    for name, (_, _, _, op, args) in bodies.items():
        if op in (LIST, PUSH):
            since = int.from_bytes(args[:4], "little")
            check(f"{name}_since_aligned", since % 16, 0)
        check(f"{name}_path_at_most_32", len(bodies[name][2]) <= 32, True)

    # Replay: stored payload in canonical form (MAC field zeroed), no MAC,
    # 12 + payload.
    payload = bytes([0, 0, 0]) + bytes(range(3, 147))
    replay = seal(secret, depot, epoch, 5, tag, 3, payload, with_mac=False)
    check("replay_packet", replay.hex(), EXPECTED_REPLAY)
    check("replay_size", len(replay), 12 + 147)
    check("replay_size_limit", len(replay), 159)

    # The hash rule: the content hash, SHA-256(0x06 || canonical form)[0..4],
    # is what a get names. The payload is already canonical.
    check("replay_canonical", payload[1:3], bytes(2))
    prefix = hashlib.sha256(bytes([0x06]) + payload).hexdigest()[:8]
    check("replay_prefix", prefix, EXPECTED_REPLAY_PREFIX)

    for name in EXPECTED_PACKET:
        print(f"{name}_body = {EXPECTED_BODY[name]}")
        print(f"{name}_packet = {EXPECTED_PACKET[name]}")
        print(f"{name}_size = {EXPECTED_SIZE[name]}")
    print(f"replay_packet = {EXPECTED_REPLAY}")
    print(f"replay_prefix = {EXPECTED_REPLAY_PREFIX}")
    print("ok")
