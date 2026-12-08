#!/usr/bin/env python3
"""Independent expected values for the GRP_DATA envelope (wire format section 2).

AES-128-ECB comes from the cryptography package. HKDF, HMAC and SHA-256 come
from hmac and hashlib. Nothing here is taken from the Rust code. The expected
packets are pinned below and asserted here, so a drift on either side fails
CI. Run it to print the values the Rust tests in src/channel.rs compare
against.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = b"meshkeep"
DATA_TYPE = 0xFF6B
SECRET = bytes(range(16))

# The records the Rust test seals. bytes(range(n)) keeps them easy to rebuild.
CASES = {
    "record_24": bytes(range(24)),
    "record_125": bytes(range(125)),
}

# The packets the Rust tests assert, and their lengths: 3 + 16m + 16.
EXPECTED = {
    "record_24": (
        "bee2ffe2aa626be9591301221207bdf4aa513c90944f225ae5a0844ddea2bc07"
        "6f475e1f10b4eefd44b87e832bffb2183d1840"
    ),
    "record_125": (
        "be9487961c9240454516271ca7c917e16b175838886a286181604cb310d0"
        "325cf2260856fb3b42f34c4c0c3625099cbe14d2204a104881aea27f2523"
        "284d9e041b8e3e059506d5ec1a8daef904430deddeb009217a437a4e0f7d"
        "c2de7e995e3366cac62406fcddf9bec0b5e6f09465b7364265942ecd5aa2"
        "1b45da5070f088d810d92c2d854fb8874692e0ea9c63cbd0cf234e"
    ),
}
EXPECTED_LENGTH = {"record_24": 51, "record_125": 147}

# Packet identity of record_24 (wire format section 4): the MeshCore packet
# hash of the payload as sent, the content hash of its canonical form (MAC
# field zeroed), and the MeshCore hash of a copy whose MAC bytes are ff ff,
# which has the same content hash.
EXPECTED_PACKET_HASH_24 = "61bd187dddc35c0b"
EXPECTED_CONTENT_HASH_24 = "983fff48305eb807"
EXPECTED_VARIANT_HASH_24 = "284def76ef8b35b1"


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
        "channel_hash": hashlib.sha256(secret).digest()[0],
        "depot": hkdf_expand(prk, b"meshkeep depot", 32),
    }


def packet_hash(payload: bytes) -> bytes:
    """MeshCore's packet hash of a GRP_DATA payload: SHA-256(0x06 || payload)."""
    return hashlib.sha256(bytes([0x06]) + payload).digest()[:8]


def canonical(payload: bytes) -> bytes:
    """The payload with its 2-byte MAC field zeroed."""
    return payload[:1] + bytes(2) + payload[3:]


def aes_ecb(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def seal(secret: bytes, record: bytes) -> bytes:
    """channel_hash || MAC || C || T, exactly as meshkeep-core builds it."""
    keys = derive(secret)
    blocks = max(1, (3 + len(record) + 15) // 16)
    p0 = DATA_TYPE.to_bytes(2, "little") + bytes([len(record)]) + record
    p0 += bytes(blocks * 16 - len(p0))
    c = aes_ecb(secret, p0)
    trailer = hmac.new(
        keys["depot"], bytes([keys["channel_hash"]]) + c, hashlib.sha256
    ).digest()[:16]
    mac = hmac.new(secret + bytes(16), c + trailer, hashlib.sha256).digest()[:2]
    return bytes([keys["channel_hash"]]) + mac + c + trailer


if __name__ == "__main__":
    # The key derivation is the same as tools/crosscheck/keys.py.
    keys = derive(SECRET)
    assert keys["channel_hash"] == 0xBE
    assert keys["depot"].hex() == (
        "8ff38b6c5dc91944724513b94eb7d2004262b774df5da0e14922a6e028e634d7"
    )

    for name, record in CASES.items():
        payload = seal(SECRET, record)
        assert payload.hex() == EXPECTED[name], name
        assert len(payload) == EXPECTED_LENGTH[name], name
        print(f"{name} = {payload.hex()}")

    p24 = seal(SECRET, CASES["record_24"])
    variant = p24[:1] + bytes([0xFF, 0xFF]) + p24[3:]
    content = packet_hash(canonical(p24))
    assert packet_hash(p24).hex() == EXPECTED_PACKET_HASH_24
    assert content.hex() == EXPECTED_CONTENT_HASH_24
    assert packet_hash(variant).hex() == EXPECTED_VARIANT_HASH_24
    assert packet_hash(canonical(variant)) == content
    assert content != packet_hash(p24)
    print(f"record_24_packet_hash = {packet_hash(p24).hex()}")
    print(f"record_24_content_hash = {content.hex()}")
    print(f"record_24_variant_hash = {packet_hash(variant).hex()}")
    print("ok")
