#!/usr/bin/env python3
"""Independent expected values for the GRP_DATA envelope (wire format section 2).

AES-128-ECB comes from the cryptography package. HKDF, HMAC and SHA-256 come
from hmac and hashlib. Nothing here is taken from the Rust code. Run it to
print the packet the Rust test in src/channel.rs compares against.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT = b"meshkeep"
DATA_TYPE = 0xFF6B
SECRET = bytes(range(16))
DEPOT_ID = bytes([0x01, 0x02, 0x03, 0x04])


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


# The records the Rust test seals. bytes(range(n)) keeps them easy to rebuild.
CASES = {
    "record_24": bytes(range(24)),
    "record_125": bytes(range(125)),
}


if __name__ == "__main__":
    # The key derivation is the same as tools/crosscheck/keys.py.
    keys = derive(SECRET)
    assert keys["channel_hash"] == 0xBE
    assert keys["depot"].hex() == (
        "8ff38b6c5dc91944724513b94eb7d2004262b774df5da0e14922a6e028e634d7"
    )

    for name, record in CASES.items():
        payload = seal(SECRET, record)
        print(f"{name} = {payload.hex()}")
    print("ok")
