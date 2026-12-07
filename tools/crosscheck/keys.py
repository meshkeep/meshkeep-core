#!/usr/bin/env python3
"""Independent expected values for meshkeep-core key derivation (stdlib only).

HKDF (RFC 5869) is written out here with hmac and hashlib, not taken from the
Rust code. Run it to print the values the Rust tests in src/keys.rs compare
against.
"""

import hashlib
import hmac

SALT = b"meshkeep"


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


def rfc5869_case1() -> None:
    ikm = bytes([0x0B] * 22)
    salt = bytes(range(0x00, 0x0D))
    info = bytes(range(0xF0, 0xFA))
    prk = hkdf_extract(salt, ikm)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = hkdf_expand(prk, info, 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def derive(secret: bytes, depot: bytes) -> dict:
    prk = hkdf_extract(SALT, secret)
    return {
        "channel_hash": hashlib.sha256(secret).digest()[0],
        "prk": prk,
        "secret": secret,
        "enc": hkdf_expand(prk, b"meshkeep v1 enc", 16),
        "mac": hkdf_expand(prk, b"meshkeep v1 mac", 32),
        "depot": hkdf_expand(prk, b"meshkeep depot", 32),
        "link_enc": hkdf_expand(prk, b"meshkeep link enc" + depot, 16),
        "link_mac": hkdf_expand(prk, b"meshkeep link mac" + depot, 32),
    }


if __name__ == "__main__":
    rfc5869_case1()
    values = derive(bytes(range(16)), bytes([0x01, 0x02, 0x03, 0x04]))
    print(f"channel_hash = 0x{values['channel_hash']:02x}")
    for name in ("prk", "secret", "enc", "mac", "depot", "link_enc", "link_mac"):
        print(f"{name} = {values[name].hex()}")
    print("ok")
