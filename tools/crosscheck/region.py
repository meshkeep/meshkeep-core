#!/usr/bin/env python3
"""Independent expected values for packet identity and regions (stdlib only).

SHA-256 and HMAC come from hashlib and hmac, not from the Rust code. Run it to
print the values the Rust tests in src/identity.rs compare against.
"""

import hashlib
import hmac

REGION = "#reading-half-k3f9"
PAYLOAD_TYPE = 0x06
# A GRP_DATA payload of the largest size a Meshkeep v1 message produces
# (wire format section 2, "Data budget": 147 bytes).
PAYLOAD = bytes(range(147))


def region_key(name: str) -> bytes:
    """First 16 bytes of SHA-256 of a hashtag region name, leading # included."""
    assert name.startswith("#")
    return hashlib.sha256(name.encode("ascii")).digest()[:16]


def map_reserved(code: int) -> int:
    """meshcore-dev reserves 0x0000 and 0xFFFF (TransportKeyStore.cpp L4-18)."""
    if code == 0x0000:
        return 0x0001
    if code == 0xFFFF:
        return 0xFFFE
    return code


def transport_code(key: bytes, payload_type: int, payload: bytes) -> int:
    """First 2 bytes of HMAC-SHA256(key, type || payload), little-endian."""
    mac = hmac.new(key, bytes([payload_type]) + payload, hashlib.sha256).digest()
    return map_reserved(int.from_bytes(mac[:2], "little"))


def packet_hash(payload_type: int, payload: bytes) -> bytes:
    """SHA-256(type || payload)[0..8] (Packet.cpp L41-48)."""
    return hashlib.sha256(bytes([payload_type]) + payload).digest()[:8]


if __name__ == "__main__":
    # The reserved-code mapping, exercised directly.
    assert map_reserved(0x0000) == 0x0001
    assert map_reserved(0xFFFF) == 0xFFFE
    assert map_reserved(0x1234) == 0x1234

    key = region_key(REGION)
    code = transport_code(key, PAYLOAD_TYPE, PAYLOAD)
    digest = packet_hash(PAYLOAD_TYPE, PAYLOAD)

    print(f"region_key = {key.hex()}")
    print(f"transport_code = 0x{code:04x}")
    print(f"packet_hash = {digest.hex()}")
    print(f"scoped_header = 18{code.to_bytes(2, 'little').hex()}000040")
    print("ok")
