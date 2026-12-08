#!/usr/bin/env python3
"""Independent expected values for packet identity and regions (stdlib only).

SHA-256 and HMAC come from hashlib and hmac, not from the Rust code. The
expected values are asserted here and repeated in src/identity.rs and
src/raw.rs, so a drift on either side fails CI.
"""

import hashlib
import hmac

REGION = "#reading-half-k3f9"
PAYLOAD_TYPE = 0x06
# A GRP_DATA payload of the largest size a Meshkeep v1 message produces
# (wire format section 2, "Data budget": 147 bytes).
PAYLOAD = bytes(range(147))

# The values the Rust tests assert.
EXPECTED_REGION_KEY = "5311192e3d36675a8c6e7adb66ab4e7a"
EXPECTED_TRANSPORT_CODE = 0x85CA
EXPECTED_PACKET_HASH = "e10fdda5a6b24b9d"
# The content hash: the same payload with its MAC field (bytes 1-2) zeroed
# (wire format section 4, ADR 0032).
EXPECTED_CONTENT_HASH = "a46569b540c6c14e"
EXPECTED_SCOPED_HEADER = "18ca85000040"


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


def content_hash(payload: bytes) -> bytes:
    """The packet hash of the canonical form: GRP_DATA, MAC bytes zeroed."""
    return packet_hash(0x06, payload[:1] + bytes(2) + payload[3:])


if __name__ == "__main__":
    # The reserved-code mapping, exercised directly.
    assert map_reserved(0x0000) == 0x0001
    assert map_reserved(0xFFFF) == 0xFFFE
    assert map_reserved(0x1234) == 0x1234

    key = region_key(REGION)
    code = transport_code(key, PAYLOAD_TYPE, PAYLOAD)
    digest = packet_hash(PAYLOAD_TYPE, PAYLOAD)
    content = content_hash(PAYLOAD)
    scoped_header = f"18{code.to_bytes(2, 'little').hex()}000040"

    # Pin the values the Rust tests assert.
    assert key.hex() == EXPECTED_REGION_KEY
    assert code == EXPECTED_TRANSPORT_CODE
    assert digest.hex() == EXPECTED_PACKET_HASH
    assert scoped_header == EXPECTED_SCOPED_HEADER
    assert content.hex() == EXPECTED_CONTENT_HASH
    # Other MAC bytes: another packet hash, the same content hash.
    variant = PAYLOAD[:1] + bytes([0xFF, 0xFF]) + PAYLOAD[3:]
    assert packet_hash(PAYLOAD_TYPE, variant) != digest
    assert content_hash(variant) == content

    print(f"region_key = {key.hex()}")
    print(f"transport_code = 0x{code:04x}")
    print(f"packet_hash = {digest.hex()}")
    print(f"content_hash = {content.hex()}")
    print(f"scoped_header = {scoped_header}")
    print("ok")
