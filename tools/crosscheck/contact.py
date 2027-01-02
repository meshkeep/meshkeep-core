"""Verify the synthetic site announcement shared with the host tests."""
import struct

from handover import SITE_KEY, VECTORS, raw, require, unwrap


def check(packet):
    require(len(packet) == 137)
    body = unwrap(raw(b"\x41\0" + packet, True, True, b"", 3))
    require(len(body) == 112)
    fields = body[:48]
    SITE_KEY.verify(body[48:], b"handover-contact/v1" + fields)
    require(struct.unpack("<BB8s8s12sHQQ", fields) ==
            (1, 12, b"east0004", b"period08", bytes(12), 1, 4, 29700))


if __name__ == "__main__":
    check(bytes.fromhex(VECTORS.with_name("contact.hex").read_text()))
    print("Verified one site announcement, 137 bytes at source")
