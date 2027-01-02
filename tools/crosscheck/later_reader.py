"""Reproduce the one-item later visit independently from the witnessed offer."""
import hashlib
import hmac
import json
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handover import raw, unwrap
from rotation import FIXTURE


def packets():
    root = bytes.fromhex(json.loads(FIXTURE.read_text())["root"])
    context = root + struct.pack("<Q", 8)
    cold = bytes.fromhex(json.loads(FIXTURE.with_name("witnessed.json").read_text())["cold"][0])
    sealed = unwrap(raw(b"\x41\0" + cold, True, True, b"", 3))[32:-16]
    digest = hashlib.sha256(sealed).digest()
    site = Ed25519PrivateKey.from_private_bytes(bytes([15]) * 32)
    path = bytes.fromhex("010203040506")
    back = path[3:] + path[:3]

    def header(kind, serial):
        tag = struct.pack(">IQ", 11, serial)
        return struct.pack("<BB8s8s12sH", 1, kind, b"east0004", root[:8], tag, 2)

    def authenticated(fields):
        message = b"handover-admit-signed-period/1\0" + context + fields
        return fields + hmac.digest(bytes([25]) * 32, message, "sha256")[:16]

    def exchange(request, response):
        return [packet.hex() for packet in (b"\x3e\x82" + path + request,
                                            b"\x3e\x80" + request,
                                            b"\x3e\x82" + back + response,
                                            b"\x3e\x80" + response)]

    route = b"\x82" + back
    query = authenticated(header(9, 1) + route + struct.pack("<QI", 4, 0))
    page = header(10, 1) + struct.pack("<QIIIB", 4, 0, 1, 0, 1) + digest
    page += site.sign(b"handover-signed-period-page/1\0" + page + context)
    fetch = authenticated(header(11, 2) + route + struct.pack("<QI", 4, 1) + digest)
    data = authenticated(header(8, 2) + sealed)
    return {"list": exchange(query, page), "fetch": exchange(fetch, data)}


if __name__ == "__main__":
    generated = packets()
    if sys.argv[1:] == ["--print"]:
        print(json.dumps(generated, indent=2))
    elif generated != json.loads(FIXTURE.with_name("later-reader.json").read_text()):
        raise SystemExit("Unexpected later reader packets")
    else:
        print("Verified the two-repeater inventory, signed page, fetch and later report")
