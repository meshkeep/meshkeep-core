"""Verify the two-repeater witnessed exchange independently of the Rust host."""
import hashlib
import json
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from handover import ADMISSION, SITE_KEY, check_mac, raw, require, unwrap
from rotation import FIXTURE


def verify(pairs):
    require(set(pairs) == {"cold", "direct", "first", "second"})
    root = bytes.fromhex(json.loads(FIXTURE.read_text())["root"])
    context = root + struct.pack("<Q", 8)
    forward = bytes.fromhex("010203040506")
    back = forward[3:] + forward[:3]
    bodies = {}
    for name, frames in pairs.items():
        tx, rx = map(bytes.fromhex, frames)
        flood = name == "cold"
        route = back if name in ("first", "second") else forward
        sent = raw(b"\x41\0" + tx, True, flood, b"" if flood else route, 3)
        heard = raw(b"\x88\0\0" + rx, False, flood, route if flood else b"", 3, True)
        require(sent == heard)
        bodies[name] = unwrap(heard) if flood else heard

    def prefix(kind, serial):
        request = struct.pack("<I", 72000) + struct.pack(">II", 7, serial)
        return struct.pack("<BB8s8s12sH", 1, kind, b"east0004", root[:8], request, 2)

    for serial, name in enumerate(("cold", "direct"), 1):
        data = bodies[name]
        check_mac(ADMISSION, b"handover-admit-signed-period/1\0" + context + data[:-16], data[-16:])
        require(data.startswith(prefix(serial, serial)))
    sealed = bodies["cold"][32:-16]
    require(len(sealed) == 93 and sealed[:12] == struct.pack(">IQ", 7, 1))
    require(bodies["direct"][32:-16] == b"\x82" + back + sealed)
    clear = ChaCha20Poly1305(bytes([48]) * 32).decrypt(
        sealed[:12], sealed[12:], b"meshkeep/host/report/1\0" + root)
    require(clear == b"stream000007" + struct.pack("<QQIB", 1, 28800, 8, 32)
            + "0123456789abcdef0123456789abcdé".encode())
    digest = hashlib.sha256(sealed).digest()
    for serial, name in enumerate(("first", "second"), 1):
        reply = bodies[name]
        expected = (prefix(3, serial) + struct.pack("<Q", 4) + digest[:16]
                    + struct.pack("<IH", 86400 - 90 * (serial - 1), 1) + b"\x82" + forward)
        require(reply[:-64] == expected)
        SITE_KEY.verify(reply[-64:], b"handover-receipt-signed-period/1\0"
                        + expected + context + digest)


if __name__ == "__main__":
    verify(json.loads(FIXTURE.with_name("witnessed.json").read_text()))
    print("Verified witnessed offers, one sealed report and two distinct signed responses")
