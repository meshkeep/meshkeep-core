"""Decode the offline handover fixtures independently of the Rust encoder.

The fixture contains public synthetic keys. This test reads files only.
"""
import hashlib
import hmac
import json
import struct
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


VECTORS = Path(__file__).resolve().parents[2] / "crates/meshkeep-handover/tests/frames.json"
CHANNEL = bytes([11]) * 16
REGION = bytes([12]) * 16
ADMISSION = bytes([13]) * 32
MEMBER = bytes([14]) * 32
SITE_KEY = Ed25519PrivateKey.from_private_bytes(bytes([15]) * 32).public_key()
KINDS = {
    "cold": (1, 1), "direct": (2, 2), "accept": (3, 1), "full": (3, 2),
    "status": (4, 3), "list": (5, 4), "page": (6, 4), "fetch": (7, 5), "data": (8, 5),
}
RETURNING = {"accept", "full", "page", "data"}


def require(ok):
    if not ok:
        raise ValueError("invalid fixture")


def check_mac(key, message, tag):
    require(hmac.compare_digest(hmac.digest(key, message, "sha256")[:len(tag)], tag))


def raw(frame, sending, scoped, path, width, forwarded=False):
    prefix = b"\x41\0" if sending else b"\x88\0\0"
    require(frame.startswith(prefix) and len(frame) <= 172)
    packet = frame[len(prefix):]
    require(2 <= len(packet) <= 169)
    require(packet[0] == (0x18 if scoped else 0x3e))
    index = 5 if scoped else 1
    require(len(packet) > index + 1 + len(path))
    length = packet[index]
    require(length >> 6 == (width - 1 if path or scoped or forwarded else 0))
    require((length & 63) * width == len(path))
    require(packet[index+1:index+1+len(path)] == path)
    payload = packet[index+1+len(path):]
    if scoped:
        code = int.from_bytes(hmac.digest(REGION, b"\x06" + payload, "sha256")[:2], "little")
        require(packet[1:5] == struct.pack("<HH", min(65534, max(1, code)), 0))
    return payload


def unwrap(payload):
    require(len(payload) >= 19 and len(payload) % 16 == 3)
    require(payload[0] == hashlib.sha256(CHANNEL).digest()[0])
    check_mac(CHANNEL, payload[3:], payload[1:3])
    decrypt = Cipher(algorithms.AES(CHANNEL), modes.ECB()).decryptor()
    clear = decrypt.update(payload[3:]) + decrypt.finalize()
    datatype, length = struct.unpack_from("<HB", clear)
    require(datatype == 0xff6c and 0 <= len(clear)-length-3 < 16)
    require(not any(clear[3+length:]))
    return clear[3:3+length]


def header(body, name):
    require(len(body) >= 32)
    version, kind, site, scope, request, profile = struct.unpack_from("<BB8s8s12sH", body)
    expected, token = KINDS[name]
    require((version, kind, profile) == (1, expected, 1))
    require(site == b"east0004" and scope == b"period08" and request == bytes([token])*12)


def admitted(body, name):
    require(len(body) >= 48)
    check_mac(ADMISSION, body[:-16], body[-16:])
    header(body, name)
    return body[32:-16]


def read_text(obj):
    require(len(obj) == 93)
    clear = ChaCha20Poly1305(MEMBER).decrypt(obj[:12], obj[12:], b"handover-object/v1period08")
    stream, sequence, authored, period, size = struct.unpack_from("<12sQQIB", clear)
    require((stream, sequence, authored, period) == (b"stream000007", 1, 28800, 8))
    require(size == len(clear)-33 == 32)
    require(clear[33:].decode("utf-8") == "0123456789abcdef0123456789abcdé")


def response(body, name, digest, hint, key=SITE_KEY):
    header(body, name)
    require(len(body) == 62 + len(hint) + 64)
    key.verify(body[-64:], b"handover-receipt/v1" + body[:-64] + digest)
    generation, ref, seconds, outcome = struct.unpack_from("<Q16sIH", body, 32)
    require(generation == 4 and ref == digest[:16] and body[62:-64] == hint)
    require((outcome, seconds) == ((1, 86400) if name == "accept" else (2, 0)))


def page(body, digest):
    header(body, "page")
    require(len(body) == 129)
    SITE_KEY.verify(body[-64:], b"handover-page/v1" + body[:-64])
    generation, first, through, count, ref = struct.unpack_from("<QIIB16s", body, 32)
    require((generation, first, through, count, ref) == (4, 1, 1, 1, digest[:16]))


def rejects(function, *args):
    try:
        function(*args)
    except (ValueError, InvalidTag, InvalidSignature):
        return
    raise AssertionError(f"{function.__name__} accepted an invalid example")


def check(case):
    width, hops = case["width"], case["hops"]
    path = bytes(range(1, width*hops + 1))
    back = b"".join(path[i:i+width] for i in reversed(range(0, len(path), width)))
    descriptor = bytes([(width-1)*64 + hops])
    frames = case["frames"]
    require(set(frames) == set(KINDS))
    bodies = {}
    for name, pair in frames.items():
        scoped = name == "cold"
        route = back if name in RETURNING else path
        tx = bytes.fromhex(pair["send"])
        rx = bytes.fromhex(pair["log"])
        payload = raw(tx, True, scoped, b"" if scoped else route, width)
        received = raw(rx, False, scoped, path if scoped else b"", width, hops > 0)
        require(payload == received)
        bodies[name] = unwrap(received) if scoped else received
        rejects(raw, rx[:4], False, scoped, path if scoped else b"", width)

    obj = admitted(bodies["cold"], "cold")
    digest = hashlib.sha256(obj).digest()
    require(admitted(bodies["direct"], "direct") == descriptor + back + obj)
    require(admitted(bodies["list"], "list") == descriptor + back + struct.pack("<QI", 4, 0))
    for name in ("status", "fetch"):
        require(admitted(bodies[name], name) == descriptor + back + digest[:16])
    for name in ("accept", "full"):
        response(bodies[name], name, digest, descriptor + path)
    page(bodies["page"], digest)
    fetched = admitted(bodies["data"], "data")
    require(fetched == obj)
    read_text(fetched)

    # Interoperability negatives. A member credential must not be accepted
    # in place of a pinned site key. A modified report cannot inherit a proof.
    other = Ed25519PrivateKey.from_private_bytes(MEMBER).public_key()
    rejects(response, bodies["accept"], "accept", digest, descriptor + path, other)
    rejects(response, bodies["accept"], "accept", digest[:16] + bytes(16), descriptor + path)
    rejects(response, bodies["full"], "accept", digest, descriptor + path)
    rejects(admitted, bodies["direct"][:-1], "direct")
    rejects(read_text, obj[:-1] + bytes([obj[-1] ^ 1]))
    rejects(page, bodies["page"] + b"\0", digest)
    if hops == 2:
        rejects(response, bodies["accept"], "accept", digest, descriptor + back)


def continuation():
    frames = json.loads(VECTORS.with_name("continuation.json").read_text())
    path = bytes(range(1, 7))
    back = path[3:] + path[:3]
    bodies = {}
    for kind, (name, size) in enumerate(zip(("list", "page", "fetch", "data"),
                                            (79, 157, 107, 149), strict=True), 9):
        packet = bytes.fromhex(frames[name])
        require(len(packet) == size)
        wire = raw(b"\x41\0" + packet, True, False, back if kind % 2 == 0 else path, 3)
        if name == "page":
            SITE_KEY.verify(wire[-64:], b"handover-window/v1" + wire[:-64])
            wire = wire[:-64]
        else:
            check_mac(ADMISSION, wire[:-16], wire[-16:])
            wire = wire[:-16]
        expected = struct.pack("<BB8s8sIQH", 1, kind, b"east0004", b"period08", 3, 21, 1)
        require(wire.startswith(expected))
        bodies[name] = wire[32:]

    sealed = bodies["data"]
    digest = hashlib.sha256(sealed).digest()
    route = b"\x82" + back
    require(bodies["list"] == route + struct.pack("<QII", 4, 1, 2))
    require(bodies["page"] == struct.pack("<QIIIB", 4, 1, 2, 0, 1) + digest)
    require(bodies["fetch"] == route + struct.pack("<QI", 4, 2) + digest)
    require(sealed[:12] == struct.pack("<IQ", 17, 2))
    clear = ChaCha20Poly1305(MEMBER).decrypt(
        sealed[:12], sealed[12:], b"handover-object/v1period08")
    text = "Water at 51°N".encode("utf8")
    require(clear == struct.pack("<12sQQIB32s", b"stream000017", 2, 28800, 8, len(text), text))


if __name__ == "__main__":
    continuation()
    cases = json.loads(VECTORS.read_text())
    require(sorted((c["width"], c["hops"]) for c in cases) ==
            [(w, h) for w in range(1, 4) for h in range(3)])
    for case in cases:
        check(case)
    print(f"handover: {len(cases)} paths, {len(KINDS)*len(cases)} frame pairs and a four-packet continuation verified")
