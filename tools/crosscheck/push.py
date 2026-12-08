#!/usr/bin/env python3
"""Independent expected values for an area push batch, K = 3 (wire format
section 6).

The batch object, prefixes and link packets are computed here from the wire
format alone: the payloads are taken as heard, with MAC bytes, and both the
prefixes (content hashes) and the source symbols use their canonical form,
the MAC field (bytes 1-2) zeroed (wire format section 4). The link packets
reuse the sealing helper of link.py. The repair symbols are computed with
the plain RFC 6330 encoder in conformance/rfc6330/reference, which needs the
pinned RFC text. The values are asserted here and repeated in
src/fec/push.rs, so a drift on either side fails.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import link  # noqa: E402

PT_GRP_DATA = 0x06
RFC_URL = "https://www.rfc-editor.org/rfc/rfc6330.txt"

SECRET = bytes(range(16))
DEPOT = bytes.fromhex("01020304")
EPOCH = 0x1234
SEND_COUNTER = 0x00030102
BATCH_ID = SEND_COUNTER & 0xFFFF
PAYLOADS = [bytes((7 * i + j) & 0xFF for i in range(n)) for j, n in enumerate([40, 25, 33])]

# The values the Rust tests assert.
EXPECTED_PREFIXES = ['3dc88227', '8cfbe823', 'a7b7d970']
EXPECTED_SOURCE = ['28000000151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11', '19010000161d242b323940474e555c636a71787f868d949ba2a9000000000000000000000000000000', '21020000171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe200000000000000']
EXPECTED_REPAIR = ['f9f60000960280af9703dce8da0050addb0159b69206183793079843fdd90556acd2e7eef5fc030a11', 'f46700008eb5b543e5de3ab29f633795f4087a503f049761546f3b5789bf18ec7e3fb65d7d964aa181', '9f450000703d8714f8b53746e33035196bb884796a27bc2fe2af5c14a9eef3086206f764cc5fe370d8']
EXPECTED_BATCH_PACKET = '6b1601020304341202010300ec4fa9f9a21075d2dfe72b272665c84c88a6546a2bbddeb1'
EXPECTED_SOURCE_PACKET = '6b1701020304341202010100e1fad5dc20041da62da769d2386c4943f45dda6c9cef2b02d58c2f2f5760db658f33c9cbe4971560a04e81'
EXPECTED_REPAIR_PACKET = '6b170102030434120201030039d50370fcd539792a8b80e9491b6ed6cf9b194b7b7338492ca36b9dffea8d0f311a6f9c2f217682a90a2d'


def rfc_path():
    path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RFC6330_TXT", "")
    if not path:
        print(f"need the RFC text: pass its path or set RFC6330_TXT (from {RFC_URL})", file=sys.stderr)
        raise SystemExit(1)
    return path


def repair_symbols(source, t, esis):
    """RFC 6330 repair symbols for the given ESIs (Z 1, N 1, Al 1)."""
    sys.path.insert(0, os.path.join(HERE, "..", "..", "conformance", "rfc6330", "reference"))
    import rfc6330

    rfc6330.init(rfc_path())
    k = len(source)
    kp = next(x for x in rfc6330.KPRIMES if x >= k)
    padded = source + [bytes(t)] * (kp - k)
    blk = rfc6330.Block(kp)
    blk.solve(padded)
    return [blk.symbol(esi + kp - k) for esi in esis]  # ISI = ESI + K' - K


def push_body(k, t, symbol):
    return bytes([k, t]) + symbol


def canonical(payload):
    return payload[:1] + bytes(2) + payload[3:]


def main():
    canon = [canonical(p) for p in PAYLOADS]
    # The pinned payloads are as heard: none is already canonical.
    assert all(c != p for c, p in zip(canon, PAYLOADS))
    k = len(canon)
    t = 1 + max(len(p) for p in canon)
    prefixes = [hashlib.sha256(bytes([PT_GRP_DATA]) + c).digest()[:4] for c in canon]
    source = [bytes([len(c)]) + c + bytes(t - 1 - len(c)) for c in canon]
    repair = repair_symbols(source, t, [3, 4, 5])
    for s in source + repair:
        assert len(s) == t

    batch_body = BATCH_ID.to_bytes(2, "little") + bytes([k, t]) + b"".join(prefixes)
    _, batch_packet = link.seal(SECRET, DEPOT, EPOCH, 6, SEND_COUNTER, 0, batch_body)
    assert len(batch_packet) == 24 + 4 * k

    def symbol_packet(esi, sym):
        n = BATCH_ID.to_bytes(2, "little") + esi.to_bytes(2, "little")
        _, pkt = link.seal(SECRET, DEPOT, EPOCH, 7, int.from_bytes(n, "little"), 0,
                           push_body(k, t, sym), with_mac=False)
        assert len(pkt) == 14 + t
        return pkt

    source_packet = symbol_packet(1, source[1])
    repair_packet = symbol_packet(3, repair[0])

    got = {
        "prefixes": [p.hex() for p in prefixes],
        "source": [s.hex() for s in source],
        "repair": [s.hex() for s in repair],
        "batch_packet": batch_packet.hex(),
        "source_packet": source_packet.hex(),
        "repair_packet": repair_packet.hex(),
    }
    expected = {
        "prefixes": EXPECTED_PREFIXES,
        "source": EXPECTED_SOURCE,
        "repair": EXPECTED_REPAIR,
        "batch_packet": EXPECTED_BATCH_PACKET,
        "source_packet": EXPECTED_SOURCE_PACKET,
        "repair_packet": EXPECTED_REPAIR_PACKET,
    }
    bad = False
    for name, value in got.items():
        print(f"{name} = {value}")
        if value != expected[name]:
            print(f"{name}: mismatch with the pinned value", file=sys.stderr)
            bad = True
    if bad:
        raise SystemExit(1)
    print("ok")


if __name__ == "__main__":
    main()
