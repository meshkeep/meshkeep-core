#!/usr/bin/env python3
"""Independent expected values for a two-symbol long message (inner kind 2).

The object, its digest, the source symbols, the body encryption and the tags
are computed here from the wire format alone, reusing the key derivation and
record helpers of record.py. The repair symbol (ESI 2) needs a full RFC 6330
encoder: it is pinned as a constant, and is checked against OpenRQ by the
conformance suite in conformance/rfc6330, not here. The values are asserted
here and repeated in src/coded.rs.
"""

import hashlib
import hmac

import record as r

TEXT = (
    "Marshals: the water point at checkpoint 4 is closed. Use the one at "
    "the village hall, 400 m east. Radio check at 1400 on this channel."
)
T = 90
EXPECTED_DIGEST = "9f8239472ff39d06"
EXPECTED_RECORDS = [
    "1200a1b2c3d4cdab0300000000f153658700009f8239472ff39d06fba9edc8255c5037e6a416e2f8855b072ec7ac2aaa2af9f01dd7233bccd581968dda8a24413d9151710cdba71cda30ea19dcdeb94234ae00d0bfda3870d1b5d396d45136f72a69ff3311055ef6a1cfb081beae11b99c1a1c06ae8d8a5fd0820635e9",
    "1200a1b2c3d4cdab0300000000f153658700019f8239472ff39d06ca700eaf14229f2c31c3fed330b3f77bedfe0edf3a754aa8741797804c157271a9421df248a5244a4308d8edec1b0198c11e2d415933c31599976a30ec592ca70f5e29b4f52886beba95a4b85380a43c8e6ce8067d674fe063ad331fe3a55f9b4b06",
    "1200a1b2c3d4cdab0300000000f153658700029f8239472ff39d068ce2799f1c72574c5f46196c9ecfcfd3687d365cf6582c925db47fd9d91962f4f5f25ad4ba12b2ad9ba227263e1fb175c07981d3c8858cc623872bb15b380de7ff3797534ac250d50dce5ab36932655aa4c86e0e87acdca2a2c0abf2dc1d0a8cc303",
]
# RFC 6330 repair symbol, ESI 2, for this object (T 90, Z 1, N 1, Al 1).
REPAIR_ESI2 = (
    "b0b4d0e05a44c2dec24009012a4f918dc4e69fe39159ccd8eea84706c50aaed9c6c6295c"
    "de93cb5dedf9b277c1" "20636c6f7365642e2055736520746865206f6e65206174207468"
    "652076696c6c6167652068616c6c2c20343030"
)


def object_digest(mac_key, prefix, epoch, sequence, obj):
    msg = (
        b"meshkeep v1 obj"
        + prefix
        + epoch.to_bytes(2, "little")
        + sequence.to_bytes(4, "little")
        + len(obj).to_bytes(2, "little")
        + obj
    )
    return hmac.new(mac_key, msg, hashlib.sha256).digest()[:8]


def piece(k, prefix, epoch, sequence, timestamp, esi, f, digest, symbol):
    hdr = r.header(1, 2, 0, prefix, epoch, sequence, timestamp)
    kind_header = f.to_bytes(2, "little") + bytes([esi]) + digest
    block = r.counter_block(prefix, epoch, sequence, 1, 2, esi)
    body = r.encrypt_body(k["enc"], block, symbol)
    covered = hdr + kind_header + body
    return covered + r.tag(k["mac"], covered[:16], covered[16:])


def main():
    k = r.derive(bytes(range(16)))
    prefix = bytes.fromhex("a1b2c3d4")
    epoch, sequence, timestamp = 0xABCD, 3, 1_700_000_000
    obj = b"\x01" + TEXT.encode()
    assert len(TEXT) == 134 and len(obj) == 135
    digest = object_digest(k["mac"], prefix, epoch, sequence, obj)
    r.check("digest", digest.hex(), EXPECTED_DIGEST)
    padded = obj + bytes(2 * T - len(obj))
    symbols = [padded[:T], padded[T:], bytes.fromhex(REPAIR_ESI2)]
    for esi, symbol in enumerate(symbols):
        assert len(symbol) == T
        rec = piece(k, prefix, epoch, sequence, timestamp, esi, len(obj), digest, symbol)
        assert len(rec) == 125
        r.check(f"record_{esi}", rec.hex(), EXPECTED_RECORDS[esi])
        print(f"record_{esi} = {rec.hex()}")
    print("ok")


if __name__ == "__main__":
    main()
