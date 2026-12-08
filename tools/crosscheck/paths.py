#!/usr/bin/env python3
"""Independent expected values for PathBook announcement learning (stdlib only)."""


def hops(data: bytes, hs: int):
    return [data[i : i + hs] for i in range(0, len(data), hs)]


def learned(via: bytes, remaining: bytes, hs: int):
    """Reverse of the part of `via` already travelled; None if `remaining` is not its tail."""
    if not via.endswith(remaining):
        return None
    travelled = via[: len(via) - len(remaining)]
    return b"".join(reversed(hops(travelled, hs)))


if __name__ == "__main__":
    abc = bytes([0xA, 0xB, 0xC])
    assert learned(abc, b"", 1) == bytes([0xC, 0xB, 0xA])
    assert learned(abc, bytes([0xC]), 1) == bytes([0xB, 0xA])
    assert learned(b"", b"", 1) == b""
    assert learned(abc, bytes([0xB]), 1) is None
    via2 = bytes.fromhex("a1a2b1b2c1c2")
    assert learned(via2, bytes.fromhex("c1c2"), 2) == bytes.fromhex("b1b2a1a2")
    print("ok")
