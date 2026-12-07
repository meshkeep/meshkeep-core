#!/usr/bin/env python3
"""Independent expected values for Path tests (stdlib only)."""


def reverse_hops(data: bytes, hash_size: int) -> bytes:
    hops = [data[i : i + hash_size] for i in range(0, len(data), hash_size)]
    return b"".join(reversed(hops))


def path_len_byte(hash_size: int, hops: int) -> int:
    return ((hash_size - 1) << 6) | hops


if __name__ == "__main__":
    assert reverse_hops(bytes.fromhex("a1a2b1b2c1c2"), 2) == bytes.fromhex("c1c2b1b2a1a2")
    assert path_len_byte(2, 3) == 0x43
    assert path_len_byte(2, 0) == 0x40
    assert path_len_byte(3, 4) == 0x84
    print("ok")
