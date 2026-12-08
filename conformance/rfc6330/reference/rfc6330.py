#!/usr/bin/env python3
"""Plain RFC 6330 encoder written from the RFC text alone, used to check the
OpenRQ vectors. Tables (V0 to V3, Table 2) are parsed from the RFC text, whose
SHA-256 is pinned below. Builds A per section 5.3.3.4, solves it by Gaussian
elimination over GF(256) and makes symbols with Enc[] (section 5.3.5.3).

    reference/rfc6330.py <rfc6330.txt> vectors/*.json

Checks every symbol listed in the vectors, for cases with Z, N and Al all 1.
Slow (pure Python), so only for K' up to a few thousand.

This check may not be weakened, skipped or deleted without a new ADR in
meshkeep-spec.
"""
import hashlib
import json
import re
import sys

RFC_SHA256 = "87f6da89cc325987cb2910d1c124f74eaeac5c86a83f962cf347c0cc66321ace"
DEG_F = [0, 5243, 529531, 704294, 791675, 844104, 879057, 904023, 922747, 937311, 948962, 958494,
         966438, 973160, 978921, 983914, 988283, 992138, 995565, 998631, 1001391, 1003887, 1006157,
         1008229, 1010129, 1011876, 1013490, 1014983, 1016370, 1017662, 1048576]  # Table 1


def load_rfc(path):
    raw = open(path, "rb").read()
    if hashlib.sha256(raw).hexdigest() != RFC_SHA256:
        sys.exit(f"{path}: not the pinned RFC 6330 text")
    t = raw.decode("ascii")
    sec55 = t[t.index("\n5.5.  Random Numbers"):t.index("\n5.6.  Systematic")]
    v = []
    for i in range(4):
        start = sec55.index(f"5.5.{i + 1}.  The Table V{i}")
        end = sec55.find(f"5.5.{i + 2}.  The Table", start)
        body = sec55[start:end if end > 0 else len(sec55)].split("\n")[1:]
        nums = [int(x) for line in body if re.match(r"^      \d", line) for x in re.findall(r"\d+", line)]
        assert len(nums) == 256
        v.append(nums)
    rows = re.findall(r"\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|",
                      t[t.index("\n5.6.  Systematic"):])
    table = {int(r[0]): tuple(map(int, r[1:])) for r in rows}
    assert len(table) == 477
    return v, table


V = TABLE = KPRIMES = None


def init(path):
    """Loads the tables; importers call this before using Block."""
    global V, TABLE, KPRIMES
    V, TABLE = load_rfc(path)
    KPRIMES = sorted(TABLE)

EXP = [0] * 510
LOG = [0] * 256
x = 1
for i in range(255):
    EXP[i] = EXP[i + 255] = x
    LOG[x] = i
    x <<= 1
    if x & 0x100:
        x ^= 0x11D  # section 5.7.1


def mul(a, b):
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def is_prime(n):
    return n > 1 and all(n % p for p in range(2, int(n ** 0.5) + 1))


def rand(y, i, m):  # section 5.3.5.1
    return (V[0][(y + i) % 256] ^ V[1][((y >> 8) + i) % 256]
            ^ V[2][((y >> 16) + i) % 256] ^ V[3][((y >> 24) + i) % 256]) % m


class Block:
    def __init__(self, kp):
        self.kp = kp
        self.j, self.s, self.h, self.w = TABLE[kp]
        self.l = kp + self.s + self.h
        self.p = self.l - self.w
        self.p1 = self.p
        while not is_prime(self.p1):
            self.p1 += 1

    def tuple(self, x):  # section 5.3.5.4
        a_ = 53591 + self.j * 997
        if a_ % 2 == 0:
            a_ += 1
        y = (10267 * (self.j + 1) + x * a_) % 2 ** 32
        v = rand(y, 0, 2 ** 20)
        d = min(next(k for k in range(1, 31) if DEG_F[k - 1] <= v < DEG_F[k]), self.w - 2)
        a = 1 + rand(y, 1, self.w - 1)
        b = rand(y, 2, self.w)
        d1 = 2 + rand(x, 3, 2) if d < 4 else 2
        return d, a, b, d1, 1 + rand(x, 4, self.p1 - 1), rand(x, 5, self.p1)

    def columns(self, x):  # section 5.3.5.3
        d, a, b, d1, a1, b1 = self.tuple(x)
        cols = [b]
        for _ in range(1, d):
            b = (b + a) % self.w
            cols.append(b)
        while b1 >= self.p:
            b1 = (b1 + a1) % self.p1
        cols.append(self.w + b1)
        for _ in range(1, d1):
            b1 = (b1 + a1) % self.p1
            while b1 >= self.p:
                b1 = (b1 + a1) % self.p1
            cols.append(self.w + b1)
        return cols

    def solve(self, source):  # section 5.3.3.4: A * C = D
        kp, s, h, w, l, p = self.kp, self.s, self.h, self.w, self.l, self.p
        a = [[0] * l for _ in range(l)]
        for i in range(w - s):  # G_LDPC,1
            step = 1 + i // s
            b = i % s
            for _ in range(3):
                a[b][i] ^= 1
                b = (b + step) % s
        for i in range(s):  # I_S and G_LDPC,2
            a[i][w - s + i] = 1
            a[i][w + i % p] ^= 1
            a[i][w + (i + 1) % p] ^= 1
        n = kp + s
        mt = [[0] * n for _ in range(h)]
        for j in range(n - 1):
            r1 = rand(j + 1, 6, h)
            mt[r1][j] = 1
            mt[(r1 + rand(j + 1, 7, h - 1) + 1) % h][j] = 1
        for i in range(h):
            mt[i][n - 1] = EXP[i]
            acc = 0  # (MT * GAMMA)[i][j] = sum over k >= j of MT[i][k] * alpha^(k-j)
            for j in range(n - 1, -1, -1):
                acc = mul(acc, 2) ^ mt[i][j]
                a[s + i][j] = acc
            a[s + i][n + i] = 1  # I_H
        for i in range(kp):
            for c in self.columns(i):
                a[s + h + i][c] ^= 1
        t = len(source[0])
        dv = [[0] * t for _ in range(s + h)] + [list(x) for x in source]
        for col in range(l):
            piv = next(r for r in range(col, l) if a[r][col])
            a[col], a[piv] = a[piv], a[col]
            dv[col], dv[piv] = dv[piv], dv[col]
            inv = EXP[255 - LOG[a[col][col]]]
            a[col] = [mul(v, inv) for v in a[col]]
            dv[col] = [mul(v, inv) for v in dv[col]]
            nz = [c for c in range(col, l) if a[col][c]]
            for r in range(l):
                f = a[r][col]
                if r != col and f:
                    ar = a[r]
                    for c in nz:
                        ar[c] ^= mul(f, a[col][c])
                    dv[r] = [u ^ mul(f, v) for u, v in zip(dv[r], dv[col])]
        self.c = dv

    def symbol(self, isi):
        out = [0] * len(self.c[0])
        for col in self.columns(isi):
            out = [u ^ v for u, v in zip(out, self.c[col])]
        return bytes(out)


def data(f, seed):
    s = seed | 1
    out = bytearray(f)
    for i in range(f):
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        out[i] = s & 0xFF
    return bytes(out)


def main():
    bad = cases = symbols = skipped = 0
    for path in sys.argv[2:]:
        for c in json.load(open(path))["cases"]:
            if (c["Z"], c["N"], c["Al"]) != (1, 1, 1):
                skipped += 1
                continue
            f, t = c["F"], c["T"]
            k = -(-f // t)
            kp = next(x for x in KPRIMES if x >= k)
            obj = data(f, c["seed"]) + bytes(kp * t - f)
            blk = Block(kp)
            blk.solve([obj[i * t:(i + 1) * t] for i in range(kp)])
            cases += 1
            for _, esi, h in c["symbols"]:
                symbols += 1
                if blk.symbol(esi if esi < k else esi + kp - k).hex() != h:
                    print(f"FAIL {c['name']}: symbol {esi} differs from the RFC reference")
                    bad += 1
    print(f"{'ok' if not bad else 'FAILED'}: {cases} cases, {symbols} symbols checked against the RFC 6330 "
          f"reference; {skipped} cases with Z, N or Al above 1 not checked here")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    init(sys.argv[1])
    main()
