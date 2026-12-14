#!/usr/bin/env python3
"""Twice Enclosed (niteCTF 2026) - forge tag2 for the forbidden MESSAGE.

python3 solve.py           -> runs ./challenge.py locally (put a secret.py with a fake FLAG next to it)
python3 solve.py remote    -> twiceenclosed.challsa.nitectf.com:1337 (TLS)
"""
import random, socket, ssl, subprocess, sys

MESSAGE = b"i'll ask nicely, please give me the flag"


# ---------- GF(2^128) exactly like the challenge (GCM bit order: 1<<127 is the field's "1") ----------
def gf128_mul(x, y):
    R = 0xE1 << 120
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


ONE = 1 << 127
ALPHA = ONE >> 1            # the polynomial "x"


def gpow(a, e):
    r = ONE
    while e:
        if e & 1:
            r = gf128_mul(r, a)
        a = gf128_mul(a, a)
        e >>= 1
    return r


def ginv(a):
    return gpow(a, (1 << 128) - 2)


# ---------- I/O ----------
class IO:
    def __init__(self, remote):
        if remote:
            host = "twiceenclosed.challsa.nitectf.com"
            s = ssl.create_default_context().wrap_socket(socket.create_connection((host, 1337)), server_hostname=host)
            self.r = self.w = s.makefile("rwb")
        else:
            p = subprocess.Popen([sys.executable, "challenge.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.r, self.w = p.stdout, p.stdin

    def until(self, tok):
        buf = b""
        while not buf.endswith(tok):
            c = self.r.read(1)
            if not c:
                raise EOFError(buf)
            buf += c

    def send(self, line):
        self.w.write(line.encode() + b"\n")
        self.w.flush()

    def query(self, m):
        self.until(b">> "); self.send("1")
        self.until(b">> "); self.send(m.hex())
        top4 = int(self.r.readline(), 16)
        t2 = int(self.r.readline(), 16)
        return top4, t2

    def forge(self, m, tag):
        self.until(b">> "); self.send("2")
        self.until(b">> "); self.send(m.hex())
        self.until(b">> "); self.send(format(tag, "032x"))
        return (self.r.readline() + self.r.readline()).decode()


# ---------- GF(2) linear solve: rows are (mask over 128 unknown bits, rhs bit) ----------
def solve_gf2(rows, n=128):
    piv = {}
    for m, b in rows:
        for bit in range(n - 1, -1, -1):
            if not (m >> bit) & 1:
                continue
            if bit in piv:
                pm, pb = piv[bit]
                m ^= pm
                b ^= pb
            else:
                piv[bit] = (m, b)
                break
    if len(piv) < n:
        return None                                    # not full rank yet: ask for more queries
    x = 0
    for bit in sorted(piv):                            # back-substitution, lowest pivot first
        m, b = piv[bit]
        if b ^ (bin(m & ~(1 << bit) & x).count("1") & 1):
            x |= 1 << bit
    return x


def main():
    io = IO(len(sys.argv) > 1 and sys.argv[1] == "remote")

    # Step 1: one-block message b -> GHASH = b*h1^2 ^ L*h1. XOR with the b=0 answer kills mask1 and L*h1.
    base, _ = io.query(b"\x00" * 16)
    rows, rng, X = [], random.Random(1), None
    while X is None:
        d = rng.getrandbits(128)
        top, _ = io.query(d.to_bytes(16, "big"))
        diff = top ^ base                              # = top 4 bits of d * X, where X = h1^2
        cols = [gf128_mul(d, 1 << j) for j in range(128)]      # d*X is linear in the bits of X
        for k in range(4):
            mask = sum(1 << j for j in range(128) if (cols[j] >> (127 - k)) & 1)
            rows.append((mask, (diff >> (3 - k)) & 1))
        if len(rows) >= 128:
            X = solve_gf2(rows)
    h1 = gpow(X, 1 << 127)                             # square root in GF(2^128): X^(2^127)
    assert gf128_mul(h1, h1) == X
    print(f"h1 = {h1:032x}   ({len(rows) // 4 + 1} queries)")

    # Step 2: blocks (B1^d, B2^d*h1, B3) give the same GHASH_h1 (the two changes cancel), same length.
    blocks = [int.from_bytes(MESSAGE[i:i + 16].ljust(16, b"\0"), "big") for i in range(0, 48, 16)]

    def variant(d):
        b = list(blocks)
        b[0] ^= d
        b[1] ^= gf128_mul(d, h1)
        return b"".join(v.to_bytes(16, "big") for v in b)[:40]   # third block untouched -> padding stays 0

    # Step 3: tag2(m_d) = tag2(MESSAGE) ^ d*P  with P unknown (depends on h2). Two d's eliminate P.
    ma, mb = variant(ONE), variant(ALPHA)
    _, ta = io.query(ma)
    _, tb = io.query(mb)
    P = gf128_mul(ta ^ tb, ginv(ONE ^ ALPHA))
    forged = ta ^ gf128_mul(ONE, P)                    # = tag2(MESSAGE, nonce2) for nonce2 = tag1(ma)
    print(io.forge(ma, forged))


if __name__ == "__main__":
    main()
