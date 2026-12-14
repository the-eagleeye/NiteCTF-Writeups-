#!/usr/bin/env python3
import sys, re, socket, ssl, subprocess, time
from fractions import Fraction
from fpylll import IntegerMatrix, LLL
from sympy import isprime

def solve(n, a, b, p, hs, g=2):
    m = len(hs)
    # x_i = A_i * x_0 + B_i (mod n), x_0 = states[0]
    A = [1]; B = [0]
    for i in range(1, m):
        A.append(A[-1] * a % n); B.append((B[-1] * a + b) % n)
    # lattice of u with sum u_i A_i == 0 mod n
    M = [[0] * m for _ in range(m)]
    M[0][0] = n
    for i in range(1, m):
        M[i][0] = (-A[i]) % n
        M[i][i] = 1
    L = IntegerMatrix.from_matrix(M)
    LLL.reduction(L)
    U = [[L[r][c] for c in range(m)] for r in range(m)]
    gn = pow(g, n, p)
    rows = []; ys = []
    for u in U:
        assert sum(ui * Ai for ui, Ai in zip(u, A)) % n == 0
        tgt = 1
        for ui, h in zip(u, hs):
            if ui: tgt = tgt * pow(h, ui, p) % p          # g^(sum u_i x_i)
        C = sum(ui * Bi for ui, Bi in zip(u, B)) % n
        lo = -sum(abs(ui) for ui in u) - 1
        hi = -lo + 1
        # y = C + n*K, K in [lo, hi]: walk g^C * (g^n)^K
        cur = pow(g, C, p) * pow(gn, lo, p) % p
        found = None
        for K in range(lo, hi + 1):
            if cur == tgt:
                found = K; break
            cur = cur * gn % p
        assert found is not None, "K not found"
        rows.append(u); ys.append(C + n * found)
    # solve the integer system U x = y exactly
    Mx = [[Fraction(v) for v in r] + [Fraction(y)] for r, y in zip(rows, ys)]
    N = m
    for col in range(N):
        piv = next(r for r in range(col, N) if Mx[r][col] != 0)
        Mx[col], Mx[piv] = Mx[piv], Mx[col]
        pv = Mx[col][col]
        Mx[col] = [v / pv for v in Mx[col]]
        for r in range(N):
            if r != col and Mx[r][col] != 0:
                f = Mx[r][col]
                Mx[r] = [vr - f * vc for vr, vc in zip(Mx[r], Mx[col])]
    xs = [Mx[i][N] for i in range(N)]
    x0 = int(xs[0]); assert xs[0].denominator == 1
    assert pow(g, x0, p) == hs[0]
    s = (x0 - b) * pow(a, -1, n) % n
    for c in (s + k * n for k in range(3)):
        if isprime(c) and c.bit_length() == 90:
            return c
    return s

def parse(txt):
    v = {}
    for k in ("n", "a", "b", "p"):
        v[k] = int(re.search(rf"^{k} = (\d+)", txt, re.M).group(1))
    hs = [int(x) for x in re.search(r"hs = \[([^\]]*)\]", txt).group(1).split(",")]
    return v["n"], v["a"], v["b"], v["p"], hs

def recv_until(s, marker):
    data = b""
    while marker not in data:
        c = s.recv(65536)
        if not c: break
        data += c
    return data

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "local"
    if mode == "local":       # runs ./chall.py with a fake flag
        pr = subprocess.Popen(["python3", "chall.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env={**__import__("os").environ, "FLAG": "nite{local_test}"})
        out = b""
        while b"s0 = " not in out:
            out += pr.stdout.read1(65536)
        t = time.time()
        s0 = solve(*parse(out.decode()))
        print("solve time", time.time() - t)
        pr.stdin.write(f"{s0}\n".encode()); pr.stdin.flush()
        print(pr.stdout.read().decode())
    else:
        host = "onebitaway.challsa.nitectf.com"
        raw = socket.create_connection((host, 1337), timeout=30)
        s = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        out = recv_until(s, b"s0 = ")
        t = time.time()
        s0 = solve(*parse(out.decode()))
        print("solve time", time.time() - t)
        s.sendall(f"{s0}\n".encode())
        time.sleep(2)
        print(s.recv(65536).decode(errors="replace"))
