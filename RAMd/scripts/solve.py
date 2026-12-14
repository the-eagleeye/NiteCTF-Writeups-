#!/usr/bin/env python3
"""RAMd (niteCTF 2026) - recover keypadd's 8-digit PIN from the side-channel logs.
usage: python3 solve.py path/to/handout/
"""
import bisect
import csv
import statistics as st
import sys
from collections import defaultdict

D = sys.argv[1] if len(sys.argv) > 1 else "handout/"
rd = lambda name: list(csv.DictReader(open(D + name)))

# ---------------------------------------------------------------- 1. PTE line of every record page
pmd = {int(r["region_start"], 16): int(r["pmd_entry"], 16) for r in rd("ptdump.csv")}
pte = {}                                                    # (position, digit) -> PTE physical address
for r in rd("layout.csv"):
    p, d, va = int(r["position"]), int(r["digit"]), int(r["virtual_address"], 16)
    table = pmd[va & ~0x1FFFFF] & 0x000FFFFFFFFFF000        # PMD entry -> physical base of the PTE table
    pte[p, d] = table + ((va >> 12) & 0x1FF) * 8            # 8-byte entry for this 4 KiB page
l1set = lambda a: (a >> 6) & 63                             # L1D set = address bits 6..11

# ---------------------------------------------------------------- 2. L1 set touched per position
trace = rd("trace.csv")
row = lambda t: [int(t[f"l1_set{s}"]) for s in range(64)]
idle = [st.median(c) for c in zip(*[row(t) for t in trace if t["position"] == "-1"])]  # malformed = no walk
pairs = {}
for p in range(8):
    rows = [row(t) for t in trace if t["position"] == str(p)]
    by_set = defaultdict(list)
    for d in range(10):
        by_set[l1set(pte[p, d])].append(d)
    hits = {s: sum(r[s] > idle[s] + 6 for r in rows) for s in by_set}   # "this set got evicted" count
    best = max(hits, key=hits.get)
    pairs[p] = by_set[best]
    print(f"pos {p}: L1 hits per candidate set {hits} -> set {best}, digits {by_set[best]}")

# ---------------------------------------------------------------- 3. IMC address hash over GF(2)
samples = []
for r in rd("imc_counters.csv"):
    a, c0, c1 = int(r["physical_address"], 16), int(r["imc0_reads"]), int(r["imc1_reads"])
    if abs(c0 - c1) > 10000:                               # 20000 flushed reads land on one side
        samples.append((a, int(c1 > c0)))
NB = 40                                                    # unknowns: address bits 6..39 + constant
M = []
for a, lab in samples:
    v = sum(1 << (b - 6) for b in range(6, NB) if a >> b & 1) | 1 << (NB - 6)
    M.append(v | lab << (NB - 5))
r, piv = 0, []
for c in range(NB - 5):                                    # Gauss-Jordan elimination mod 2
    k = next((i for i in range(r, len(M)) if M[i] >> c & 1), None)
    if k is None:
        continue
    M[r], M[k] = M[k], M[r]
    for i in range(len(M)):
        if i != r and M[i] >> c & 1:
            M[i] ^= M[r]
    piv.append(c)
    r += 1
assert not any(M[r:]), "inconsistent system"
mask_bits = [c + 6 for i, c in enumerate(piv) if c < NB - 6 and M[i] >> (NB - 5) & 1]
mask = sum(1 << b for b in mask_bits)
imc = lambda a: bin(a & mask).count("1") & 1
print(f"\nIMC = parity of address bits {mask_bits}  (R0 -> IMC{imc(0x149E00000)}, R1 -> IMC{imc(0x149ECE380)})")

# ---------------------------------------------------------------- 4. refresh phase at each request
probes = [(int(r["tsc"]), r["ref"]) for r in rd("refresh_probes.csv")]
ev = {ref: [t for t, rr in probes if rr == ref] for ref in ("r0", "r1")}
PERIOD = 23420                                             # tREFI ~7.8 us at 2.995 GHz


def nearest_refresh(E, t):
    """Offset of the refresh closest to t, filling in the ones hidden by the gap around a request."""
    i = bisect.bisect(E, t)
    a, b = E[i - 1] - t, E[i] - t
    n = max(1, round((b - a) / PERIOD))
    return min((a + k * (b - a) / n for k in range(n + 1)), key=abs)


votes = defaultdict(lambda: [0, 0])                        # position -> [slow while IMC0 refreshes, ... IMC1]
for t in trace:
    p = int(t["position"])
    if p < 0:
        continue
    rel, slow = int(t["release_tsc"]), int(t["response_cycles"]) >= 1000
    o0, o1 = nearest_refresh(ev["r0"], rel), nearest_refresh(ev["r1"], rel)
    if abs(o0 - 1200) < 700 and abs(o1 + 1150) < 700:     # IMC0 mid-refresh at pick-up
        votes[p][0] += 1 if slow else -1
    elif abs(o1 - 1000) < 700 and abs(o0 - 3400) < 700:   # IMC1 mid-refresh at pick-up
        votes[p][1] += 1 if slow else -1

pin = ""
for p in range(8):
    v0, v1 = votes[p]
    ctrl = 0 if v0 - v1 > 0 else 1
    digit = next(d for d in pairs[p] if imc(pte[p, d]) == ctrl)
    print(f"pos {p}: pair {pairs[p]}  imc of pair {[imc(pte[p, d]) for d in pairs[p]]}  "
          f"votes IMC0={v0:+d} IMC1={v1:+d} -> IMC{ctrl} -> digit {digit}")
    pin += str(digit)
print(f"\nPIN = {pin}\nflag: nite{{{pin}}}")
