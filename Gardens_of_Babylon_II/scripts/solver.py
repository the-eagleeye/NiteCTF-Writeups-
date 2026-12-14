"""Solve a decoded N26-Z firmware: assign semantics to inferred opcodes and invert the check."""
import os
import sys, itertools, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from decoder import decode, decode_all, bits

M = (1 << 64) - 1


def rol(x, k): k &= 63; return ((x << k) | (x >> (64 - k))) & M if k else x
def ror(x, k): k &= 63; return ((x >> k) | (x << (64 - k))) & M if k else x


BIN = {
    "XOR": lambda a, b: a ^ b,
    "ADD": lambda a, b: (a + b) & M,
    "SUB": lambda a, b: (a - b) & M,
    "MUL": lambda a, b: (a * b) & M,
    "OR": lambda a, b: a | b,
    "AND": lambda a, b: a & b,
}
UNI = {
    "SHL": lambda a, k: (a << k) & M if k < 64 else 0,
    "SHR": lambda a, k: a >> k if k < 64 else 0,
    "ROL": rol,
    "ROR": ror,
}


def build_ssa(info, prog, sem):
    """Forward symbolic execution. Returns node list, acc node, input node ids."""
    nodes = []  # each: (kind, ...)

    def new(n):
        nodes.append(n); return len(nodes) - 1
    mem = {}
    inputs = []
    for i, ad in enumerate(info["addrs"]):
        nid = new(("in", i)); inputs.append(nid); mem[ad] = nid
    regs = {}
    regs[info["acc"]] = new(("const", 0))
    for pos, name, args in prog:
        if name == "LOAD":
            if args[1] not in mem: return None
            regs[args[0]] = mem[args[1]]
        elif name == "STORE":
            if args[0] not in regs: return None
            mem[args[1]] = regs[args[0]]
        elif name == "MOVI":
            regs[args[0]] = new(("const", args[1]))
        elif name == "JNZ":
            return nodes, regs.get(args[0]), inputs
        else:
            s = sem[name]
            if s == "MOV":
                if args[1] not in regs: return None
                regs[args[0]] = regs[args[1]]
            elif s in BIN:
                if args[0] not in regs or args[1] not in regs: return None
                regs[args[0]] = new(("bin", s, regs[args[0]], regs[args[1]]))
            elif s in UNI:
                if args[0] not in regs: return None
                regs[args[0]] = new(("uni", s, regs[args[0]], args[1]))
            else:
                return None
    return None


def evaluate(nodes, invals):
    val = []
    for n in nodes:
        if n[0] == "in": val.append(invals[n[1]])
        elif n[0] == "const": val.append(n[1])
        elif n[0] == "bin": val.append(BIN[n[1]](val[n[2]], val[n[3]]))
        else: val.append(UNI[n[1]](val[n[2]], n[3]))
    return val


def inv_xorshift(n, k, left):
    x = n
    for _ in range(64 // max(k, 1) + 2):
        x = n ^ (((x << k) & M) if left else (x >> k))
    return x


def solve_ssa(nodes, accn, inputs):
    known = {}
    for i, n in enumerate(nodes):
        if n[0] == "const": known[i] = n[1]
    # requirement: acc == 0
    if accn in known and known[accn] != 0:
        return None
    known[accn] = 0
    changed = True
    it = 0
    while changed and it < 200:
        it += 1; changed = False
        for i in range(len(nodes) - 1, -1, -1):
            n = nodes[i]
            if n[0] in ("in", "const"):
                continue
            if n[0] == "bin":
                _, op, a, b = n
                ka, kb, ki = a in known, b in known, i in known
                if not ki and ka and kb:
                    known[i] = BIN[op](known[a], known[b]); changed = True; continue
                if not ki:
                    continue
                v = known[i]
                if op == "OR":
                    if v == 0:
                        for x in (a, b):
                            if x not in known: known[x] = 0; changed = True
                    continue
                if op == "XOR":
                    if ka and not kb: known[b] = v ^ known[a]; changed = True
                    elif kb and not ka: known[a] = v ^ known[b]; changed = True
                    elif not ka and not kb:
                        # xorshift pattern: b = SH(a, k)
                        nb = nodes[b]
                        if nb[0] == "uni" and nb[1] in ("SHL", "SHR") and nb[2] == a:
                            known[a] = inv_xorshift(v, nb[3], nb[1] == "SHL"); changed = True
                        na = nodes[a]
                        if na[0] == "uni" and na[1] in ("SHL", "SHR") and na[2] == b:
                            known[b] = inv_xorshift(v, na[3], na[1] == "SHL"); changed = True
                elif op == "ADD":
                    if ka and not kb: known[b] = (v - known[a]) & M; changed = True
                    elif kb and not ka: known[a] = (v - known[b]) & M; changed = True
                elif op == "SUB":
                    if kb and not ka: known[a] = (v + known[b]) & M; changed = True
                    elif ka and not kb: known[b] = (known[a] - v) & M; changed = True
                elif op == "MUL":
                    if kb and not ka and known[b] & 1: known[a] = (v * pow(known[b], -1, 1 << 64)) & M; changed = True
                    elif ka and not kb and known[a] & 1: known[b] = (v * pow(known[a], -1, 1 << 64)) & M; changed = True
            else:
                _, op, a, k = n
                if i not in known:
                    if a in known:
                        known[i] = UNI[op](known[a], k); changed = True
                    continue
                if a in known:
                    continue
                v = known[i]
                if op == "ROL": known[a] = ror(v, k); changed = True
                elif op == "ROR": known[a] = rol(v, k); changed = True
        if all(x in known for x in inputs):
            break
    if not all(x in known for x in inputs):
        return None
    invals = [known[x] for x in inputs]
    val = evaluate(nodes, invals)
    if val[accn] != 0:
        return None
    return invals


def classify(info, prog):
    """Return candidate semantic maps for the inferred opcodes."""
    codes = info["codes"]
    rr = sorted(n for c, (n, f) in codes.items() if n.startswith("N") and f == ("r", "r"))
    ri = sorted(n for c, (n, f) in codes.items() if n.startswith("N") and len(f) == 2 and f[0] == "r" and f[1].startswith("i"))
    other = [n for c, (n, f) in codes.items() if n.startswith("N") and n not in rr and n not in ri]
    acc = info["acc"]
    # OR: op with dst == acc
    or_ops = {n for p, n, a in prog if n in rr and a[0] == acc}
    # MOV: op whose dst is undefined at first use
    defined = set()
    mov_votes = {}
    consts = {}
    lastc = {}
    for p, n, a in prog:
        if n in ("LOAD", "MOVI"):
            if n == "MOVI": lastc[a[0]] = a[1]
            else: lastc.pop(a[0], None)
            defined.add(a[0]); continue
        if n in rr:
            if a[0] not in defined: mov_votes[n] = mov_votes.get(n, 0) + 1
            if a[1] in lastc: consts.setdefault(n, []).append(lastc[a[1]])
            defined.add(a[0]); lastc.pop(a[0], None)
        elif n in ri:
            lastc.pop(a[0], None)
    return rr, ri, other, or_ops, mov_votes, consts


def candidates(info, prog):
    rr, ri, other, or_ops, mov_votes, consts = classify(info, prog)
    if other:
        return []
    # temps: ri op applied to a register right after MOV -> shift ; else rotate
    out = []
    roles_rr = ["MOV", "XOR", "OR", "ADD", "SUB", "MUL"]
    for perm in itertools.permutations(roles_rr, len(rr)):
        sem = dict(zip(rr, perm))
        # constraints
        if any(sem[n] != "OR" for n in or_ops) and or_ops:
            if not all(sem[n] == "OR" for n in or_ops): continue
        if "OR" in perm and sem_inv(sem, "OR") not in or_ops: continue
        mul = sem_inv(sem, "MUL")
        if mul and consts.get(mul) and not all(c & 1 for c in consts[mul]): continue
        mv = sem_inv(sem, "MOV")
        if mov_votes and mv not in mov_votes: continue
        for rperm in itertools.product(["SHL", "SHR", "ROL", "ROR"], repeat=len(ri)):
            s2 = dict(sem); s2.update(zip(ri, rperm))
            out.append(s2)
    return out


def sem_inv(sem, role):
    for k, v in sem.items():
        if v == role: return k
    return None


def printable(bs):
    return all(32 <= c < 127 for c in bs)


def solve(fw, verbose=False, want_all=False):
    t = time.time()
    results = []
    for info, prog in decode_all(fw):
      for sem in candidates(info, prog):
        ss = build_ssa(info, prog, sem)
        if ss is None: continue
        nodes, accn, inputs = ss
        if accn is None: continue
        invals = solve_ssa(nodes, accn, inputs)
        if invals is None: continue
        for endian in ("little", "big"):
            key = b"".join(v.to_bytes(8, endian) for v in invals)
            if printable(key):
                results.append((key, sem, endian))
                if not want_all and key.startswith(b"n26{") and key.endswith(b"}"):
                    if verbose: print("time", time.time() - t)
                    return results
    if verbose: print("time", time.time() - t)
    return results


if __name__ == "__main__":
    # usage: python3 -I solver.py practice.txt   (lines of "<seed> <firmware-hex>", from PRACTICE <seed>)
    ok = 0
    lines = [l.split() for l in open(sys.argv[1]) if l.strip()]
    for seed, hx in lines:
        t = time.time()
        res = solve(bytes.fromhex(hx))
        key = next((k for k, _, _ in res if k.startswith(b"n26{")), None)
        ok += key is not None
        print(seed, round(time.time() - t, 2), key)
    print(f"solved {ok}/{len(lines)}")
