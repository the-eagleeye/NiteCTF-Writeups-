"""N26-Z firmware decoder: recovers the per-instance prefix-code instruction encoding.

Instruction = opcode (prefix code, 3..6 bits) + operands.
Operand widths: r=3 bits, i6=6, i8=8, i64=64, a16=16 (absolute bit address).
"""
import os
import sys, re, time
sys.setrecursionlimit(1000000)

MSG = b"N26-Z READY\nKEY? "
W = {"r": 3, "i6": 6, "i8": 8, "i64": 64, "a16": 16}
LENS = (3, 4, 5, 6)


def bits(b):
    return "".join(f"{x:08b}" for x in b)


def enc(op, t):
    return "".join(op + f"{c:08b}" for c in t)


def prefix_free(codes):
    cs = list(codes)
    return all(not (x != y and y.startswith(x)) for x in cs for y in cs)


def base_codes(B):
    """Find OUT, HALT, MOVI, IN, PACK, STORE, LOAD codes from the fixed program skeleton."""
    w = None
    for ww in range(8, 20):
        if all(B[i*ww+ww-8:i*ww+ww] == f"{c:08b}" and B[i*ww:i*ww+ww-8] == B[0:ww-8] for i, c in enumerate(MSG)):
            w = ww; break
    o_out = B[:w-8]
    a = B.index(enc(o_out, b"WELCOME\n")); b = B.index(enc(o_out, b"DENIED\n"))
    halt = B[a+8*w:b]
    p0 = 17 * w
    sols = []
    for lm in LENS:
        o_movi = B[p0:p0+lm]
        r0 = B[p0+lm:p0+lm+3]
        if B[p0+lm+3:p0+lm+67] != "0"*64:
            continue
        body = p0 + lm + 67
        for li in LENS:
            o_in = B[body:body+li]
            rT = B[body+li:body+li+3]
            for lp in LENS:
                o_pk = B[body+li+3:body+li+3+lp]
                q = body + li + 3 + lp
                if B[q:q+3] != r0 or B[q+3:q+6] != rT:
                    continue
                unit_len = li + 3 + lp + 6
                for le in LENS:
                    # verify 4 sections
                    pos = p0; ok = True; regs = []; addrs = []; o_st = None
                    for sec in range(4):
                        if not B.startswith(o_movi, pos) or B[pos+lm+3:pos+lm+67] != "0"*64:
                            ok = False; break
                        rA = B[pos+lm:pos+lm+3]; regs.append(rA)
                        pos += lm + 67
                        for k in range(8):
                            if B[pos:pos+li] != o_in or B[pos+li:pos+li+3] != rT or B[pos+li+3:pos+li+3+lp] != o_pk \
                                    or B[pos+li+3+lp:pos+li+6+lp] != rA or B[pos+li+6+lp:pos+li+9+lp] != rT:
                                ok = False; break
                            pos += unit_len
                        if not ok: break
                        st = B[pos:pos+le]
                        if o_st is None: o_st = st
                        if st != o_st or B[pos+le:pos+le+3] != rA:
                            ok = False; break
                        addrs.append(int(B[pos+le+3:pos+le+11], 2))
                        pos += le + 11
                    if not ok: continue
                    if not B.startswith(o_movi, pos) or B[pos+lm+3:pos+lm+67] != "0"*64:
                        continue
                    acc = int(B[pos+lm:pos+lm+3], 2)
                    tpos = pos + lm + 67
                    codes = {o_out: ("OUT", ("i8",)), halt: ("HALT", ()), o_movi: ("MOVI", ("r", "i64")),
                             o_in: ("IN", ("r",)), o_pk: ("PACK", ("r", "r")), o_st: ("STORE", ("r", "i8"))}
                    if len(codes) != 6 or not prefix_free(codes):
                        continue
                    # LOAD at tail start
                    for ll in LENS:
                        c = B[tpos:tpos+ll]
                        if int(B[tpos+ll+3:tpos+ll+11], 2) in addrs and c not in codes:
                            cd = dict(codes); cd[c] = ("LOAD", ("r", "i8"))
                            if prefix_free(cd):
                                sols.append(dict(codes=cd, tpos=tpos, a=a, b=b, addrs=addrs, acc=acc,
                                                 regs=[int(r, 2) for r in regs], rT=int(rT, 2)))
    return sols


FMTS = [("r", "r"), ("r", "i6"), ("r",)]


def infer(B, info, maxnew_range=range(3, 14), nodes_limit=400000, deadline=None):
    """DFS for the remaining opcodes; returns (codes, prog) parsing tail exactly up to the final branch."""
    a, b, tpos = info["a"], info["b"], info["tpos"]
    for maxnew in maxnew_range:
        codes = dict(info["codes"])
        found = []
        cnt = [0]

        def finish(pos):
            # final branch: op + r + a16 ending exactly at a, target b
            L = a - 16 - 3 - pos
            if L in LENS and int(B[a-16:a], 2) == b:
                c = B[pos:pos+L]
                if not any(c.startswith(x) or x.startswith(c) for x in codes):
                    return c
            # maybe branch code already known
            return None

        def rec(pos, nnew, prog, defined, mem):
            cnt[0] += 1
            if found or cnt[0] > nodes_limit:
                return
            if deadline and time.time() > deadline:
                return
            n0 = len(prog)
            defined = set(defined); mem = set(mem)
            while True:
                if pos >= a - 19 - 6:
                    fc = finish(pos)
                    if fc is not None:
                        cd = dict(codes); cd[fc] = ("JNZ", ("r", "a16"))
                        found.append((cd, list(prog) + [(pos, "JNZ", [int(B[pos+len(fc):pos+len(fc)+3], 2), b])]))
                        return
                if pos >= a - 19:
                    del prog[n0:]; return
                c = None
                for x in codes:
                    if B.startswith(x, pos):
                        c = x; break
                if c is None:
                    break
                name, f = codes[c]
                q = pos + len(c); args = []
                for t in f:
                    args.append(int(B[q:q+W[t]], 2)); q += W[t]
                bad = False
                if name == "LOAD":
                    if args[1] not in mem: bad = True
                    defined.add(args[0])
                elif name == "STORE":
                    if args[0] not in defined: bad = True
                    mem.add(args[1])
                elif name == "MOVI":
                    defined.add(args[0])
                elif name in ("OUT", "HALT", "IN", "PACK"):
                    bad = True
                else:
                    if f == ("r", "r"):
                        if args[1] not in defined: bad = True
                        defined.add(args[0])
                    elif f and f[0] == "r":
                        if args[0] not in defined: bad = True
                if bad:
                    del prog[n0:]; return
                prog.append((pos, name, args))
                pos = q
            if nnew >= maxnew:
                del prog[n0:]; return
            kr = sum(2.0 ** -len(x) for x in codes)
            for L in LENS:
                c = B[pos:pos+L]
                if len(c) < L or any(c.startswith(x) or x.startswith(c) for x in codes):
                    continue
                if kr + 2.0 ** -L > 1.0 + 1e-9:
                    continue
                for f in FMTS:
                    codes[c] = (f"N{nnew}", f)
                    rec(pos, nnew + 1, prog, defined, mem)
                    del codes[c]
                    if found: break
                if found: break
            del prog[n0:]

        rec(tpos, 0, [], set(), set(info["addrs"]))
        if found:
            return found[0]
        if deadline and time.time() > deadline:
            return None
    return None


def decode_all(fw):
    B = bits(fw)
    outs = []
    for info in base_codes(B):
        r = infer(B, info)
        if r:
            codes, prog = r
            info = dict(info); info["codes"] = codes
            outs.append((info, prog))
    outs.sort(key=lambda x: len(x[0]["codes"]))
    return outs


def decode(fw):
    outs = decode_all(fw)
    return outs[0] if outs else None


if __name__ == "__main__":
    # usage: python3 -I decoder.py practice.txt <seed>   -> print the decoded program of one firmware
    fws = {int(a): bytes.fromhex(b) for a, b in (l.split() for l in open(sys.argv[1]) if l.strip())}
    info, prog = decode(fws[int(sys.argv[2])])
    print({c: v for c, v in info["codes"].items()})
    print("key words stored at", info["addrs"], "accumulator r%d" % info["acc"])
    for pos, name, args in prog:
        print(f"{pos:6d}  {name:5s} {args}")
