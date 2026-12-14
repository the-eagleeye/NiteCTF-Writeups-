#!/usr/bin/env python3
"""psx-crawler (niteCTF 2026) - one-file solver.

  python3 -I solve.py crawler.exe                      # talk to the server, collect graves, draw them
  python3 -I solve.py crawler.exe --offline points.json  # redraw from saved points (no network)

1. pull the secrets out of the PS-X EXE: cheat code -> link key, and invert the 16-press check -> K1
2. speak the serial-link protocol directly (COBS + CRC16 frames, BLAKE2s-MAC'd requests)
3. ask for every grave (packet 0x10) and place each one in the graveyard grid like the game does
4. read the pixel text: GTA-VI_B4_PS-X_1N_N1T3 -> nite{gta-vi_b4_ps-x_1n_n1t3}
"""
import hashlib, json, socket, ssl, struct, sys, time

# ------------------------------------------------------------------ 1. static secrets
EXE = open(sys.argv[1], "rb").read()
BIN, BASE = EXE[0x800:], 0x80010000                 # PS-X EXE: 2 KiB header, text loads at 0x80010000
rd = lambda a, n: BIN[a - BASE:a - BASE + n]
w32 = lambda a: struct.unpack("<I", rd(a, 4))[0]
M = 0xFFFFFFFF
rot = lambda x, r: ((x << r) | (x >> (32 - r))) & M
BTN = ["Up", "Down", "Left", "Right", "X", "O", "Start"]

code1 = bytes(a ^ b for a, b in zip(rd(0x800202F8, 12), rd(0x80020304, 12)))      # 12-press cheat code
link_key = hashlib.blake2s(b"CRAWL-DIM-N1" + code1 + rd(0x80020310, 16)).digest()

# FUN_8001632c: 6-round Feistel-like mix of the last 16 button bytes, compared with a constant.
T, PAIRS = 0x8002037C, rd(0x80020370, 12)
C = [w32(0x80020358 + 4 * i) for i in range(6)]
K = lambda p0, p1: struct.unpack("<I", bytes(x ^ y for x, y in zip(rd(T + (p0 & 7) * 4, 4), rd(T + (p1 & 7) * 4, 4))))[0]


def fA(k, c, a):
    t = (k + a) & M; t ^= t >> 15; t = (c * t) & M
    t = rot(t, (k >> 27) | 1); return t ^ (t >> 12)


def fC(k, c, cc):
    v = k ^ 0x5BD1E995; u = (v + cc) & M; u ^= u >> 15
    u = ((c ^ 0x01000193) * u) & M; u = rot(u, (v >> 27) | 1); return u ^ (u >> 12)


x = lambda a, b: w32(a) ^ w32(b)
A, B, Cc, D = x(0x80020348, 0x80020338), x(0x8002034C, 0x8002033C), x(0x80020350, 0x80020340), x(0x80020354, 0x80020344)
for r in reversed(range(6)):            # forward: (A,B,C,D) -> (fA(A)^B, C, fC(C)^D, A); undo it round by round
    k = K(PAIRS[2 * r], PAIRS[2 * r + 1])
    oA, oC = D, B
    A, B, Cc, D = oA, A ^ fA(k, C[r], oA), oC, Cc ^ fC(k, C[r], oC)
hist16 = struct.pack("<4I", A, B, Cc, D)
K1 = hashlib.blake2s(b"CRAWL-DIM-K1" + hist16).digest()
print("cheat code 1:", " ".join(BTN[i] for i in code1))
print("hist16      :", hist16.hex())

# ------------------------------------------------------------------ 2+3. protocol + collection
HOST, PORT = "psxcrawler.challsa.nitectf.com", 1337


def crc16(b):                            # CRC-16/CCITT-FALSE
    c = 0xFFFF
    for v in b:
        c ^= v << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def cobs_enc(b):
    out, blk = bytearray(), bytearray()
    for v in b:
        if v == 0:
            out += bytes([len(blk) + 1]) + blk; blk = bytearray()
        else:
            blk.append(v)
            if len(blk) == 254:
                out += b"\xff" + blk; blk = bytearray()
    return bytes(out + bytes([len(blk) + 1]) + blk)


def cobs_dec(b):
    out, i = bytearray(), 0
    while i < len(b):
        c = b[i]; i += 1
        out += b[i:i + c - 1]; i += c - 1
        if c != 0xFF and i < len(b):
            out.append(0)
    return bytes(out)


def collect(pid="0" * 32):
    s = ssl.create_default_context().wrap_socket(socket.create_connection((HOST, PORT), timeout=15), server_hostname=HOST)
    s.sendall(b"CRAWLER1 " + pid.encode() + b"\n")          # what bridge.py sends first
    buf = b""

    def send(typ, pl):
        body = bytes([typ, len(pl)]) + pl
        s.sendall(cobs_enc(body + struct.pack("<H", crc16(body))) + b"\x00")

    def recv():
        nonlocal buf
        while b"\x00" not in buf:
            buf += s.recv(4096)
        raw, buf = buf.split(b"\x00", 1)
        b = cobs_dec(raw)
        return b[0], b[2:2 + b[1]]

    send(0x01, bytes([3]) + b"CRAWL001")                  # HELLO
    typ, pl = recv(); assert typ == 0x02 and pl[0] == 0
    nonce, seq = pl[1:9], 1

    def req(t):
        nonlocal seq
        mac = hashlib.blake2s(nonce + bytes([t, seq]), digest_size=8, key=link_key).digest()
        send(t, bytes([seq]) + mac)
        seq = (seq + 1) & 0xFF or 1
        return recv()

    req(0x12)                                            # "entered the SecretKeeper room" event
    pts = []
    while True:
        t, pl = req(0x10)                                # "the dead talk" -> one grave
        _, st, gx, gy, dly = struct.unpack("<BBhhH", pl[:8])
        if st == 0:
            pts.append((gx, gy))
        elif st in (2, 3):                               # rate limited: wait as told
            time.sleep((max(dly, 150) + (100 if st == 2 else 0)) / 1000)
        else:
            return pts                                   # status 1: no more graves


if "--offline" in sys.argv:
    pts = json.load(open(sys.argv[sys.argv.index("--offline") + 1]))
else:
    pts = collect()
    json.dump(pts, open("points.json", "w"))
print(len(pts), "graves")

# ------------------------------------------------------------------ 4. place graves like FUN_800165e4/FUN_800167d0
def slot(idx, prev, gx, gy):
    h = struct.unpack("<4I", hashlib.blake2s(b"slot" + struct.pack("<H", idx & 0xFFFF), digest_size=16, key=K1).digest())
    v = (((gx & 0xFFFF) | (gy << 16)) & M ^ h[0]) * 0x2C1B3C6D & M
    v = (rot(v ^ (v >> 15), 9) + h[1]) * 0x85EBCA6B & M
    return ((v >> 13 ^ rot(prev, 11) ^ h[2] ^ v) + h[3]) & M


s32 = lambda a: w32(a) - (1 << 32) if w32(a) >> 31 else w32(a)
X0, Y0 = (s32(0x8001C668) >> 12) + 1, (s32(0x8001C66C) >> 12) + 1          # "Old Graveyard" room box
W, H = (s32(0x8001C670) >> 12) - X0, (s32(0x8001C674) >> 12) - Y0
grid, prev = [["."] * W for _ in range(H)], 0x5BD1E995
for i, (gx, gy) in enumerate(pts):
    prev = slot(i, prev, gx, gy)
    grid[(prev >> 16) % H][(prev & 0xFFFF) % W] = "#"
for row in grid:
    print("".join(c * 2 for c in row))
print("\nread it, lowercase it:  nite{gta-vi_b4_ps-x_1n_n1t3}")
