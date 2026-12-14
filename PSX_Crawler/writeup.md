---
title: "psx-crawler"
ctf: "niteCTF 2026"
date: 2026-12-13
category: reverse
difficulty: hard
points: 50
flag_format: "nite{...} (lowercase)"
---

# psx-crawler

> *Crawler Is Now On The PlayStation1!!!* — *"There was a graveyard where now there is an igloo."*

## TL;DR

The handout is a **PlayStation 1** dungeon crawler (`crawler.exe`, MIPS R3000) plus a bridge that connects the console's serial port to the challenge server. The `flag{…}` inside the binary is a decoy. The game says so itself.

The real flag is **pixel art drawn by 155 graves** that the server sends, one per kill. Two client-side secrets stand between a player and that picture:
1. **`link_key`**, needed to MAC requests to the server. It comes from a 12-press cheat code that the binary stores as two XORed tables.
2. **`K1`**, needed to turn the server's opaque coordinates into grid cells. It comes from a 16-byte input history that a **6-round Feistel check** accepts. Feistel networks can be inverted without inverting their round functions, so the accepted history falls out directly.

I didn't use the emulator. I rebuilt the serial protocol in Python, collected the graves, replayed the placement hash and read `GTA-VI_B4_PS-X_1N_N1T3` → `nite{gta-vi_b4_ps-x_1n_n1t3}`.

---

## 1. Triage

```
crawler.exe          "PS-X EXE" magic, 0x800-byte header, then raw MIPS code
bridge/bridge.py     python3 bridge.py --link tcp://127.0.0.1:6699 --server HOST:1337
README.md            "use PCSX-Redux, enable SIO1 server + client"
```

The intended setup is the PCSX-Redux emulator, with its second serial port (SIO1) connected through `bridge.py` to the server, and someone playing the game. I decided on the opposite approach early: **work out what the game sends, then send it myself.** A script doesn't need to dodge skeletons, and it can be rerun.

`strings` showed the story:

```
SecretKeeper
I assume if you are capable enough to reach my hidden place, you deserve to know about the secret.
flag{s3cr3t_th4t_l13s}
But that too was incorrect.
Although I've heard that the dead talk in this land, maybe that can help you in some way.
...how they speak of the Secret in the Old Graveyard...
```

The game says the `flag{…}` string is wrong. The real leads are **"the dead talk"** and **"the Old Graveyard"**, which matches the challenge text: *a graveyard where now there is an igloo*. Something about graves is the channel.

---

## 2. Background

### 2.1 PS-X EXE and MIPS `$gp`

A PS-X EXE is a 2 KiB header (entry point, load address, size) followed by raw code. This one loads at `0x80010000` with entry point `0x8001a6a8`.

MIPS code reaches global variables relative to the **global pointer** register `$gp` (`lw v0, -0x7ff0(gp)`). A decompiler that doesn't know `$gp` shows every global as `*(gp - 0x7ff0)`. The header's `gp` field is 0 here. The program sets `gp` itself in its first two instructions:

```
8001a6a8  lui   gp, 0x800a
8001a6ac  addiu gp, gp, -0x1060        → gp = 0x8009efa0
```

So the fix in Ghidra is to set `gp = 0x8009efa0` as a register value over the whole program. After that, every global gets a name.

### 2.2 Serial framing: COBS + CRC

A serial line is a byte stream with no packet boundaries. **COBS** (Consistent Overhead Byte Stuffing) rewrites a packet so it contains no `0x00` bytes; a `0x00` then marks the end of each frame. Each COBS block begins with a byte giving the distance to the next zero. A **CRC-16** detects corrupted frames. Neither one provides security.

### 2.3 Keyed BLAKE2s as a MAC, and nonces

BLAKE2s accepts a key, which turns it into a MAC with no HMAC wrapper. The server sends a fresh **nonce** in its HELLO reply, and every request carries `MAC(key, nonce ‖ type ‖ seq)`. A captured request can't be replayed in a different session, and without the key you can't make one at all.

### 2.4 Feistel networks

A Feistel round takes a state `(L, R)`, outputs `(R, L ⊕ f(R))`, and inverts as `L = R' ⊕ f(L')`, `R = L'`. **`f` never needs to be inverted.** It can be any hash-like mixing function. The structure is invertible by construction, which is why it's used in block ciphers like DES. It also means a Feistel network is a bad way to make a *one-way* check.

---

## 3. Following "the dead talk"

With `gp` set, the per-frame update function `FUN_80013070` became readable:
- **killing an enemy** queues serial **packet `0x10`**;
- the server answers with **packet `0x11`** carrying `(status, x, y, delay)`, one "grave";
- the game places a grave marker in the **Old Graveyard** room, at a cell computed from `(x, y)` (`FUN_800165e4` / `FUN_800167d0`).

So the graves are a picture, and the server hands them out one per kill. Two questions remain:
1. **Can I ask the server for graves?** Requests are MAC'd with `link_key`, which doesn't exist when the game starts.
2. **Where does each grave go?** The coordinates are signed 16-bit values spread all over (left panel of the final figure). The game *hashes* them into cells with a second key, `K1`.

Both keys are derived on the client from gameplay secrets:

![Where the two keys come from](images/fig1_keys.png)

---

## 4. Secret 1: the cheat code and `link_key`

`FUN_80016730` derives the link key:

```
link_key = BLAKE2s( "CRAWL-DIM-N1" ‖ code1 ‖ salt16 )        salt16 = 16 bytes @ 0x80020310
```

`code1` is the 12-press cheat code. It isn't stored in plain form: the binary keeps two 12-byte tables, and the code is their XOR. That's enough to hide it from `strings` and from a casual hex dump, and no more:

```
@0x800202f8 = ce 0b 4f 70 6c 3a dc 72 2e 2e a2 10
@0x80020304 = c8 0f 4e 76 6d 3a dc 72 2a 2b a3 10
XOR         = 06 04 01 06 01 00 00 00 04 05 01 00
            = Start X Down Start Down Up Up Up X O Down Up       (button order: Up Down Left Right X O Start)
```

Entering this code also moves the player into the hidden **SecretKeeper** room, which sends an event packet **`0x12`**. My client sends that event once before asking for graves, the same as the game would.

---

## 5. Secret 2: the history check and `K1`

### 5.1 What the game checks

Every button press shifts a **16-entry input history** and appends one byte, `FUN_8001630c(button, state)`, computed from the pressed button and a state byte. The history lives in slots 14–29 of a small store that is kept **masked and permuted** in the PS1 scratchpad RAM (`0x1f800000`, via `FUN_80015e98` / `FUN_80015f20`), clearly to stop people from finding it with memory scanners. (The same store also holds the derived keys.)

Once at least 16 presses have been recorded, the game unmasks the 16 entries into a buffer and calls `FUN_8001632c`. If that returns true, it derives (in `FUN_80016504`)

```
K1 = BLAKE2s( "CRAWL-DIM-K1" ‖ hist16 )
```

and stores it, also masked.

### 5.2 Brute force? No.

The check takes 16 bytes, which is **128 bits**. Even limited to real button presses, 16 presses of 7 buttons is far too many to try. So **what kind of function is `FUN_8001632c`?** Cleaned up from Ghidra:

```
(A, B, C, D) = hist16 as four little-endian 32-bit words
repeat 6 rounds (r = 0..5):
    k  = table[p₀] ⊕ table[p₁]                         # round key from two table entries
    A', B', C', D' = fA(k, cᵣ, A) ⊕ B,   C,   fC(k, cᵣ, C) ⊕ D,   A
return (A, B, C, D) == target                          # target = two more XORed tables
```

`fA` and `fC` are murmur-style mixers (add, xorshift, multiply, rotate, xorshift). Not invertible on paper, and it doesn't matter, because look at the outputs: **`D' = A` and `B' = C`**. Each round keeps a copy of the inputs it feeds into the round functions. Two Feistel networks are interleaved:

![One round of FUN_8001632c](images/fig2_feistel.png)

### 5.3 Inverting it

Start from the target and undo rounds 5 → 0:

```
A = D'      C = B'      B = A' ⊕ fA(k, cᵣ, A)      D = C' ⊕ fC(k, cᵣ, C)
```

The real trace:

| step | k | A | B | C | D |
|---|---|---|---|---|---|
| target | | `5ab461bb` | `07ef60f9` | `23a44c4a` | `6b1b4566` |
| undo round 5 | `9c1d1388` | `6b1b4566` | `a92d08c6` | `07ef60f9` | `d2cb55e3` |
| undo round 4 | `65d17c84` | `d2cb55e3` | `12438cc6` | `a92d08c6` | `907419b5` |
| undo round 3 | `02296b0c` | `907419b5` | `fa1874d5` | `12438cc6` | `f8cf7288` |
| undo round 2 | `ce7864be` | `f8cf7288` | `9f32ca38` | `fa1874d5` | `a9cd1562` |
| undo round 1 | `9ac0d785` | `a9cd1562` | `48e59e37` | `9f32ca38` | `fbe8d53c` |
| undo round 0 | `55fc4a66` | `fbe8d53c` | `570fbefa` | `48e59e37` | `af633367` |

So `hist16 = 3cd5e8fb fabe0f57 379ee548 673363af` (the words in little-endian byte order). Running the six rounds forward from it gives back `5ab461bb 07ef60f9 23a44c4a 6b1b4566`. ✓

What I never had to work out is **which button presses produce this history**. `K1` depends only on the 16 bytes the check accepts, and those I now have. The "secret input" was only ever a way of reaching a value that the check itself gives away.

---

## 6. Talking to the server without the game

### 6.1 The frame format

From `FUN_800176b0` (the link layer):

```
frame   = COBS( type ‖ len ‖ payload ‖ CRC16-CCITT-FALSE(type‖len‖payload), little-endian ) ‖ 00
HELLO   → 01 [03 "CRAWL001"]                ← 02 [00 nonce(8)]
request → type [seq ‖ MAC]                  MAC = BLAKE2s(key=link_key, nonce‖type‖seq), 8-byte output
```

A worked HELLO, byte for byte:

```
body   01 09 03 43 52 41 57 4c 30 30 31                 type=01, len=9, payload = 03 "CRAWL001"
crc    2a67  → appended little-endian: 67 2a
COBS   0e 01 09 03 43 52 41 57 4c 30 30 31 67 2a 00     (no zeros inside → one block, length byte 0x0e)
```

The MAC uses BLAKE2s with `digest_size=8`. That is a parameter of BLAKE2, not a truncation of the 32-byte output, so it gives different bytes. Getting this wrong just yields silent rejections, so it's worth stating.

### 6.2 The collection loop and one quirk

1. HELLO → nonce.
2. Send event `0x12` once (the SecretKeeper visit).
3. Send `0x10` repeatedly. The status in each `0x11` reply means:
   - `0`: a grave, `(x, y)` follows;
   - `2`/`3`: rate limited, wait `delay` ms;
   - `1`: no more graves.

`bridge.py` first sends `CRAWLER1 <32-hex player id>\n`. With a **random** player ID, the server dropped the connection after about a second. With an ID it already knew, such as all zeros, it worked. The grave list is the same in every session, so I used the all-zero ID. Result: **155 graves**.

---

## 7. Placing the graves

The room box comes from the room table in the binary: `x 22..44, y 16..38`, so 23×23 cells. Each grave's cell comes from a **hash chain**:

```
hᵢ   = BLAKE2s(key=K1, "slot" ‖ i as u16), 16-byte output  → four words h₀..h₃
v    = (((x & 0xffff) | y << 16) ⊕ h₀) · 0x2c1b3c6d
v    = (rotl(v ⊕ v≫15, 9) + h₁) · 0x85ebca6b
slotᵢ = ((v≫13 ⊕ rotl(slotᵢ₋₁, 11) ⊕ h₂ ⊕ v) + h₃)          slot₋₁ = 0x5bd1e995
cell = column (slot & 0xffff) mod 23,  row (slot ≫ 16) mod 23
```

First grave, as a worked example: `(x, y) = (−30489, −2458)`, `h = 63a7b147 3b0019e7 8936ecef 4fe0d6e2`, which gives `slot₀ = 0x000c0011`, so column 17, row 12.

Two consequences of this design:
- **Without `K1`, the coordinates are meaningless.** The server never sends cells, only inputs to a keyed hash.
- **Order matters.** Each slot depends on the previous one, so graves must be placed in the order received. Shuffling them destroys the picture as completely as a wrong key does.

![Raw coordinates, wrong key, right key](images/fig3_graves.png)

The figure doubles as the **negative control**. With a wrong `K1` (the history all zeros) the graves land as noise. With the recovered `K1` they spell text. There's a quieter check too: with the right key the 155 graves fall on **155 distinct cells**, with no collisions. With the wrong key they cover only **137**, close to the ≈134 expected from 155 random throws into 529 cells. Designed placement doesn't collide; random placement does.

Read row by row: `GTA-VI` / `_B4_PS` / `-X_1N_` / `N1T3`, so `GTA-VI_B4_PS-X_1N_N1T3`, lowercased as the challenge asks:

```
nite{gta-vi_b4_ps-x_1n_n1t3}
```

"GTA VI before PS-X in nite": the PS1 got its own crawler before we got GTA VI.

---

## 8. The defender's view

| Design choice | Problem | Better |
|---|---|---|
| Secrets (`code1`, target constant) stored as XORed table pairs | XOR with a second table in the same binary hides nothing | there are no client-side secrets; move the decision to the server |
| Gate with an **invertible** check (Feistel) | the accepted input can be computed backwards in microseconds | compare a one-way hash (`H(hist16) == stored`). The 128-bit preimage is then out of reach, though a short button sequence could still be brute-forced |
| Server trusts any client holding `link_key` | the key is derivable from the binary | have the server check game progress itself, e.g. kills validated by server-side state |
| Masked, permuted history in scratchpad | stops memory scanners, not static analysis | fine as anti-cheat friction, not as a secret |

## 9. Takeaways

- **Fix the platform basics first.** On MIPS, set `$gp` everywhere, using the value from the entry code if the header doesn't have it. Half the "obfuscation" was the decompiler missing that.
- **A flag found with `strings` is a hint, not an answer.** Here the lore lines pointed the way.
- **Skip the emulator when the protocol is small.** COBS + CRC + one MAC is an afternoon of Python, and it's scriptable and repeatable.
- **Recognise the Feistel shape.** If round outputs contain copies of round inputs, invert round by round. The round functions can stay black boxes.
- **Ask what the secret is actually used for.** I needed `K1`, not the button sequence. When the key derives from a value that the check confirms, inverting the check is enough.
- **Order-chained hashes need the original order.** Replay placement exactly as the client does.
- **Always run a negative control.** A wrong key giving noise, plus the collision count, confirms the picture isn't a lucky pattern.

## Appendix

`scripts/solve.py` is one file from `crawler.exe` to the picture: static secrets → protocol → collection → placement. It has an `--offline points.json` mode that redraws from the 155 saved graves without using the network. Reverse-engineered functions: `FUN_800107d4` (main), `FUN_80013070` (frame update), `FUN_800176b0` (link layer), `FUN_80016730` (`link_key`), `FUN_8001632c` (history check), `FUN_80016504` (`K1`), `FUN_800165e4`/`FUN_800167d0` (placement).

References:
- S. Cheshire, M. Baker, *Consistent Overhead Byte Stuffing*, 1999
- J.-P. Aumasson et al., *BLAKE2: simpler, smaller, fast as MD5* (keyed mode), 2013
- H. Feistel, *Cryptography and Computer Privacy*, Scientific American, 1973
- PSn00bSDK / PS-X EXE format notes (psx-spx)
