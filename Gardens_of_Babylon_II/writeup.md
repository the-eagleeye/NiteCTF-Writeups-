---
title: "The Gardens of Babylon II"
ctf: "niteCTF 2026"
date: 2026-12-13
category: reverse
difficulty: hard
points: 50
flag_format: "nite{...}"
---

# The Gardens of Babylon II

> *last year the dahaka devoured everyone who came after him, all but one…*

## TL;DR

The service sends firmware, as hex, for an invented CPU called **N26-Z**. The firmware reads a 32-byte key and prints `WELCOME` or `DENIED`. The catch: **the instruction encoding is re-randomised for every firmware** (opcode bit patterns, opcode lengths and register numbers). `RUN` gives 6 fresh firmwares with 20 seconds each.

You can't reverse one binary by hand here. The job is to write a program that **learns an unknown instruction set from a single program** and then inverts that program. What makes it possible is that everything *except the encoding* stays the same between firmwares:
1. **Known plaintext:** the printed strings and the fixed key-reading loop reveal 7 opcodes for free.
2. **Constraint search:** a depth-first parse recovers the remaining 9 opcodes. Prefix-code rules, data-flow rules and one exact landing point prune it hard.
3. **Semantics from usage:** how an opcode is used gives away what it does (OR, MOV, MUL, SHR/XOR, ROL). The expected key format settles the rest.
4. **Running the check backwards:** every step is invertible, so propagating "accumulator = 0" backwards gives the key.

Results: 60/60 practice firmwares solved offline (median 0.014 s each) and 6/6 live. Flag: `nite{1_r34d_4_t0ngu3_th4t_d13d_w1th_m3}`.

---

## 1. The service

```
> HELP
N26-Z firmware family. Each instance is a firmware image (hex) for the same machine, but the
instruction encoding is re-randomized per instance. The firmware prints 'N26-Z READY\nKEY? ', reads a
32-byte key from the UART and prints WELCOME if it is right, else DENIED. Recover the key.
  PRACTICE <seed>        get the firmware for a practice seed (0..4294967295), unlimited
  CHECK <seed> <key>     check a practice key
  RUN                    6 fresh instances, 20 seconds each. Solve all of them for the flag.
```

There's no binary, no manual and no example disassembly, only hex. Two features turn this from impossible into a research problem:
- **`PRACTICE`**, which gives unlimited samples (I saved 60 and later tested 150 more);
- **`CHECK`**, a free correctness oracle for those samples.

## 2. Background

### 2.1 Instruction encodings are prefix codes

A CPU decodes a bit stream into instructions. With **variable-length opcodes**, the decoder must always know where an opcode ends. That works when no opcode is a prefix of another (a **prefix code**, like Huffman codes). Then reading bits left to right is unambiguous.

A prefix code with lengths `ℓᵢ` must satisfy the **Kraft inequality**:

```
Σ 2^(−ℓᵢ)  ≤  1
```

Each 3-bit code uses up 1/8 of the "code space", each 6-bit code 1/64. If the sum is below 1, some bit patterns are **not valid opcodes at all**. In seed 1, the 16 codes add up to **0.828**, so about 17% of all bit patterns are invalid at any instruction boundary. That matters later: a wrong parse soon runs into an invalid pattern.

### 2.2 Why randomising the encoding doesn't hide the program

Randomising the encoding is a substitution cipher on the instruction set. Like any substitution cipher, it falls to **known plaintext** and **structure**:
- the program's *behaviour* is fixed: print a known banner, read 32 bytes, check, print one of two known strings;
- the *operand formats* are fixed (I checked by comparing seeds): register = 3 bits, shift = 6, address = 8, immediate = 64, jump target = 16-bit absolute **bit** offset.

### 2.3 Invertible arithmetic modulo 2⁶⁴

The check is straight-line 64-bit arithmetic. To run it backwards, each step must be invertible:

| operation | inverse | why |
|---|---|---|
| `x ⊕ c`, `x + c`, `x − c` | `⊕ c`, `− c`, `+ c` | group operations |
| `x · c` with **odd** `c` | `· c⁻¹ mod 2⁶⁴` | odd numbers are units mod 2⁶⁴ |
| `rotl(x, k)` | `rotr(x, k)` | a permutation of bit positions |
| `x ⊕ (x ≫ k)` (xorshift) | iterate `y ← v ⊕ (y ≫ k)` | the top `k` bits are unchanged; each iteration fixes `k` more |
| `x ⊕ f(y)` with `y` known | `⊕ f(y)` | Feistel principle: `f` itself need not be invertible |
| `a ∣ b = 0` | `a = b = 0` | the only way an OR can be zero |

OR is not invertible in general, but **"OR equals zero"** is, and that is exactly the condition this check accepts.

---

## 3. Reading bits, not bytes

As hex, every firmware looked like noise, and the first bytes differed completely between seeds. But a variable-length, non-byte-aligned encoding *should* look like noise when read in bytes. The way in is to ask **what must be at the start of the program**:

> The firmware's first visible effect is printing `N26-Z READY\nKEY? `, which is 17 characters. The most likely code is 17 "output immediate byte" instructions in a row: `OUT 'N'; OUT '2'; …`

If `OUT` is a `(w − 8)`-bit opcode followed by an 8-bit character, the first `17·w` bits are **17 copies of the same opcode, each followed by the next banner byte**. That is a hypothesis that can be tested for every `w`:

```python
for w in range(8, 20):
    if all(B[i*w + w-8 : i*w + w] == f"{c:08b}" and B[i*w : i*w + w-8] == B[:w-8]
           for i, c in enumerate(b"N26-Z READY\nKEY? ")):
        OUT = B[:w-8]; break
```

Exactly one `w` matched in every firmware. For seed 1 it is `w = 11`, so `OUT = 101`:

![Seed 1 firmware layout, and the first four instructions bit by bit](images/fig1_layout.png)

From this I learned that **opcodes are variable-length and not byte-aligned**, and got one opcode. The same trick then gives `HALT`: encode `WELCOME\n` and `DENIED\n` as `OUT` sequences, find them, and **the bits between the end of `WELCOME\n` and the start of `DENIED\n` must be `HALT`**.

Across 60 seeds `OUT` took 47 different bit patterns, and opcode lengths ranged from 3 to 6 bits (173 / 282 / 224 / 281 codes of length 3 / 4 / 5 / 6). So the randomisation really does cover both the patterns and the lengths.

---

## 4. The key reader: a skeleton that is always the same

After the banner, every firmware showed **runs of 64 zero bits**: four of them, and one more later. A 64-bit field of zeros is a 64-bit immediate `0`, so `MOVI reg, 0`. Between the runs there was a short unit repeated exactly **8** times.

32 key bytes as four 64-bit words, 8 bytes each, gives this hypothesis:

```
4 × { MOVI rA, 0
      8 × { IN rT ; PACK rA, rT }        ← shift one key byte into rA
      STORE rA, [addr8] }
MOVI acc, 0                              ← the fifth zero run
<the check>                              ← the "tail"
JNZ acc, DENIED ; OUT "WELCOME\n" ; HALT ; OUT "DENIED\n" ; HALT
```

`base_codes()` tries every length combination (3–6 bits) for `MOVI`, `IN`, `PACK` and `STORE`. It keeps the combinations where all four sections line up exactly, the register fields are consistent, and the codes still form a prefix code. The tail must start by reading the key back, so its first instruction is `LOAD r, [one of the 4 stored addresses]`, which gives `LOAD`.

**Result: 7 opcodes, the 4 key addresses and the accumulator register, before any real reversing.**

Seed 1: `OUT=101  HALT=10000  MOVI=1111  IN=011  PACK=110111  STORE=111011  LOAD=010`; key words at `[176, 180, 235, 137]`; accumulator `r1`; the tail spans bits 1186 → 6488.

---

## 5. Parsing an unknown language: constraint search

### 5.1 The problem

The tail is about 5,300 bits. It contains the 7 known opcodes plus about **9 unknown ones**. Their bit patterns, lengths (3–6) and operand formats are all unknown. The formats seen in other ops are `(r, r)`, `(r, i6)`, `(r)` and `(r, a16)` for the final jump.

Brute force over all assignments is hopeless. A **left-to-right parse with backtracking** is not:

```
rec(pos):
    while the bits at pos start with a known opcode: parse its operands, check rules, advance
    otherwise: try each length L ∈ {3..6} and each format f:
                   declare B[pos:pos+L] a NEW opcode with format f; rec(pos); undo
```

### 5.2 What prunes it

Each rule comes from something that must be true of a real program:

| Rule | Why it must hold | Effect |
|---|---|---|
| **Prefix-free + Kraft ≤ 1** | the real CPU can decode it | a new code can't overlap an existing one; the code space can't overflow |
| **Define before use** | straight-line code: a register is written before it is read | a misaligned parse soon "reads" an unwritten register |
| **`LOAD` only from stored addresses** | memory holds only the key words and intermediate results | a wrong parse finds random 8-bit addresses |
| **No `IN`/`OUT`/`HALT`/`PACK` in the tail** | the check doesn't do I/O | removes a large class of misparses |
| **Exact landing** | the parse must end at `JNZ acc, <offset of DENIED>`, immediately before `WELCOME` | a wrong guess anywhere shifts every later boundary |
| **Iterative deepening** on the number of new opcodes | the real ISA is small | finds the smallest consistent instruction set first |

**Exact landing** is what makes the search converge. A mistake early in the tail shifts every boundary after it, and the parse almost never ends on that exact bit offset with that exact target. So the parser doesn't need to know what the ops *do* to know it has found the right *grammar*.

Measured on the 60 practice firmwares: the search makes a median of **2,800** recursive calls (min 451, max 79,382). The full solve, parse plus semantics plus inversion, takes a **median of 0.014 s** (worst case 2.1 s).

### 5.3 Two dead ends that improved the model

1. **The `(r, i8)` format.** My first search also allowed an 8-bit immediate. It "solved" most seeds and failed on a few, with parses that looked plausible but were wrong. Comparing the raw bits of the shift and rotate instructions across seeds showed that the amount is *always* 6 bits. Removing `(r, i8)` fixed every failure. **Allowing extra freedom in a search is not harmless: it lets wrong answers pass.**
2. **Several skeleton decodes.** In a 150-seed sweep, seed 1029 failed. Its key-reader section admitted **two** valid base decodes, and my code only tried the first. Among the 60 saved seeds, 7 have several base decodes, and in 6 of them the first one is a dead end. The fix is to try all of them (the dashed arrow in the pipeline below).

![Solver pipeline](images/fig2_pipeline.png)

### 5.4 Seed 1, parsed

```
codes: 101=OUT 10000=HALT 1111=MOVI 011=IN 110111=PACK 111011=STORE 010=LOAD
       11100=N0(r,r) 00000=N1(r,i6) 001011=N2(r,r) 1100=N3(r,i6) 1001=N4(r,r)
       110101=N5(r,r) 0011=N6(r,r) 10001=N7(r,r) 111010=JNZ(r,a16)        Kraft sum = 0.828

  1186  LOAD r7,[137]    1200  N0 r2,r7     1211  N0 r0,r2     1222  N1 r0,22
  1236  N2   r2,r0       1248  N3 r2,21     1261  N3 r2,40     1274  LOAD r5,[176]
  …                                                       (230 instructions in total)
  6477  N7   r1,r7       6488  JNZ r1, 6606                  ← 6606 = where "DENIED\n" starts
```

---

## 6. What do N0…N7 do? Reading meaning from usage

The parser gives syntax only. Opcode usage in the tail of seed 1: `N2` ×54, `MOVI` ×41, `N0` ×33, `LOAD` ×32, `STORE` ×18, `N3` ×14, `N1` ×13, `N5` ×9, `N4` ×6, `N6` ×5, `N7` ×4, `JNZ` ×1.

Each clue below comes from asking *"what would this op have to be for this code to make sense?"*:

| Observation | Conclusion |
|---|---|
| `N7` only ever writes the accumulator `r1`, 4 times, just before the `JNZ` | **OR**: the check accumulates "differences" |
| `N0` (r,r) often writes a register **not yet written inside the check** | **MOV**: you don't add to a register that holds garbage |
| `N5` always uses a constant loaded by `MOVI` right before, and that constant is **always odd** | **MUL**: odd so it stays invertible |
| `N0 t,x ; N1 t,k ; N2 x,t` keeps repeating | `t = x; t ⋄= k; x ⋆= t`: the **xorshift** idiom, so N1 = **SHR** and N2 = **XOR** |
| the other `(r, i6)` op, `N3` | **ROL** (amounts such as 21 and 40 appear back to back: two rotates) |
| `N4`, `N6` remain | ADD and SUB in some order |

The xorshift and rotate clues are how *I* understood the code. The solver only encodes the three robust clues as hard filters: OR is the op that writes the accumulator, MOV is among the ops that write a fresh register, and MUL only ever sees odd constants. It then enumerates the rest. The six `(r,r)` ops have 6! role orders, and each of the two `(r,i6)` ops may be SHL/SHR/ROL/ROR: **11,520 assignments**, cut by the filters to **96** for seed 1 (median 96, max 192 over the 60 seeds). Each candidate is solved (section 7). A wrong one either fails to propagate or yields random bytes. The solver keeps the key that is printable and matches **`n26{…}`**, trying both byte orders.

Seed 1: `N0=MOV N1=SHR N2=XOR N3=ROL N4=SUB N5=MUL N6=ADD N7=OR`. Now the program reads as code:

```
LOAD r7,[137]; MOV r2,r7; MOV r0,r2; SHR r0,22; XOR r2,r0      ; r2 = w137 ^ (w137 >> 22)
ROL r2,21; ROL r2,40; LOAD r5,[176]; XOR r5,r2; … STORE r5,[176] ; w176 ^= f(w137)
…
MOVI r3,C₁; XOR r2,r3; OR r1,r2;  …  MOVI r3,C₄; XOR r7,r3; OR r1,r7;  JNZ r1, DENIED
```

---

## 7. Running the check backwards

### 7.1 What the check really is

With names in place, the structure is clear. The four key words in memory (176, 180, 235, 137) are mixed in place, round after round. The updates have two shapes:
- `A ← g(A)` with `g` invertible (XOR/ADD/SUB/MUL by constants, rotates, xorshifts);
- `A ← A ⊕ f(B)`, where `f` is any mix of operations on *another* word that stays unchanged.

That is an **ARX/Feistel-style network**. The end is a comparison:

```
acc = (W₁ ⊕ C₁) | (W₂ ⊕ C₂) | (W₃ ⊕ C₃) | (W₄ ⊕ C₄)        accept  ⇔  acc = 0  ⇔  Wᵢ = Cᵢ for all i
```

So the **final state is known**. Decryption means walking back through the rounds.

### 7.2 How the solver does it

`solver.py` first executes the tail symbolically and builds an **SSA graph**: every intermediate value is a node (`in`, `const`, `bin op`, `uni op`). Then it propagates values from `acc = 0` until nothing changes:
- **backwards** through invertible nodes: if a node's output is known and the other operand is known, recover the unknown operand;
- **forwards** through nodes whose inputs are all known. That is how `f(B)` in a Feistel step gets computed once `B` is known, so that `A` can be recovered.

This back-and-forth is exactly how you decrypt a Feistel network: undo the last round, which reveals what the previous round needs, and so on. The core:

```python
if op == "OR"  and v == 0:   known[a] = known[b] = 0
if op == "XOR" and ka:       known[b] = v ^ known[a]
if op == "SUB" and kb:       known[a] = (v + known[b]) & M
if op == "MUL" and kb:       known[a] = v * pow(known[b], -1, 1 << 64) & M     # odd constant
if op == "ROL":              known[a] = ror(v, k)
# XOR(x, SHR(x, k)) with only the result known  ->  inv_xorshift(v, k)
```

The answer is checked by **forward evaluation**: put the recovered inputs into the SSA graph, and `acc` must evaluate to 0.

### 7.3 Two inverses with real numbers

The first 8 key bytes of seed 1 as a little-endian word, through the xorshift `x ^= x >> 22`:

```
x = 667839787b36326e      y = x ^ (x >> 22) = 667838e19bd3d382
invert: z₀ = y                      top 22 bits already right (shifted-in zeros)
        z₁ = y ^ (z₀ >> 22) = 667839787b3055ed      45 top bits right
        z₂ = y ^ (z₁ >> 22) = 667839787b36326e      all 64 right  = x  ✓
```

Each iteration fixes at least 22 more bits, so `⌈64/22⌉ − 1 = 2` iterations are enough.

Multiplication by the odd constant `c = 1282332409535140573` from seed 1: `c⁻¹ mod 2⁶⁴ = 1659087027866719605`, and `(x·c)·c⁻¹ ≡ x`.

### 7.4 Result

```
seed 1  →  n26{x9xf26gk7zx5b4ctzkk6oam89oz}        CHECK 1 n26{…}  →  OK
```

---

## 8. Validate, then race

- **60/60** saved practice firmwares, 3.3 s in total; after the multi-base-decode fix, **210/210** including the 150-seed sweep. Several keys were spot-checked with `CHECK`.
- Live `RUN`:

```
ROUND 1/6 timelimit 20s   FW 89d0ca1b42d8...   OK
ROUND 2/6 timelimit 20s   FW 49c8c91b22d4...   OK
…
ROUND 6/6 timelimit 20s   FW 69ccc99b32d6...   OK

               T H E   D A H A K A   I S   S L A I N

FLAG nite{1_r34d_4_t0ngu3_th4t_d13d_w1th_m3}
```

Each round took 0.02–0.04 s of the 20 s allowed.

*"I read a tongue that died with me"*: a language that is reinvented for every firmware, learned from scratch each time by a program that has never seen it before.

## 9. Takeaways

- **Separate what is randomised from what is fixed.** Here only the encoding changed. Behaviour, strings, structure and operand widths did not, and every fixed property is a constraint.
- **Known plaintext works on instruction sets.** A printed banner gives `OUT`, two known strings give `HALT`, and a known I/O loop gives four more opcodes.
- **Read bits when the bytes look random.** Variable-length, unaligned encodings only make sense at the bit level.
- **A strong end condition makes a search cheap.** "The parse must land exactly on `JNZ acc → DENIED`" turned an exponential guess into a median of 2,800 steps.
- **More freedom in a model can make it worse.** Allowing an `i8` format let wrong parses survive. Fit the model to what the data shows.
- **Meaning comes from usage:** fresh destination → MOV, odd constants → MUL, the accumulator → OR, the xorshift idiom → SHR/XOR.
- **Checks built from invertible steps run backwards.** This includes Feistel steps that use non-invertible functions. Start from the accepting state and propagate.
- **Sweep many seeds before the timed run.** The one real bug showed up in a 150-seed sweep, not in the 20-second race.

## Appendix

`scripts/`:
- `decoder.py` (sections 3–5): `python3 -I decoder.py practice_60.txt 1` prints the parse of seed 1.
- `solver.py` (sections 6–7): `python3 -I solver.py practice_60.txt` → `solved 60/60`.
- `client.py`: TLS line I/O.
- `run.py`: the live race.
- `practice_60.txt`: the saved firmwares.

References:
- L. Kraft (1949) and B. McMillan (1956) on prefix-code length inequalities
- Single static assignment form: R. Cytron et al., *Efficiently computing static single assignment form…*, TOPLAS 1991
- Feistel networks and ARX design: e.g. the Speck/Threefish literature
