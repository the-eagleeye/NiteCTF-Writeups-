---
title: "Twice Enclosed"
ctf: "niteCTF 2026"
date: 2026-12-13
category: crypto
difficulty: medium
points: 50
flag_format: "nite{...}"
---

# Twice Enclosed

> *Twice enclosed, twice the safer right?*

## TL;DR

The service nests two GCM-style MACs. The first tag `t1` is used as the **nonce** of the second tag `t2`. We see the top 4 bits of `t1`, all of `t2`, and we must produce `t2` for one message we are not allowed to query.

Everything follows from one property: **GHASH is linear over GF(2)**.
1. Four leaked bits per query are four *linear equations* in the bits of `h1²`. About 34 queries recover `h1`.
2. With `h1` known, GHASH collisions are free. A message that collides with the target under `h1` gets the **same `t1`, and so the same nonce** for `t2`.
3. Two colliding queries differ in `t2` by a term that is *linear in a value I choose*. Two equations eliminate the unknown second key `h2` without ever computing it.

Flag: `nite{1s_a_r3p3at3d_n0nc3_3v3n_a_n0nc3?}`

---

## 1. Background

### 1.1 The field GF(2¹²⁸)

GCM works in the field of 128-bit strings, read as polynomials over GF(2) modulo `x¹²⁸ + x⁷ + x² + x + 1`:
- **addition is XOR**;
- **multiplication** is polynomial multiplication followed by reduction.

Two facts drive this whole challenge.

**Fact 1: multiplying by a constant is a linear map.** For a fixed `d`, the map `X ↦ d·X` satisfies `d·(X ⊕ Y) = d·X ⊕ d·Y`. So it is a 128×128 binary matrix `M_d`, and column `j` of `M_d` is `d·xʲ`.

A toy version in GF(2⁴), modulo `x⁴+x+1`, with `d = x+1` (`0011`):

```
column j = d·x^j :   d·1 = 0011   d·x = 0110   d·x² = 1100   d·x³ = 1011

X = 1011  (bits j = 0, 1, 3 set)   →   d·X = 0011 ⊕ 0110 ⊕ 1011 = 1110      (multiply directly: also 1110)
```

The **top bit** of `d·X` is the XOR of the top bits of the selected columns: `X₂ ⊕ X₃`. **Every output bit is a known parity of the unknown's bits.** That is a linear equation.

**Fact 2: squaring is also linear, and easy to undo.** In characteristic 2, `(a ⊕ b)² = a² ⊕ b²` (the Frobenius map). Squaring is a bijection on GF(2ⁿ), and its inverse is `X ↦ X^(2ⁿ⁻¹)`:

```
toy GF(2⁴):  h = 0110,  h² = 0111,  (h²)^(2³) = 0110 = h   ✓
```

In GF(2¹²⁸): `sqrt(X) = X^(2¹²⁷)`, which is 127 squarings.

### 1.2 GHASH and GCM tags

GHASH with key `h` pads the message into 16-byte blocks `B₁ … Bₙ`, appends a length block `L`, and evaluates a polynomial at `h` (Horner's rule):

```
GHASH_h(B₁ … Bₙ) = B₁·hⁿ⁺¹ ⊕ B₂·hⁿ ⊕ … ⊕ Bₙ·h² ⊕ L·h
```

A GCM-style tag is `GHASH_h(m) ⊕ E_k(nonce)`. The encrypted nonce is a one-time mask. The scheme is secure only if `h` stays secret and the nonce never repeats. Both requirements are about to break.

---

## 2. The challenge

```python
k1, k2, nonce1 = random(16), random(16), random(16)      # fixed for the whole connection
h1, h2 = E_k1(0), E_k2(0);  mask1 = E_k1(nonce1)

tag1(m)         = GHASH(h1, m) ^ mask1
tag2(m, nonce2) = GHASH(h2, m) ^ E_k2(nonce2)

query(m):   if m == MESSAGE: refuse
            t1 = tag1(m);  print(top 4 bits of t1);  print(tag2(m, t1))
forge(m, claimed):  nonce2 = tag1(m);  win if claimed == tag2(MESSAGE, nonce2)
MESSAGE = b"i'll ask nicely, please give me the flag"     # 40 bytes
```

![The nested construction](images/fig1_construction.png)

### 2.1 What exactly do I need?

The forge accepts **any** `m` to produce the nonce, and checks a tag on the fixed `MESSAGE`. So I need

```
T* = GHASH_h2(MESSAGE) ⊕ E_k2( tag1(m) )      for some m of my choice.
```

I know neither `h2` nor `k2`. The only way to get `E_k2(something)` is a query, and a query of `m` returns `GHASH_h2(m) ⊕ E_k2(tag1(m))`: the right mask, attached to the **wrong message**. That breaks the problem into two parts:

> **(a)** Find `m ≠ MESSAGE` with `tag1(m) = tag1(MESSAGE)`, so a query of `m` uses the same mask as the target.
>
> **(b)** Correct `GHASH_h2(m)` into `GHASH_h2(MESSAGE)` without knowing `h2`.

For (a) I need `h1`. All we ever see of `t1` is 4 bits, which at first looks useless.

---

## 3. Step 1: four bits per query is plenty

### 3.1 Getting rid of the unknown mask

Query a **single-block** message `b` (16 bytes, so `n = 1` and `L` = 128 bits):

```
tag1(b) = b·h1² ⊕ L·h1 ⊕ mask1
```

`L·h1 ⊕ mask1` is the same for every 16-byte message. Querying `b = 0` once gives it as a baseline, and XORing the baseline into any other answer cancels it:

```
tag1(d) ⊕ tag1(0) = d · h1²          ← only one unknown left:  X = h1²
```

### 3.2 Each leaked bit is a linear equation

By Fact 1, `d·X = M_d · X`. The 4 printed bits are the top 4 rows of `M_d` applied to `X`. I know `M_d` (it only depends on `d`, which I chose), so each printed bit gives:

```
⟨ row_k(M_d) , X ⟩ = leaked bit k        (k = 0..3, over GF(2))
```

Building row `k` is mechanical: compute `d·xʲ` for all 128 `j`, and bit `j` of the row is the top-`k` bit of `d·xʲ`.

```python
cols = [gf128_mul(d, 1 << j) for j in range(128)]           # column j = d·x^j
row_k = sum(1 << j for j in range(128) if (cols[j] >> (127 - k)) & 1)
```

### 3.3 How many queries?

There are 128 unknowns and 4 equations per query, so at least 32 queries. With random `d`, the rows are random, and a random `r × 128` binary matrix has full rank with probability `∏_{i<128} (1 − 2^(i−r))`:

| queries after the baseline | equations | P(full rank) |
|---|---|---|
| 32 | 128 | 0.289 |
| 33 | 132 | 0.939 |
| 34 | 136 | 0.996 |

My run reached full rank after the baseline plus **33** queries, right where the table says it should. Gaussian elimination over GF(2) then gives `X`, and `h1 = X^(2¹²⁷)`. The check `h1² == X` passed.

> This is a known weakness of GCM, not something special to this challenge. Ferguson's *Authentication weaknesses in GCM* (2005) showed that **truncated GCM tags leak linear information about H**. Truncation doesn't hide the key, it only slows the attack down.

---

## 4. Step 2: free collisions under `h1`

`MESSAGE` is 40 bytes: blocks `B₁, B₂` full, `B₃` holds 8 bytes plus zero padding, then `L`:

```
GHASH_h(MESSAGE) = B₁·h⁴ ⊕ B₂·h³ ⊕ B₃·h² ⊕ L·h
```

I need a change that GHASH under `h1` doesn't notice. Add `d` to `B₁` and `d·h1` to `B₂`:

```
Δ = d·h1⁴ ⊕ (d·h1)·h1³ = d·h1⁴ ⊕ d·h1⁴ = 0
```

The two changes cancel, and the length is unchanged (still 40 bytes, and `B₃` is untouched, so the padding stays zero). For **every** `d`:

```
m_d = (B₁ ⊕ d) ‖ (B₂ ⊕ d·h1) ‖ B₃[:8]       ⇒       tag1(m_d) = tag1(MESSAGE)
```

`m_d ≠ MESSAGE`, so the server accepts the query. Querying it uses exactly the nonce that the target tag needs. That solves part (a).

This is why GHASH must stay secret: it is a polynomial, and anyone who knows where it is evaluated can find collisions with a single line of algebra.

---

## 5. Step 3: cancel `h2` instead of finding it

My first instinct for part (b) was to recover `h2` the same way. But `t2` is printed in full and its mask `E_k2(t1)` changes with every `t1`, so the baseline trick no longer cancels the mask. Before spending effort on that, I asked: **do I actually need `h2`, or only something that depends on it?**

Look at the same modification under `h2`:

```
GHASH_h2(m_d) ⊕ GHASH_h2(MESSAGE) = d·h2⁴ ⊕ (d·h1)·h2³ = d · (h2⁴ ⊕ h1·h2³) = d · P
```

`P = h2³·(h2 ⊕ h1)` is unknown, but it is **one fixed field element** and appears **multiplied by my choice `d`**. Every `m_d` shares the same mask `E_k2(tag1(MESSAGE))`, so:

```
query(m_a) → t_a = T* ⊕ a·P
query(m_b) → t_b = T* ⊕ b·P
```

That is two linear equations in two unknowns (`T*` and `P`) over GF(2¹²⁸):

```
P  = (t_a ⊕ t_b) · (a ⊕ b)⁻¹
T* = t_a ⊕ a·P
```

I used `a = 1` and `b = x` (`α`, the field element `0x40…0` in GCM's reflected bit order). Then I submitted `forge(m_a, T*)`. The server computes `nonce2 = tag1(m_a) = tag1(MESSAGE)`, and `tag2(MESSAGE, nonce2) = T*`.

**`h2` was never computed.** Its only job in the equations was to be cancelled.

---

## 6. Verification

I tested against a local copy of `challenge.py` with a fake flag first (fresh random keys every run, so `h1` differs each time), then against the server:

```
$ python3 solve.py
h1 = 42c680975ef93ff5eaca09d1fb5e0b51   (34 queries)
here is your flag
nite{local_test}
$ python3 solve.py remote
…
nite{1s_a_r3p3at3d_n0nc3_3v3n_a_n0nc3?}
```

The whole attack costs 34 + 2 queries and one forge.

---

## 7. Why "twice the safer" wasn't

| Design decision | What it actually did |
|---|---|
| Show only 4 bits of `t1` | 4 linear equations per query; the key falls after ~34 queries |
| Derive the second nonce from `t1` | Anyone who can collide `t1` controls nonce reuse in layer 2 |
| Rely on GHASH for both layers | GHASH is linear: once `h1` is known, collisions are free, and in layer 2 the unknown key only ever appears as `d·P` |

The flag asks the right question: *is a repeated nonce even a nonce?* A nonce must never repeat. Here it repeats exactly when the attacker wants it to.

**Fixes:**
- use a random or counter nonce for the outer MAC;
- never let attacker-influenced values (or values derived from secrets) act as nonces;
- don't truncate GHASH-based tags;
- if a MAC must be collision resistant, use a PRF-based MAC (HMAC, KMAC) rather than a polynomial hash.

## 8. Takeaways

- **Linear in the key ⇒ any leaked bit is an equation.** Partial outputs of GHASH, CRC or LFSR-like constructions are not safe to reveal.
- **Cancel unknowns before you try to recover them.** Two related queries removed `h2` entirely. Always ask whether you need the value, or only need it to drop out.
- **Know your field facts:** constant multiplication is a matrix, squaring is a bijection with `sqrt(X) = X^(2ⁿ⁻¹)`, and random binary matrices reach full rank with only a few extra rows.
- **Nested MACs don't add security** if the outer layer trusts the inner layer for its nonce.

## Appendix

`scripts/solve.py` runs the attack: about 140 lines, with `solve.py` for a local copy and `solve.py remote` for the server. References:
- N. Ferguson, *Authentication weaknesses in GCM*, 2005
- A. Joux, *Authentication failures in NIST version of GCM* (the "forbidden attack" on nonce reuse), 2006
- NIST SP 800-38D (GCM/GMAC)
