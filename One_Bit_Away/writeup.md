---
title: "One Bit Away"
ctf: "niteCTF 2026"
date: 2026-12-13
category: crypto
difficulty: medium
points: 50
flag_format: "nite{...}"
---

# One Bit Away

> *i think i broke lattices, i just can't tell you yet.*

## TL;DR

The server outputs `2^xᵢ mod p` for 91 consecutive states `xᵢ` of a linear congruential generator mod a 90-bit prime `n`. We get 60 seconds to return the secret seed.

The title points to the intended path: the Legendre symbol leaks **one bit** (the parity) of each state, which gives a hard 1-bit hidden-number problem.

I used something the server gives away for free: the **full group elements**, which can be **multiplied**. Multiplying them evaluates *integer linear combinations of the secret states in the exponent*. If the combination's coefficients are small and it cancels the unknown seed mod `n`, its exact value lies in a tiny window and can be brute-forced. **LLL** supplies 91 such combinations. They form an exactly solvable linear system, which gives the seed in about **0.9 s**.

Flag: `nite{l3nstr4_l0v4sz_4nd_schn0rr_w4lk3d_s0_g6k_c0uld_run}`

---

## 1. The challenge

```python
p  = 2207…299099                 # fixed 2048-bit prime (in the source)
n  = getPrime(90);  a, b = random in [2, n)
s0 = getPrime(90)                # the secret
g  = 2
states = [s1, s2, …, s91]        # s_{i+1} = a·s_i + b  (mod n);   s0 itself is never output
hs = [pow(g, s, p) for s in states]
print(n, a, b, p, hs)            # then: "s0 = "  (60 s alarm)
```

The goal is simple: recover **any single state exactly**. Then `s0 = (x₀ − b)·a⁻¹ mod n` (where `x₀ = s1`, the first printed state).

---

## 2. Background

### 2.1 Discrete logs in a safe-prime group

`p − 1 = 2q` with `q` prime, which makes `p` a **safe prime**. The group `Z_p*` has no smooth subgroups for Pohlig–Hellman to exploit. Generic discrete-log algorithms cost about `√q ≈ 2¹⁰²³`, and index calculus for 2048-bit `p` is far beyond a 60-second budget. **Taking logs is not an option.**

### 2.2 What one bit leaks: Legendre symbols

Euler's criterion: `(y | p) = y^((p−1)/2) mod p ∈ {+1, −1}` tells whether `y` is a square mod `p`. Since `p ≡ 3 (mod 8)`, **2 is a non-residue**, so

```
( 2^x | p ) = (−1)^x            → each hᵢ reveals the parity of xᵢ
```

That is the "one bit". Recovering a 90-bit LCG seed from 91 parity bits is a **hidden number problem with 1-bit leakage**: right at the information-theoretic limit, and solvable only with strong lattice reduction (BKZ with large blocks, or sieving with **G6K**). The flag name-drops exactly that progression.

### 2.3 Lattices and LLL in one paragraph

A **lattice** is the set of all integer combinations of some basis vectors. The same lattice has many bases. Some contain long, skewed vectors, others short, nearly orthogonal ones. **LLL** (Lenstra–Lenstra–Lovász, 1982) turns any basis into a "reduced" one whose vectors are short, in polynomial time.

How short can they get? The **Gaussian heuristic** estimates the shortest vector of a random `d`-dimensional lattice with determinant `D` as

```
λ₁ ≈ √(d / 2πe) · D^(1/d)
```

That estimate is exactly what tells us below that this attack is cheap.

---

## 3. The reasoning path

### 3.1 First doors: closed

1. **Factor `p − 1`.** It is `2 · q`, a safe prime, so no small-subgroup tricks.
2. **Legendre symbol.** `p mod 8 = 3`, so each `hᵢ` gives the parity of its state. That works, but only for the 1-bit HNP, which needs heavy lattice machinery. I almost started building G6K.

Then I asked a different question:

> **Why throw away 2047 of the 2048 bits of each `hᵢ`?** What can I *do* with the full group elements?

### 3.2 What the group lets you compute

With group elements you can **multiply** and **raise to powers**:

```
hᵢ · hⱼ = g^(xᵢ + xⱼ)            hᵢ^u = g^(u·xᵢ)
∏ hᵢ^(uᵢ) = g^(Σ uᵢ·xᵢ)          (negative uᵢ: use inverses)
```

So **any integer linear combination of the hidden states can be evaluated in the exponent.** On its own, `g^(huge unknown)` is useless. It only helps if the exponent can be **predicted up to a few possibilities**, because then I can test each one:

> If I can make `y = Σ uᵢxᵢ` lie in a small known set, I compute `g^candidate` for each candidate and compare with `∏ hᵢ^uᵢ`. The match tells me `y` **exactly**, as an integer.

The task becomes: **make `Σ uᵢxᵢ` predictable.**

### 3.3 Making the combination predictable

The LCG is affine, so every state is affine in the first one:

```
xᵢ ≡ Aᵢ·x₀ + Bᵢ (mod n)      with A₀ = 1, B₀ = 0,  A_{i+1} = a·Aᵢ,  B_{i+1} = a·Bᵢ + b
```

Choose `u` so that **`x₀` cancels mod `n`**:

```
Σ uᵢ·Aᵢ ≡ 0 (mod n)    ⇒    Σ uᵢ·xᵢ ≡ Σ uᵢ·Bᵢ =: C (mod n)        (C is known!)
```

So `Σ uᵢxᵢ = C + n·K` for some unknown integer `K`. How large can `K` be? Every `xᵢ` is in `[0, n)`:

```
|Σ uᵢxᵢ| < n · Σ|uᵢ|     ⇒     |K| ≤ Σ|uᵢ| + 1
```

**If the `uᵢ` are small, `K` has only a few possible values.** I walk `g^C · (g^n)^K` over that range, one multiplication per step, until it equals `∏ hᵢ^uᵢ`.

Is the match unique? Yes. The order of `g` is `p − 1 ≈ 2²⁰⁴⁸`, astronomically larger than the window `n · Σ|uᵢ|`, so two different candidates can't give the same group element.

So what's needed is **short integer vectors `u` with `Σ uᵢAᵢ ≡ 0 (mod n)`**. That is a lattice problem, and an easy one.

### 3.4 The lattice of relations

The set `{u ∈ Z⁹¹ : Σ uᵢAᵢ ≡ 0 (mod n)}` is a lattice of dimension 91 and determinant `n`. A basis:

```
b₀ = ( n,    0, 0, …, 0 )
bᵢ = ( −Aᵢ,  0, …, 1, …, 0 )      (the 1 in coordinate i),   i = 1..90
```

Every `bᵢ` satisfies the relation, and every relation is an integer combination of them. But these basis vectors have coordinates as large as `n ≈ 2⁹⁰`: correct, and useless. The toy picture below shows the same situation in two dimensions:

![2-D toy lattice of relations](images/fig1_lattice2d.png)

The given basis vectors (grey) are long. Lattice reduction finds the short orange vectors, which satisfy the same relation. For example, `−10 + 37·3 = 101 ≡ 0`.

**How short in 91 dimensions?** With `D = n ≈ 2⁹⁰`, `D^(1/91) ≈ 1.98`, and the Gaussian heuristic gives `λ₁ ≈ 4.6`. The secret is spread over 91 coordinates, so each coordinate only has to be tiny. Measured after plain LLL:

```
reduced basis norms ≈ 7 … 11      max |uᵢ| = 4–5      Σ|uᵢ| between about 35 and 65      (three fresh instances)
```

So `K` has at most ~130 candidates per vector: a few hundred modular multiplications.

### 3.5 From one equation to every state

One short vector gives one exact equation `Σ uᵢxᵢ = yᵤ`. But the reduced basis has **91 linearly independent** vectors, because a basis stays a basis after reduction. That gives the system

```
U · x = y,     U ∈ Z^{91×91} invertible over Q
```

I solved it exactly over the rationals (`fractions.Fraction`). The solution is all 91 states, and they must come out as integers in `[0, n)`. Two free sanity checks:
- the solution is integral;
- `2^x₀ mod p == hs[0]`.

### 3.6 Back to the seed

`x₀ = a·s0 + b mod n`, so `s = (x₀ − b)·a⁻¹ mod n`. Since `s0` is a 90-bit prime and `n` is also 90 bits, `s0` may exceed `n`. I test `s, s+n, s+2n` and keep the 90-bit prime.

---

## 4. Worked toy example (all numbers real)

`n = 1009, a = 123, b = 456, s0 = 769`, a safe prime `p = 2000387` (`p ≡ 3 mod 8`), `g = 2`, 5 states.

```
states x  = [197, 471, 876, 241, 838]           (secret)
A         = [1, 123, 1003, 271, 36]             B = [0, 456, 40, 331, 809]
basis     = [[1009,0,0,0,0], [886,1,0,0,0], [6,0,1,0,0], [738,0,0,1,0], [973,0,0,0,1]]
LLL       = [[1,2,2,-1,1], [-1,-1,0,-3,-2], [-2,2,2,3,-1], [-1,-2,4,1,0], [2,-1,1,1,-4]]
```

| u | Σuᵢ·Aᵢ mod n | C | K window | K found | C + nK | true Σuᵢxᵢ |
|---|---|---|---|---|---|---|
| (1, 2, 2, −1, 1) | 0 | 461 | −8 … 9 | 3 | 3488 | 3488 |
| (−1, −1, 0, −3, −2) | 0 | 969 | −8 … 9 | −4 | −3067 | −3067 |
| (−2, 2, 2, 3, −1) | 0 | 167 | −11 … 12 | 2 | 2185 | 2185 |
| (−1, −2, 4, 1, 0) | 0 | 588 | −9 … 10 | 2 | 2606 | 2606 |
| (2, −1, 1, 1, −4) | 0 | 715 | −10 … 11 | −3 | −2312 | −2312 |

Solving `U·x = y` gives `[197, 471, 876, 241, 838]`, exactly the secret states, and `(197 − 456)·123⁻¹ mod 1009 = 769 = s0`. ✓

The real instance is the same computation with 91 states instead of 5.

---

## 5. Implementation and timing

The core of the solver, trimmed (the full file is `scripts/solve.py`):

```python
M = [[n] + [0]*(m-1)] + [[(-A[i]) % n] + [int(j == i) for j in range(1, m)] for i in range(1, m)]
L = IntegerMatrix.from_matrix(M); LLL.reduction(L)                # fpylll
for u in reduced_rows:
    tgt = 1
    for ui, h in zip(u, hs): tgt = tgt * pow(h, ui, p) % p      # g^(Σ uᵢxᵢ)
    C   = sum(ui*Bi for ui, Bi in zip(u, B)) % n
    for K in range(-(S := sum(map(abs, u)))-1, S+2):             # tiny window
        if pow(g, C + n*K, p) == tgt: ys.append(C + n*K); break
x = solve_exact(U, ys)                                            # Gaussian elimination over Q
s0 = next(c for c in ((x[0]-b)*pow(a,-1,n) % n + k*n for k in range(3)) if isprime(c) and c.bit_length() == 90)
```

LLL in 91 dimensions on 90-bit entries takes a fraction of a second, and the K search costs a few hundred modular multiplications per vector. **Total: about 0.9 s** end to end, against a 60 s alarm. Local copy first, then remote:

```
$ python3 solve.py local    →  solve time 0.899   nite{local_test}
$ python3 solve.py remote   →  nite{l3nstr4_l0v4sz_4nd_schn0rr_w4lk3d_s0_g6k_c0uld_run}
```

---

## 6. Intended vs. unintended

The flag ("Lenstra, Lovász and Schnorr walked so G6K could run") traces the history of lattice reduction: LLL → BKZ → sieving. The intended solution needs the last step, a sieve, to solve a 1-bit HNP at the edge of feasibility.

My solution only needed the first step, because the challenge printed far more than one bit per state. The follow-up challenge, *Once Bitten, Twice Shy*, prints **only the parity bits**. That supports this reading, and it really does need the heavy machinery.

## 7. Takeaways

- **Check what you're given before reaching for the heavy tool.** The framing said "one bit", but the data was the full group element.
- **"Linear algebra in the exponent".** A discrete log hides each exponent on its own. It does **not** hide small-coefficient linear relations between related exponents, because their values can be brute-forced in the group.
- **Small coefficients ⇒ small error ⇒ brute force.** Bound the unknown carry `K` from the coefficient sizes and the range of the secrets.
- **LLL is a "find small relations" machine.** Whenever you need integers `u` with `Σ uᵢAᵢ ≡ 0 (mod n)` and small entries, build that lattice and reduce it. The Gaussian heuristic tells you in advance whether it will work.
- **A reduced basis gives as many independent relations as dimensions**, which is enough for an exact solve, not just one hint.
- **Safe prime + `p ≡ 3 mod 8` + `g = 2`** means the Legendre symbol leaks parity. Worth remembering for the revenge version.

## Appendix

`scripts/solve.py` is the full solver (`python3 solve.py local|remote`). It needs `fpylll`, `sympy`, and `pycryptodome` (the last only to run `chall.py` locally). References:
- A. K. Lenstra, H. W. Lenstra, L. Lovász, *Factoring polynomials with rational coefficients*, 1982
- D. Boneh, R. Venkatesan, *Hardness of computing the most significant bits of secret keys in Diffie–Hellman and related schemes* (the hidden number problem), CRYPTO 1996
- M. Albrecht et al., *The General Sieve Kernel and New Records in Lattice Reduction* (G6K), EUROCRYPT 2019
