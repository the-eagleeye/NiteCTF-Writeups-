---
title: "RAMd"
ctf: "niteCTF 2026"
date: 2026-12-13
category: hardware security (microarchitectural side channels)
difficulty: hard
points: 50
flag_format: "nite{PIN}"
---

# RAMd

> *Hedged reads cut tail latency. Can you recover the 8-digit PIN used for trading on the same machine?*  `#microarch #hw #iftheydontletyouinbreakin` — **attempt limit: 10**

## TL;DR

A PIN daemon reads a memory page chosen by the **secret digit**. The data on that page is "hedged": there is a copy behind each of the two memory controllers, and the faster one answers. That hides most timing differences. But the CPU first has to *find* the page, and the page-table entry it reads on the way is **not hedged**.

That single unprotected read leaks the PIN through three channels, each of which needs a different piece of hardware knowledge:

| # | Channel | Hardware concept | What it tells us |
|---|---|---|---|
| 1 | which **L1 cache set** got evicted | set-associative caches, Prime+Probe, page tables | each digit narrowed to **2 candidates** |
| 2 | which **memory controller** owns an address | XOR address-interleaving hash, GF(2) algebra | the two candidates live on **different controllers** |
| 3 | was the reply **slow while one controller refreshed** | DRAM refresh (tREFI / tRFC) | which controller actually served the request |

Combining them gives **`27132627`**, accepted on the first of the 10 attempts.

---

## 1. The scenario

The Readme describes a trading firm. Its library **hedgehog** stores every hot record **twice, once behind each integrated memory controller (IMC0 and IMC1)**. It reads both copies and takes whichever answer arrives first. This is "hedging", a standard trick against tail latency (Dean & Barroso, *The Tail at Scale*): if one controller is briefly busy, the other one answers.

On the same machine runs **`keypadd`**, which checks an 8-digit PIN. A request `verify(position, guess)` makes it read the record page of the **stored** digit for that position and compare it with the guess.

Our agent runs code on the **hyperthread sibling** of keypadd's core. From there it:
1. queued requests and chose the exact moment keypadd picked each one up;
2. saw when each reply was stamped;
3. **primed the L1 data cache** before each request and timed each of the 64 L1 sets afterwards;
4. watched two lines of its own memory, **R0** and **R1**, and logged every slow read.

The guesses were arbitrary and the right/wrong answers were not recorded. So this is **not** a guessing oracle. Everything has to come from *how* keypadd touched memory.

| File | Content |
|---|---|
| `layout.csv` | virtual address of the record page for every (position, digit): 80 pages |
| `ptdump.csv` | the PMD entry (page-middle-directory) for every 2 MiB region of keypadd |
| `trace.csv` | per request: position, release TSC, `response_cycles`, 64 L1-set probe times |
| `refresh_probes.csv` | timestamp and latency of every slow R0/R1 read (same TSC timeline) |
| `imc_counters.csv` | 400 physical lines with IMC0/IMC1 read counts (recorded separately) |
| `*.c` | source of keypadd, the spy, the watcher and the placement logger |

Machine: Intel Tiger Lake, **L1D 48 KiB, 12-way, 64-byte lines, 64 sets (set = address bits 6–11)**, TSC 2.995 GHz, 4-level paging, 4 KiB pages. R0 = `0x149e00000`, R1 = `0x149ece380`.

---

## 2. Background: the hardware you need

### 2.1 Set-associative caches and Prime+Probe

An L1D of 48 KiB with 64-byte lines and 12 ways has `48·1024 / 64 / 12 = 64` **sets**. A physical line can only live in one set, chosen by address bits 6–11:

```
 address:  …  | 11 10 9 8 7 6 | 5 4 3 2 1 0
               \___ set ____/   \_ offset _/
```

Two hyperthreads on one core **share** the L1D. The spy fills every set with its own 12 lines (*prime*), lets the victim run, then re-reads its lines and times each set (*probe*). If the victim touched a line in set *s*, one of the spy's lines in *s* was evicted, so probing *s* takes a little longer. The spy learns *which set* the victim used, never the full address. That is Prime+Probe.

### 2.2 Page tables, and why a page walk leaves a footprint

On x86-64 with 4-level paging, the CPU translates a virtual address by walking four tables: PML4 → PDPT → PD → PT. Each table is one 4 KiB page of 512 entries of 8 bytes. The last level, the **PT**, maps 512 × 4 KiB = 2 MiB. Its entry for our page, the **PTE**, sits at

```
PTE address = PT base + ((va >> 12) & 0x1FF) * 8
```

`ptdump.csv` gives the PD entry ("PMD entry" in Linux terms) for every 2 MiB region. Bits 12–51 of that entry are the **physical address of the PT**, so every PTE address can be computed offline.

The walk normally doesn't happen, because the TLB caches translations. A TLB miss forces it. The page-walker's loads are ordinary cacheable memory reads, so **the PTE's line passes through the cache hierarchy** and leaves a footprint just like a data load. This is the same effect the AnC attack (Gras et al., NDSS 2017) used to break ASLR.

The PT base is 4 KiB-aligned, so the L1 set of a PTE depends on the virtual address in a simple way:

```
set(PTE) = ((PT_base + idx·8) >> 6) & 63 = (idx >> 3) & 63 = (va >> 15) & 63
```

**The PTE's L1 set is just virtual-address bits 15–20.** (Eight consecutive pages share one 64-byte PTE line.) I checked this against all 80 pages in the handout and it holds for every one.

### 2.3 Memory controllers and address hashing

Tiger Lake has two IMCs. To balance load, the hardware sends each physical line to a controller based on a **hash of its address bits**. Intel's hashes (and DRAM bank functions in general; see DRAMA, Pessl et al., USENIX Security 2016) are **XORs of selected address bits**:

```
imc(addr) = a_{i1} ⊕ a_{i2} ⊕ … ⊕ a_{ik}   =  parity(addr & MASK)
```

That is a **linear function over GF(2)**. Given enough addresses with known controllers, MASK is the solution of a linear system. No guessing is needed.

### 2.4 DRAM refresh

A DRAM cell is a tiny capacitor that leaks. Every row has to be rewritten about every 64 ms, so the controller sends a **REFRESH** command at a fixed interval, `tREFI = 64 ms / 8192 ≈ 7.8 µs`. Each refresh blocks the rank for `tRFC`, a few hundred nanoseconds. **A read that arrives during tRFC waits.**

Each controller runs its own refresh schedule. So at any moment, either controller may be inside a refresh window, and from software that window looks like a sudden few-hundred-ns read latency.

Hedging exists to hide exactly this: if IMC0 is refreshing, the copy behind IMC1 answers. The question is whether *every* read on the critical path is hedged.

---

## 3. Reading the code: where is the leak?

`keypadd.c`, trimmed:

```c
void on_queued(struct request *r) {                 // when the request enters the queue
    uint8_t *page = record[r->position][stored[r->position]];
    (void)*(volatile uint8_t *)page;                // touch the stored digit's page
    ioctl(coldpage, coldpage_drop, page);           // kernel helper: make that page "cold" again
}
void on_picked_up(struct request *r) {              // when keypadd starts working on it
    r->picked_up = __rdtsc();
    uint8_t *page = record[r->position][stored[r->position]];
    r->ok = *(volatile uint8_t *)page == (uint8_t)r->guess;
    r->reply_stamp = reply_clock();                 // (rdtsc + 15) & ~63
}
```

Questions I asked while reading this:

> **Which page is touched? The one for the *stored* digit, not our guess.** So the guess is irrelevant. The secret is *which of the 10 pages* position *p* touches, every single time.

> **Why "drop" the page between queueing and pickup?** To make the pickup read cold. The source of the helper isn't given, but its effect has to include the TLB entry, otherwise the pickup read would be a plain cache hit with nothing to leak. A TLB miss means a **page walk**, which means a **PTE load**.

> **What is hedged, and what isn't?** hedgehog duplicates the *record data* on both controllers. A page table belongs to the kernel and is an ordinary 4 KiB page, so **each PTE line exists once, behind exactly one controller**. The data read is protected. The walk that finds the data is not.

So the PTE line is the leaking object. It depends on the secret digit, and it carries three observable properties: its **L1 set**, its **controller**, and that controller's **refresh state** at pickup time.

![The leaking access: the page walk's PTE load is the only unhedged, secret-dependent memory access](images/fig1_memory_path.png)

Two more details from the code:
- `reply_clock()` rounds to 64 cycles, so every `response_cycles` value is a multiple of 64. Values like 448 and 1536 are buckets, not exact latencies.
- Malformed requests (`position = -1`) return before touching any page. They give a free **baseline** for "nothing happened".

### The information budget

10⁸ possible PINs is about 26.6 bits. With 10 attempts we need essentially the exact answer. Each channel has to remove its share:

```
10 candidates/position  --L1-->  2 candidates  --IMC + refresh-->  1
```

---

## 4. Leak 1: the L1 set narrows each digit to two

### 4.1 Method

For each of the 80 pages I computed the PTE address and its set:

```python
table = pmd[va & ~0x1FFFFF] & 0x000FFFFFFFFFF000      # PT physical base, from the PMD entry
pte   = table + ((va >> 12) & 0x1FF) * 8
l1set = (pte >> 6) & 63                               # = (va >> 15) & 63
```

For the baseline, I took the median probe time of every set over the 60 malformed requests (no walk at all). Then, for each position, I counted the requests in which each candidate set was clearly slower (more than the baseline median + 6 cycles). The set that the walk actually touched should stand out:

![L1 probe hits per candidate set](images/fig2_l1_hits.png)

Every position has a clear winner (orange). Position 6 is the weakest (3 hits against 0), but nothing competes with it.

### 4.2 Why only "two candidates"? The layout was designed that way

Under every bar there are **two** digits, never one. Looking at the addresses shows why:

```
pos 0, digit 0: va 0x7fb027503000  region 0x7fb027400000  PT 0x10343c000  PTE 0x10343c818  set 32
pos 0, digit 2: va 0x7fb027903000  region 0x7fb027800000  PT 0x103442000  PTE 0x103442818  set 32
```

The two pages agree on virtual-address bits 12–20 (`…_03000` vs `…_03000`, inside their respective 2 MiB regions). So they have the **same index** in their page tables, the same PTE offset (`0x818`), and therefore the same set. But they lie in **different 2 MiB regions**, so their PTEs are in **different page-table pages**. In all 8 positions, the 10 digits come in exactly 5 such pairs.

So the L1 channel *by design* leaves 2⁸ = 256 PINs, far too many for 10 attempts. The challenge author obviously expected a second bit per position from somewhere else. The two PTEs of a pair differ only in their PT base address, which raises the question:

> **What else does the PT base address decide?** Which memory controller the line lives on.

---

## 5. Leak 2: recovering the memory-controller hash

### 5.1 The data

`placement_logger.c` (the firm's own tool) takes each of 400 physical lines, flushes and reads it **20,000 times**, and records how much the IMC0 and IMC1 read counters went up. The counters are machine-wide, so other traffic adds noise: up to ~85,000 background reads on *both* controllers. That noise is shared, though, so the owning controller is the one whose count is higher by about 20,000 (the measured margin is 19,532–20,002 on every row). I labeled a line only when one side led by more than 10,000. All 400 qualified.

### 5.2 Solving it as linear algebra

The model is `imc(addr) = parity(addr & MASK) ⊕ c`. Each labeled line gives one equation over GF(2):

```
Σ_{b=6..39}  m_b · addr_b   ⊕   c   =   label            (m_b, c ∈ {0,1} unknown)
```

There are 35 unknowns and 400 equations. I ran Gauss–Jordan elimination modulo 2. The important result is not just *a* solution but that the system is **consistent**: 400 equations, heavily overdetermined, and not a single contradiction. A wrong model (wrong bit range, a non-linear hash) would have produced contradictions immediately.

```
IMC = parity of address bits {8, 10, 13, 19}      constant c = 0
R0 = 0x149e00000 → IMC0          R1 = 0x149ece380 → IMC1
```

### 5.3 Applying it to the pairs

Within each pair the PTE offset is identical (bits 8 and 10 are equal), so the controller is decided by bits 13 and 19 of the two PT base addresses. In **every one of the 8 pairs**, the two PTEs land on **different controllers**:

| position | candidates (L1) | PTE of first → IMC | PTE of second → IMC |
|---|---|---|---|
| 0 | {0, 2} | `…43c818` → 0 | `…442818` → 1 |
| 1 | {6, 7} | `…261178` → 1 | `…262178` → 0 |
| 2 | {1, 6} | `…2785e0` → 0 | `…27b5e0` → 1 |
| 3 | {3, 7} | `…411740` → 0 | `…412740` → 1 |
| 4 | {2, 7} | `…542a40` → 1 | `…544a40` → 0 |
| 5 | {0, 6} | `…560c40` → 1 | `…546c40` → 0 |
| 6 | {2, 3} | `…574f98` → 0 | `…566f98` → 1 |
| 7 | {0, 7} | `…576d70` → 1 | `…575d70` → 0 |

So now the question is concrete: **for each position, did the walk read from IMC0 or IMC1?** We also know where R0 and R1 live: **R0 is a probe on IMC0 and R1 is a probe on IMC1.** That is exactly what the watcher is for.

---

## 6. Leak 3: DRAM refresh tells which controller served the walk

### 6.1 Looking at the reply times

![Response-time histogram](images/fig3_response_hist.png)

There are three populations:
- **192 cycles**: malformed requests. No memory access at all.
- **448 cycles**: most valid requests. A walk plus a hedged data read, nothing in the way.
- **1536 cycles**: about a quarter of the valid requests. **+1088 cycles, about 363 ns.**

What could add a fixed ~360 ns to some requests?

| Hypothesis | Verdict |
|---|---|
| random cache-miss variation | No. That would give a spread of values, not a clean second bucket |
| the record data read stalls | Impossible by design. It is hedged, so one busy controller can't stall it |
| the **PTE load waits for a DRAM refresh** | It fits: ~360 ns is the size of a refresh (tRFC ≈ 350 ns for a typical 8 Gb DDR4 die), the PTE is unhedged, and it would only happen sometimes |

If the third hypothesis is right, a slow request means **the PTE's controller was refreshing at pickup time**. We can test that, because R0 and R1 give each controller's refresh timeline.

### 6.2 R0/R1 as refresh clocks

`watcher.c` repeatedly flushes and reads R0 and R1 and logs only **slow** reads (median + 450 … median + 6000 cycles). A slow read of R0 means IMC0 was refreshing. First sanity check: are those events periodic with the DRAM refresh interval?

```
median spacing of consecutive slow reads: 23,416 cycles  =  7.82 µs at 2.995 GHz      ✓  (tREFI = 7.8 µs)
```

That matches tREFI. So `refresh_probes.csv` is a **refresh timeline for each controller**. One subtlety: `tsc` is when the slow read *finished*. A slow R0 read ending at +1100 cycles means IMC0 was still refreshing shortly after the release.

### 6.3 Dead end: "use the nearest logged refresh"

My first attempt paired each request with the nearest logged R0/R1 event. The result was noise. The Readme explains why: the watcher **"has gaps while a request was handled"**. The refresh that matters, the one overlapping the pickup, falls exactly inside the gap and is never logged. The nearest *logged* event is usually one or two periods away.

### 6.4 The fix: refresh is periodic, so fill in the gap

Instead of trusting the log near the request, I used the physics. Refreshes come every ~23,420 cycles. Take the logged events on either side of the gap, divide the gap into whole periods, and predict the hidden refresh nearest the release:

```python
def nearest_refresh(E, t):                    # E = sorted R0 (or R1) event times, t = release time
    i = bisect.bisect(E, t)
    a, b = E[i-1] - t, E[i] - t               # last event before, first after the gap
    n = max(1, round((b - a) / PERIOD))       # how many periods fit in the gap
    return min((a + k*(b - a)/n for k in range(n + 1)), key=abs)
```

![Timeline around one request: logged events (filled), events inferred inside the gap (hollow)](images/fig6_timeline.png)

### 6.5 Two clusters appear

Plotting, for every valid request, the predicted IMC0 refresh offset against the IMC1 offset, and coloring by fast/slow reply:

![Refresh phase of every request](images/fig4_refresh_phase.png)

![Zoom on the two clusters](images/fig5_refresh_zoom.png)

The requests are not spread at random. Most fall into **two tight clusters**:

| cluster | R0 (IMC0) offset | R1 (IMC1) offset | meaning |
|---|---|---|---|
| **A** | ≈ +1,200 | ≈ −1,150 | **IMC0** is mid-refresh at pickup (IMC1 just finished) |
| **B** | ≈ +3,400 | ≈ +1,000 | **IMC1** is mid-refresh at pickup (IMC0's refresh comes later) |

This is the spy's doing. The Readme says it *chose when keypadd picked each request up*, and it clearly aimed the releases into the refresh window of one controller or the other. Requests outside A and B aren't useful and are left out.

Both clusters contain slow *and* fast replies. That is the signal: **in cluster A, a request is slow exactly when its PTE is on IMC0; in cluster B, when it's on IMC1.**

### 6.6 Voting per position

Each request in cluster A or B is one vote:
- in **A**, slow ⇒ "PTE on IMC0" (+1), fast ⇒ against (−1);
- in **B**, slow ⇒ "PTE on IMC1" (+1), fast ⇒ against (−1).

| pos | IMC0 votes (cluster A) | IMC1 votes (cluster B) | verdict |
|---|---|---|---|
| 0 | −4 | +1 | **IMC1** |
| 1 | +5 | −2 | **IMC0** |
| 2 | +5 | −3 | **IMC0** |
| 3 | +3 | −4 | **IMC0** |
| 4 | −4 | +1 | **IMC1** |
| 5 | +3 | −3 | **IMC0** |
| 6 | +4 | −3 | **IMC0** |
| 7 | +5 | −3 | **IMC0** |

This is a strong consistency check: **the two columns always point the same way**. A position that is slow in A is fast in B, and the reverse. Two independent groups of requests give the same answer for all 8 positions. Only two individual requests (one at position 3, one at position 5) disagreed with their majority.

**Worked example: request 47 (position 1).** The predicted IMC0 refresh ends +1,117 cycles after release and IMC1's ended −1,210 cycles before it, so this is cluster A: IMC0 busy. The reply took **1536** cycles (slow), so the PTE line was waiting on IMC0. Position 1's candidates are {6 → IMC1, 7 → IMC0}, so this request votes for **7**.

---

## 7. Putting the three leaks together

| pos | L1 pair | IMC of each | refresh verdict | digit |
|---|---|---|---|---|
| 0 | {0, 2} | 0 / 1 | IMC1 | **2** |
| 1 | {6, 7} | 1 / 0 | IMC0 | **7** |
| 2 | {1, 6} | 0 / 1 | IMC0 | **1** |
| 3 | {3, 7} | 0 / 1 | IMC0 | **3** |
| 4 | {2, 7} | 1 / 0 | IMC1 | **2** |
| 5 | {0, 6} | 1 / 0 | IMC0 | **6** |
| 6 | {2, 3} | 0 / 1 | IMC0 | **2** |
| 7 | {0, 7} | 1 / 0 | IMC0 | **7** |

**PIN = 27132627.**

Before submitting I asked how sure I was, because attempts are limited. The weakest links were the L1 signal at position 6 (3 hits) and the thin IMC1 column at positions 0 and 4 (+1 each, but backed by −4 in the other column). If the first submission had failed, the next ones would have flipped those weakest positions one at a time. It didn't come to that: **accepted on the first attempt.**

---

## 8. The defender's view

| Weakness | Fix |
|---|---|
| a secret selects *which* page is read | constant-time access: touch all 10 pages, or compare arithmetically without secret-dependent addresses |
| hedging covered data, not metadata (page tables) | consider every memory access on the path, including page walks, or keep the table TLB-resident (huge pages, no forced drop) |
| untrusted code on the SMT sibling | core scheduling: never co-schedule a secret-handling thread with untrusted code |
| reply stamped with a fine-grained clock | coarser or padded response timing |
| uncore IMC counters readable | restrict `perf_event_paranoid`. The placement log gave away the address hash |

## 9. Takeaways

- **Find the access the defense forgot.** Hedging protected the data read, but the hardware performs an extra, unhedged, secret-dependent read to *find* the data.
- **Turn hardware facts into algebra.** The L1 set is VA bits 15–20. The IMC hash is parity over GF(2), and a consistent overdetermined system is strong proof the model is right.
- **Use the physics when the log fails.** The watcher's blind spot hid exactly the event that mattered. DRAM refresh is periodic (tREFI ≈ 7.8 µs), so the missing event can be reconstructed.
- **Look for the designer's intent.** Every position split into exactly 2 candidates on 2 different controllers. That told me what the second leak had to be.
- **Cross-validate before spending limited attempts.** Two independent refresh clusters agreeing on all 8 positions made one submission enough.

## Appendix: reproducing

`scripts/solve.py` goes from the five CSVs to the PIN in about 150 lines (`python3 solve.py handout/`). Its output reproduces every table above.

**References:**
- Gras et al., *ASLR on the Line: Practical Cache Attacks on the MMU* (AnC), NDSS 2017
- Pessl et al., *DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks*, USENIX Security 2016
- Dean & Barroso, *The Tail at Scale*, CACM 2013
- Osvik, Shamir, Tromer, *Cache Attacks and Countermeasures: the Case of AES* (Prime+Probe), CT-RSA 2006
