# Where the time goes: chapulin's primitives on arm64 and x86-64

This note reads the rows of `make bench-primitives` (bench/primitives.sh)
that docs/performance-openssl.md's table beside OpenSSL leaves out: the
handshakes, what the wider value changes, and the per-byte costs. That
table holds the comparison with OpenSSL, primitive by primitive. The two
files this note reads:

- bench/results-primitives-darwin-arm64-clang.csv: every primitive, per byte or per
  operation, and whole handshakes between this tree's client and server,
  each under two `ch_cfg.cpu` values, with OpenSSL's rows beside them.
- bench/results-primitives-calls.csv: how many times each end of each
  handshake calls each primitive, counted with `-finstrument-functions`.

bench/record.sh times AES-GCM and one record's stages, and
docs/performance.md, "Where a record's time goes", reads its CSVs; this
note does not repeat them.

## The x86-64, AVX-512 and arm64 server runs of 2026-12-16

Bench run 49680046247 recorded the three Linux CPUs on 2026-12-16, under gcc 16.2, clang 23.1.8
and OpenSSL 4.1.1. The last run, of 2ca6be68, timed gcc 13.3 on x86-64, gcc 15.2 on the N2 and
OpenSSL 3.6.5. The x86-64 job without AVX-512 drew an AMD EPYC 9V74 on its fifth try, and its CSVs
replace the EPYC 7763's (docs/decisions.md 335). Each job checked out main when it ran, so the
CSVs state the trees 28f11d1, be0dafb and 778d739. No source changed between them.

- On the Xeon 6975P-C chapulin's ML-DSA-87 rows take 0.28 to 0.48 of their time and its
  ML-KEM-768 rows 0.66 to 0.74. OpenSSL 4.1.1's ML-DSA-87 rows take 0.24 to 0.35 of 3.6.5's.
  chapulin is faster than OpenSSL in 25 of 27 rows under each compiler, as before.
- On the N2 chapulin's ML-DSA-87 rows take 0.51 to 0.86 of their time, and OpenSSL's 0.46 to
  0.66. ML-DSA-87's signature under gcc takes 493 µs against OpenSSL's 492, the one
  post-quantum row where chapulin is behind. chapulin is faster in 19 of 27 rows under gcc and
  in 20 under clang, where the last run read 18 and 19.
- On the EPYC 9V74 chapulin is faster in 22 of 27 rows under gcc and in 24 under clang. Its
  ML-KEM-768 rows take 0.33 to 0.48 of OpenSSL's time, and its ML-DSA-87 rows 0.49 to 0.84.

## The x86-64, AVX-512 and arm64 server runs of 2ca6be68

Bench run 46236702077 recorded the EPYC 7763, the Xeon 6975P-C and the Neoverse N2 again on
2026-11-29, before v0.11.0. The charted code changed after each earlier run, and chapulin's rows
read as they did: on the N2 each time is within 1% of the run of afa7a675, on the EPYC within 3%
of the run of c8df21fb, and on the Xeon within 5% of the run of 64976029. The ratios that moved
follow OpenSSL's rows.

- On the EPYC no ratio moved by more than 0.02 but ML-KEM-768's encapsulation. OpenSSL's row is
  now decision 239's there too: it reads 42.1 µs where the reused key read 22.0, so the ratio
  went from 0.72 to 0.38 under gcc and from 0.68 to 0.36 under clang. chapulin is faster than
  OpenSSL in 25 of 27 rows under each compiler, as before.

- On the Xeon, OpenSSL's ML-KEM-768 encapsulation row is now decision 239's, a key made from its
  bytes at each call. It reads 29.3 µs where the reused key read 14.4, so the ratio went from
  0.91 to 0.45 under gcc and from 0.83 to 0.43 under clang.
- On the Xeon chapulin is faster than OpenSSL in 25 of 27 rows under each compiler, where the
  last run read 26. P-256 key generation under gcc reads 9.52 µs against 9.50, and the
  AES-256-GCM seal under clang 1.13 µs against 1.13.
- On the N2 chapulin is faster in 18 of 27 rows under gcc, where the last run read 19, and in 19
  under clang. ML-KEM-768's decapsulation takes 26.1 µs under gcc in both runs, and OpenSSL's
  went from 26.8 µs to 25.3.

## The arm64 server run of f5782fe3

Bench run 44612268440 recorded the Neoverse N2 again after decision 243, under gcc 15.2 and clang
23. Under gcc, SHA-384 over 16 KiB went from 1.15 to 1.07 times OpenSSL's time, SHA-256 from
1.10 to 1.04, and P-256 key generation from 1.24 to 1.23. SHA-256's new order moved clang too,
from 1.07 to 1.01. chapulin is faster than OpenSSL in 19 of 27 rows under gcc and 18 under
clang, where AES-128-GCM's seal now reads 3.73 µs against OpenSSL's 3.72.

## The arm64 server run of afa7a675

Bench run 44671153926 recorded the Neoverse N2 after decision 244, which gives EOR3 a bit of its
own. The bench now states `CH_CPU_CONSTANT_TIME_EOR3` on an N2 beside the clear SHA-3 bit, and
times the AES-GCM rows under `0x2003`. AES-GCM went from 0.97 to 1.00 of OpenSSL's time to 0.94
to 0.98 of it. chapulin is faster than OpenSSL in 19 of 27 rows under each compiler, where clang
read 18.

## The M1 Pro run of 6443a0de

The M1 Pro column was recorded again on 2026-11-20 for v0.10.0, after decision 243 changed the
arm64 SHA-256 and SHA-512 instruction paths. Its load average was 2.9 to 3.1, where the run of
c8df21fb ran at 6.3 to 7.9. chapulin's rows took 0.95 to 0.98 of their former time, and OpenSSL's
0.96 to 1.00, so most ratios moved by 0.01 or less. SHA-256 over 16 KiB took 0.98 of its former
time and OpenSSL 0.99. ML-KEM-768's encapsulation went from 0.81 to 0.41 of OpenSSL's time,
because OpenSSL's row now makes its key from bytes (decision 239). chapulin is faster than OpenSSL
in 26 of 27 rows, where it was faster in 24.

## The arm64 server run of 6d4a8172

Bench run 44581120021 recorded the Neoverse N2 again after decision 242, on `ubuntu-26.04-arm`,
whose gcc is 15.2: gcc 13, the one before, builds no SVE2 copy of the NEON ChaCha20.
ChaCha20-Poly1305 over 16 KiB went from 1.38 and 1.34 times OpenSSL's time to 0.94 and 0.96 of
it, under `ch_cfg.cpu 0x1067` and record rows under `0x1007`. The new compiler moved other gcc rows
too: SHA-384 over 16 KiB from 1.07 to 1.15 times OpenSSL's time, SHA-256 from 1.07 to 1.10, and
P-256 key generation from 1.18 to 1.24. chapulin is faster than OpenSSL in 19 of 27 rows under each
compiler, where it was faster in 16 and 17.

## The arm64 server run of de8ea4b5

Bench run 44457220954 recorded the Neoverse N2 again after decisions 239 to 241. SHA3-256 over
16 KiB went from 1.43 and 1.85 times OpenSSL's time to 1.09 and 1.03 times, and ML-KEM-768's
encapsulation to 0.72 and 0.65 of OpenSSL's time to a key made from bytes. With the SHA-3 bit
clear, AES-GCM lost EOR3 and reads 0.97 to 1.00. The run before it, 44453649422 on b1eaadad, wrote
no OpenSSL encapsulation row, because bench/openssl_kem.c did not build on the runner; de8ea4b5
fixed that.

## The first arm64 server run, 4ffa66dd

Bench run 44409753742 recorded the Arm Neoverse N2 of GitHub's `ubuntu-24.04-arm` runner for the
first time, under gcc 13.3 and clang 23, beside OpenSSL 3.6.5. The M1 Pro's column shows chapulin
ahead of OpenSSL on most rows, and this core does not. It trails on 14 rows under gcc and 12 under
clang: SHA3-256, ML-KEM-768's encapsulation, ChaCha20-Poly1305, RSA verification and, under gcc,
P-256. docs/performance.md lists the ratios. Each is a lead for arm64 work on a server core.

## The AVX-512 run of 64976029

Bench run 44399684739 recorded the AVX-512 columns on 64976029, after decision 238, beside OpenSSL
3.6.5. Its job drew a Xeon 6975P-C in one attempt, the model that 22 of 31 runners with AVX-512
IFMA were in the lab runs of that day. On this model one row reads above OpenSSL's time: SHA-384
over 16 KiB, 1.07 times under gcc and 1.04 under clang. AES-256-GCM's seal and P-256's key
generation under gcc read 1.00. ChaCha20-Poly1305 takes 0.87 of OpenSSL's time under gcc and 0.92
under clang.

## ChaCha20-Poly1305 on five CPUs with AVX-512 IFMA

Lab runs 44327378030 to 44330567657 timed the seal of 16 KiB, its keystream, its Poly1305 and
OpenSSL 3.6.5's seal in one process on each runner. After each batch a chain of dependent adds
gave the core clock. Each cell is the median of two runs of each binary.

| CPU | gcc seal, OpenSSL's cycles | clang | clock, seal / keystream / Poly1305 / OpenSSL |
| --- | --- | --- | --- |
| Xeon 6975P-C | 0.86 | 0.93 | 3.89 / 3.89 / 3.79 / 3.89 GHz |
| Xeon Platinum 8370C | 0.87 | 0.92 | 2.89 to 3.19 / 3.38 / 2.79 to 2.84 / 3.38 GHz |
| Xeon Platinum 8573C | 0.85 | 0.92 | 2.94 / 3.04 / 2.94 / 3.04 GHz |
| EPYC 9V45 | 0.72 | 0.74 | 4.44 / 4.40 / 4.43 / 4.50 GHz |
| EPYC 9V74 | 0.87 | 0.97 | 3.68 GHz for all four |

On every model the seal takes fewer cycles than OpenSSL's. On the 8370C the IFMA Poly1305 lowers
the clock, and the bench row's gap is that clock. Of the 31 runners with AVX-512 IFMA that the lab
drew in those runs, 22 were a Xeon 6975P-C. Decision 238 holds what the runs showed of clang's
code.

## The AVX-512 run of 0315cbf4

Bench run 44230474748 recorded the AVX-512 columns on 0315cbf4, beside OpenSSL 3.6.5. Its job
took the first CPU with AVX-512 IFMA it drew, a Xeon Platinum 8370C, in one attempt. The column
takes any such CPU since 2026-11-17, so this run does not compare with the 8573C runs before it.

Against OpenSSL on the same host, the 8370C reads lower than the 8573C did on ML-KEM-768, ML-DSA-87
and P-384. It reads higher on the AEADs, P-256, X25519 key generation, SHA3-256 and RSA
verification. ChaCha20-Poly1305 takes 1.09 and
1.18 times OpenSSL's time to seal, where the 8573C read 0.97 and 0.96. P-256's shared secret takes
1.03 times it under gcc, where the 8573C read 0.83.

## The x86-64 run of c8df21fb

Bench run 44091698677 recorded the AMD EPYC 7763 columns on c8df21fb, beside OpenSSL 3.6.5.
No ratio moved by more than 0.03 from the run of 224e894f: SHA-384 over 64 bytes under clang
reads 0.66 where it read 0.69, ML-DSA-87 signing reads 0.56 and 0.53 where it read 0.54 and 0.55,
and every other move is 0.02 or less. Each move is inside the spread from one runner to the
next.

The AVX-512 job asks for a Xeon 8573C, and in seven attempts it drew an EPYC 7763, a Xeon
8370C, a Xeon 6975P-C three times and an EPYC 9V74 twice. The 8573C columns stay those of
224e894f.

## The M1 Pro's run of c8df21fb

The M1 Pro's CSVs now hold a run of 2026-11-17 on c8df21fb against a new build of OpenSSL
3.6.5, the pinned release, built as CI builds it. The primitives started at a 1-minute load of
6.31 and the AEAD rows at 6.19. A first pass of the primitives started at 8.08, above the rule's
8, once its own build had run, and was timed again.

No ratio moved by more than 0.02. Four rows that read 0.98 or 0.99 read 1.00 or 1.01:
SHA-256 and SHA-384 over 16 KiB and both AES-GCM seals of a 16 KiB record. No commit since
2603ef81 changed SHA-2 or AES-GCM, so these moves are the M1 Pro's spread from one run to the
next. SHA3-256 over 16 KiB stays at 1.01.

## Three leads measured on 2026-11-17, and none taken

Camilo asked to try the three leads left after wave 6. The counts and the scoreboard
answered each before a proof was spent.

- **One SHA-3 stack wipe for a run of blocks.** Each SHA-3 entry already wipes once a call, not
  once a block, and decision 236 took the wipe off the public matrix stream. What is left of
  decision 219's cost in ML-KEM-768 key generation on the Cortex-M3 is 8,600 instructions:
  1,015,455 against 1,006,828 before 90415b30. A wipe after a run of the secret streams would
  give back a third of that, about 0.3%, on a device, and moves no scoreboard row.
- **The power change of decision 233 on the IFMA verifier.** RSA verification on the Xeon
  8573C reads 0.38 to 0.45 of OpenSSL's time already, so the change moves no row toward 1.00.
- **The P-256 inverse two rounds a pair.** A pair of rounds can update u and v once, with the
  product of the two rounds' factors and a division by 2^62, and so run two modular
  combinations where two rounds run four. The prototype gave the same inverse on 91,176
  comparisons of `bin/p256_equiv_test`. On the M1 Pro under `ch_cfg.cpu 0xe7` it took
  101,061 instructions of a P-256 key generation where the tree takes 101,158, 388,311 of an
  ECDH where it takes 388,707, and 157,302 of a signature where it takes 157,698. A round's
  cost is its 31 steps on the approximations, which a pair does not change, so the pair saves
  0.1% to 0.25% and is not worth a Lean proof. The prototype is not in the tree.

## The M1 Pro's run of 2603ef81

The M1 Pro's CSVs now hold a run of 2026-11-15 on 2603ef81, the code of
v0.8.0, against a build of OpenSSL 3.6.5, with every pass started below a
1-minute load of 8. The tree adds docs/decisions.md 229 to 234 to the M1
Pro's run of fb5a0c21.

No ratio crossed 1.00. SHA3-256 over 16 KiB stays at 1.01, the one M1 Pro
row behind OpenSSL; decision 231 records why no form measured moves it.
AES-GCM's 16 KiB rows read 0.97 to 0.99, where they read 0.94 to 0.98:
decision 234 changes no arm64 pass over whole blocks, and the 16 KiB rows
time the key's expansion and its powers in every record, as OpenSSL's
operation sets the key. No other ratio moved by 0.03 or more.

## The x86-64 run of 224e894f

The four x86-64 CSVs now hold one run of 2026-11-14 on 224e894f (bench
run 43602999116): the EPYC 7763 and, after 2 re-runs, a Xeon Platinum
8573C, beside OpenSSL 3.6.5. The tree adds docs/decisions.md 229 to 233
to the run of fb5a0c21. The M1 Pro's CSVs still hold fb5a0c21.

What moved by design, as ratios to OpenSSL:

- **RSA PKCS#1 v1.5 verification on the EPYC 7763**: 1.02 to 0.93 under
  gcc and 0.95 to 0.88 under clang at 2,048 bits, and 0.91 to 0.84 and
  0.86 to 0.82 at 3,072 (decision 233).
- **ML-KEM-768 encapsulation**: 1.00 to 0.93 under gcc and 0.96 to 0.88
  under clang on the 8573C, and 0.80 to 0.72 and 0.74 to 0.68 on the EPYC
  7763 (decision 232).
- **P-256 key generation under gcc on the 8573C**: 1.01 to 0.99
  (decision 232).

What moved with the host:

- **ChaCha20-Poly1305 on the 8573C**: the seal reads 0.97 under gcc and
  0.96 under clang, where the run of fb5a0c21 read 0.89 and 0.93. Seven
  runs of the one pass read 0.89 to 0.99 under gcc. Lab run 43608282872
  timed this tree, this tree without decision 229's wipe below
  `chacha20_block`, and the file before that decision, in turn on one
  8573C: each sealed 16 KiB in 4.51 to 4.57 µs under gcc against
  OpenSSL's 4.72, and the wipe took 5 to 15 ns a message. So the wipe
  does not account for the move. Poly1305 alone, which runs no
  `chacha20_block`, took 1.07 µs on this host and 0.99 on the last one.
- **AES-256-GCM's seal under clang on the 8573C**: 1.01, 1.54 µs against
  1.52. Both sides took 8% longer on this host than on the last one.

X25519's shared secret reads 1.00 under gcc on both CPUs. SHA-384 over
16 KiB stays at 1.04 to 1.07, and SHA3-256 over 16 KiB at 1.04 and 1.05
on the EPYC 7763; decisions 230 and 231 record why no form measured moves
either.

## The run of fb5a0c21

All five column groups now hold one tree, fb5a0c21, beside OpenSSL 3.6.5,
the release `tools/toolchain.env` pins since ba60e7c3. The four x86-64
CSVs are bench run 43385076493 of 2026-11-13: the EPYC 7763 and, after
20 re-runs, a Xeon Platinum 8573C. The M1 Pro's CSVs are a run of the
same day against a build of 3.6.5, with every pass started below a
1-minute load of 8. The tree adds docs/decisions.md 224 to 228 to the
runs of ddff5bce and cffe66b2.

What moved by design, as ratios to OpenSSL on the 8573C:

- **ChaCha20-Poly1305's seal**: 1.09 to 0.89 under gcc and 1.03 to 0.93
  under clang, and its open 1.01 to 0.86 and 0.98 to 0.91, on the one
  AVX-512 pass (decisions 226 and 228).

What moved with OpenSSL, whose 3.6.5 took less time than 3.6.4 on some
rows:

- **ML-KEM-768 on the 8573C**: OpenSSL's encapsulation and decapsulation
  took 0.86 and 0.89 of 3.6.4's time, so the encapsulation reads 1.00
  under gcc and 0.96 under clang, where it read 0.92 and 0.85 in bench
  run 43167193452 (decision 225).
- **X25519's shared secret**: OpenSSL's took 0.94 and 0.95 of 3.6.4's
  time on the two CPUs, so the ratio reads 0.99 under gcc on both, and
  0.95 and 0.94 under clang.

On the M1 Pro no OpenSSL row moved by 5% or more, and both sides of each
row took about 3% more time than in the run of cffe66b2, at a higher load.
P-256's shared secret reads 0.82 there, where it read 0.87.

## The run of 3322aa42

The four x86-64 CSVs now hold one run of 2026-11-09 on 3322aa42 (bench
run 42553779994): the EPYC 7763 and, after three re-runs, a Xeon
Platinum 8573C. The tree adds docs/decisions.md 199 to 206.

What moved by design, as ratios to OpenSSL on the EPYC 7763:

- **ChaCha20-Poly1305's seal**: 1.24 to 1.18 under gcc and 1.17 to 0.92
  under clang (decisions 199 and 206).
- **ML-DSA-87's key generation under gcc**: 1.26 to 0.60 (decision 200).
- **P-256 under gcc**: key generation 1.25 to 1.09, shared secret 1.16 to
  1.12, signature 1.11 to 0.96 (decisions 204 and 205).
- **X25519's shared secret under gcc**: 1.05 to 0.95 (decision 203).
- **P-384 verification under gcc**: 0.92 to 0.64 (decision 201).

What moved otherwise:

- **The 8573C's ChaCha20-Poly1305 seal under gcc**: 1.08 to 1.32. Its
  two parts took less time than in the run of 49796323, and the seal
  more: its time beyond the parts grew from 0.71 to 1.28 µs. The open
  did not move. The row varies between runs, with a spread of 11 to
  18% in each build: a second run on the same tree measured 5.26 µs
  where this one measured 5.44 (docs/decisions.md 207).

## The M1 Pro's run of cffe66b2

The M1 Pro's CSVs now hold a run of 2026-11-11 on cffe66b2, against the
pinned OpenSSL 3.6.4, with every pass started below a 1-minute load of
4.2. The tree adds docs/decisions.md 208 to 219 to the M1 Pro's run of
49796323.

What moved by design, as ratios to OpenSSL:

- **RSA PKCS#1 v1.5 verification**: 1.20 to 0.95 at 2048 bits and 1.15
  to 0.93 at 3072 (decisions 208 and 209).
- **P-256**: key generation 1.03 to 0.90, shared secret 1.16 to 0.87,
  signature 0.83 to 0.75 and verification 0.90 to 0.70 (decision 215).
- **ML-KEM-768 encapsulation**: 0.94 to 0.85.

SHA3-256 over 16 KiB stays at 1.01, the one M1 Pro row still behind
OpenSSL; its session runs `sha3_hw.c` on the SHA-3 instructions, which
decisions 216 to 219 do not change. Decision 219's wipe runs only in
sessions without `CH_CPU_CONSTANT_TIME_SHA3`, so it moves no row of
this column, which runs under `0xe7`.

## The run of ddff5bce

The four x86-64 CSVs now hold one run of 2026-11-10 and 11 on ddff5bce
(bench run 42920340913): the EPYC 7763 and, after 19 re-runs, a Xeon
Platinum 8573C. The tree adds docs/decisions.md 208 to 217, and the
timed values add `CH_CPU_BMI1`: 0xc3f on the EPYC and 0xf3f on the
8573C. bench/primitives.sh now compiles with the library's flags
(decision 213's note), so gcc's ML-KEM and P-256 rows no longer read
fast by 4 to 6%.

What moved by design, as ratios to OpenSSL on the EPYC 7763:

- **SHA3-256 over 16 KiB**: 1.22 to 1.03 under gcc and 1.11 to 1.04
  under clang (decisions 216 and 217).
- **ChaCha20-Poly1305's seal under gcc**: 1.18 to 0.86 (decisions 210
  and 211).
- **P-256's shared secret**: 1.12 to 1.10 under gcc and 1.08 to 1.05
  under clang (decision 212).
- **RSA-2048 PKCS#1 v1.5 verification under gcc**: 1.10 to 1.03
  (decision 209).

On the 8573C, SHA3-256 over 16 KiB moved from 1.23 to 0.93 under gcc
and from 1.10 to 0.94 under clang.

## The M1 Pro's run of 49796323

The M1 Pro's CSVs now hold a run of 2026-11-09 on 49796323, against a
build of the pinned OpenSSL 3.6.4, with every pass started below a
1-minute load of 5. The M1 Pro's last run came before docs/decisions.md
191 to 198. Its CSV now holds the ML-DSA-87 rows.

What moved by design, as ratios to OpenSSL:

- **ChaCha20-Poly1305**: 1.17 to 0.99 (decisions 193 and 194).
- **RSA-2048 PKCS#1 v1.5 verification**: 1.27 to 1.20 (decision 192).
- **ML-KEM-768 encapsulation**: 1.08 to 0.94, and SHA3-256 over 16 KiB
  1.04 to 1.01 (decision 198 for ML-KEM).
- **P-256's shared secret**: 1.29 to 1.16, and its key generation 1.04
  to 1.03 (decision 196).
- **ML-DSA-87**: key generation, signature and verification take 0.76,
  0.58 and 0.34 of OpenSSL's time.

The M1 Pro rows still behind OpenSSL are SHA3-256 over 16 KiB, P-256's
key generation and shared secret, and RSA verification.

## The run of 49796323

The four x86-64 CSVs now hold one run of 2026-11-08 on 49796323 (bench
run 42518780187): the EPYC 7763 and, after ten re-runs, a Xeon Platinum
8573C. The tree holds docs/decisions.md 191 to 196 and 198. Each agent
of that work had re-recorded only its own rows from runs of its own, so
this run puts every row of a column on one tree again.

What moved by design, as ratios to OpenSSL:

- **ML-DSA-87's signature**: 0.57 under gcc and 0.52 under clang on the
  EPYC, and 0.80 and 0.70 on the 8573C (decision 191).
- **P-256's shared secret**: 1.16 and 1.08 on the EPYC, and 1.00 and
  0.94 on the 8573C. Its verification: 0.91 and 0.83, and 0.78 and 0.73
  (decision 196).
- **SHA3-256 over 16 KiB**: 1.22 and 1.12 on the EPYC, and 1.29 and
  1.11 on the 8573C (decision 195).

What moved otherwise:

- **The 8573C host is slower than the last one.** It timed both
  libraries 15 to 25% slower; OpenSSL's RSA-2048 signature took 340 µs
  where it took 275. Only the ratios compare with the run of 15c37ef4.

## The run of 15c37ef4

The AVX-512 CSVs now hold a run of 2026-11-08 on 15c37ef4, on a Xeon
Platinum 8573C (bench run 42443861605). The run of 2026-11-01 came before
docs/decisions.md 175, 176 and 178, so its ML-DSA-87 and P-256 rows did
not show those three changes. The other job of the run drew an AMD EPYC
9V74 with no AVX-512 flags, not the EPYC 7763 of its CSVs, so those CSVs
keep their run.

What moved by design:

- **ML-DSA-87's key generation takes 0.27 of its time under gcc and 0.14
  under clang**, its signature 0.70 and 0.73, and its verification 0.61
  and 0.58. Key generation takes 292 µs under gcc and 183 µs under clang,
  where it took 1.10 and 1.28 ms.
- **P-256's shared secret takes 0.87 of its time under gcc and 0.90 under
  clang**, and its verification 0.93 and 0.87. The point formulas run the
  product and the square inline (decision 175).

What moved otherwise:

- **This host is faster than the last one.** OpenSSL's rows above the
  AEADs took 0.94 to 1.01 of their time, and its AEAD rows 0.78 to 0.83.
  chapulin's AEAD rows moved with them, 0.76 to 0.83.

## The run of 0b1608d1

The M1 Pro's CSV and the EPYC 7763's CSVs now hold runs of 2026-10-28
on 0b1608d1, the tree after docs/decisions.md 161 (bench run
40766184074 for the EPYC). In seven tries the bench job drew no Xeon
Platinum 8573C, so the AVX-512 CSVs keep the run of 41878157. The M1
Pro's run timed OpenSSL 3.6.4, the release tools/toolchain.env pins,
built as CI builds it, because Homebrew's `openssl@3` is now 3.5.9. Its
run of 67da657e timed Homebrew's 3.6.5. bench/results-primitives-calls.csv
holds the counts of this run, which the M1 Pro and the EPYC counted
alike.

What moved by design:

- **X25519 key generation takes 0.27 to 0.32 of its time, and a shared
  secret 0.74 to 0.91.** A public key adds 64 entries of a 30 KiB table
  of multiples of edwards25519's base point (decision 148), and the
  ladder swaps the points once a step (decision 152). On the M1 Pro key
  generation takes 10.7 µs and a shared secret 28.5 µs, where they took
  33.1 and 33.2.
- **The client sides of the handshakes take 0.64 to 0.87 of their time
  under the widest value.** Each draws an X25519 key and computes a
  shared secret. On the M1 Pro the client side of a pinned RSA-2048
  handshake takes 69.8 µs where it took 96.2.
- **The server sides of the ECDSA handshakes take 0.64 to 0.77 of their
  time under the widest value.** Beside X25519, the server's nonce now
  takes 32 drawn bytes of noise (decision 153): the calls file counts 22
  HMACs and 3 draws on that side where it counted 38 and 2.

What moved otherwise:

- **On the M1 Pro, OpenSSL 3.6.4's rows differ from 3.6.5's.** ML-KEM-768
  takes 0.51 to 0.62 of 3.6.5's time, P-384 verification 1.57 times, and
  the other rows 0.88 to 1.03 times. The ratios beside OpenSSL of those
  four rows moved with OpenSSL.
- **Short rows took up to 1.14 times their time on the M1 Pro, and up to
  1.11 times under clang on the EPYC.** The hashes, HMAC and Poly1305
  over 64 bytes and HKDF's label expansion moved most. On the M1 Pro the
  one-minute load average reached 9.3 in the run, and P-256's signature
  took 1.06 times its time. The run does not show what moved these rows.
- **On the EPYC under gcc RSA's signatures take 1.05 and 1.06 times their
  time**, and the server sides of the RSA handshakes 0.93 to 1.00 times.
  RSA on 64-bit words runs at one of two speeds on that CPU by where the
  linker places it (docs/performance-pitfalls.md).

## The run of 41878157

The x86-64 CSVs now hold runs of 2026-10-13 on the tree of
docs/decisions.md 130, 41878157, on an EPYC 7763 and on a Xeon Platinum
8573C (bench run 38390811369). The run drew no arm64 machine, so
bench/results-primitives-darwin-arm64-clang.csv keeps the run of
67da657e. The run counted the same calls as
bench/results-primitives-calls.csv, so that file keeps its counts.
Between ff287fcd and this tree two commits changed code that a row runs.
`chacha20_avx2.c` and `poly1305_avx2.c` write zero to ymm0 to ymm15
before they return (decision 129). A session with `CH_CPU_AVX512` beside
the VAES and AES bits runs each AES-GCM seal and open whole on a 512-bit
kernel (decision 130). On the Xeon the primitives' widest value is now
`0x33f`, `0x13f` and `CH_CPU_AVX512`, which no row of theirs reads
(bench/primitives.sh), and the record CSVs add rows under `0x31f`.

What moved by design, on the Xeon Platinum 8573C:

- **AES-GCM with the key set takes 0.48 to 0.54 of its time under `0x1f`
  in the same run.** Under `0x31f` the key set and a 16 KiB record take
  1.18 to 1.45 µs under gcc and 1.17 to 1.45 µs under clang, 0.93 to
  0.94 of OpenSSL 3.6.4's time under gcc and 0.88 to 0.94 under clang.
  Under `0x1f`, on `gcm_vaes.c`'s loops, the same rows take 2.46 to 2.83
  µs and 2.33 to 2.76 µs, 1.81 to 1.94 and 1.73 to 1.83 times OpenSSL's
  time. In the run of ff287fcd the `0x1f` rows read 1.88 to 2.03 times,
  and in decision 130's run of the kernel after review two jobs on this
  CPU model read 0.86 to 0.94 under `0x31f`.
- **Under `0x31f` a 16 KiB AEAD takes 0.46 to 0.54 of the sum of its
  stage rows.** The kernel runs the whole AEAD, and the stage rows still
  time the VAES loops, which it does not call (docs/performance.md,
  "Where a record's time goes"). So at 16 KiB the two check lines that
  add the seal's or the open's passes to the tag's fixed work read the
  parts 85% to 117% over the whole under that value, and every other
  check line under it within 2.6%.

What moved otherwise, on the Xeon Platinum 8573C:

- **This run's runner is again another machine of that model, and a
  slower one.** OpenSSL's rows in the primitives CSV took 1.03 to 1.04
  times their time in the run of ff287fcd, and its two RSA signatures
  1.11 times. chapulin's rows under `0x1` took 1.01 to 1.04 times, 1.035
  at the median under each compiler. In the record CSVs the rows under
  `0x3`, which run no 256-bit or 512-bit kernel, took 1.03 to 1.04 times
  at the median, OpenSSL's ChaCha20-Poly1305 rows 1.03 to 1.04 times and
  its AES-GCM rows 1.08 to 1.13 times. So the two runs compare by their
  ratios to OpenSSL, or by a row's move beside 1.035.
- **Poly1305 on its AVX2 and IFMA kernels takes 1.09 to 1.12 times its
  time, under both compilers.** Under `0x33f` Poly1305 over 16 KiB takes
  1.05 µs under gcc where it took 0.94, and 1.04 µs under clang where it
  took 0.93, and over 1,200 bytes 1.08 and 1.09 times its time.
  ChaCha20-Poly1305 over 16 KiB takes 1.15 to 1.16 times its time, and
  ChaCha20 alone 1.03 to 1.04 times. In the record CSVs Poly1305 over 16
  KiB took 1.11 times its time under `0x11f`, on `poly1305_ifma.c`, and
  under `0x1f`, on `poly1305_avx2.c`, 1.11 times under gcc and 1.09
  under clang, each with a spread of 0.3% at most in this run.
  `poly1305_ifma.c` did not change between the two trees. Decision 129
  changed `poly1305_avx2.c`, and on the EPYC 7763 its row under `0x1f`
  moved by 0.1% at most. The run does not show what moved these rows. In
  the table beside OpenSSL the ChaCha20-Poly1305 open now takes 1.03
  times OpenSSL's time under gcc where it took 0.93, and 0.99 of it
  under clang where it took 0.92.
- **Under clang RSA's signatures take 1.07 and 1.09 times their time**,
  306 and 751 µs where they took 285 and 686, and under gcc 1.03 and
  1.05 times, 324 and 773 µs where they took 313 and 733. The server
  sides of the RSA handshakes moved with them, up to 1.09 times. The two
  RSA-4096 verifications take 1.07 to 1.09 times their time, and
  ML-KEM-768's three rows 1.05 to 1.07 times. The run does not show what
  moved these rows past 1.035.
- **In the record CSVs the `refill` row takes 1.07 to 1.10 times its
  time at 16 KiB**, 117 to 120 ns where it took 109: the copy of a
  sealed record into the buffer each open row opens. Under `0x1f` the
  AES-GCM stage rows over 16 and 64 KiB took 1.03 to 1.08 times their
  time, and the whole rows 1.02 to 1.07 times. Under clang and `0x1f`
  the record layer's own work for a 16 KiB AES-GCM seal takes 141 ns
  where it took 177 and 180.

On the EPYC 7763:

- **OpenSSL's rows took 0.99 to 1.01 of their time, and under gcc no row
  of the primitives CSV moved by more than 2%.**
- **Under clang the RSA handshakes take 0.95 to 0.96 of their time, and
  the signature's own rows moved by 0.1% at most.** The server sides on
  the classic group take 1.47 and 4.38 ms where they took 1.54 and 4.62,
  the figures of the run of 58d534cb. Under clang SHA-256 and SHA-512
  over 64 bytes take 1.04 and 1.03 times their time, 120 and 211 ns
  where they took 115 and 204, and their five runs spread by 12% and 6%.
  No other row under `0x3f` moved by more than 2%.
- **In the record CSVs no AEAD row over 16 or 64 KiB moved by more than
  2%** under any value. The record layer's own rows moved by 6.4 ns at
  most, 0.98 and 1.07 times their time at the ends. The 1 KiB rows and
  the fixed costs took 0.95 to 1.09 times their time: the most, the
  Poly1305 tag's fixed work under clang and `0x7`, takes 209 ns where it
  took 193. The rows that are a difference of two timed rows
  (bench/record_rows.c) moved by more, and one of them,
  `counter_mode_tail_shifted` of AES-256 over 64 KiB under clang, reads
  −5.2 ns.

## The run of ff287fcd

The x86-64 CSVs now hold runs of 2026-10-12 on the tree of
docs/decisions.md 128, ff287fcd, on an EPYC 7763 and on a Xeon Platinum
8573C, and bench/results-primitives-darwin-arm64-clang.csv a run of the
same day on 67da657e, the commit that recorded them, whose code is
ff287fcd's. Between 58d534cb and this tree three changes reached code a row runs:
SHA-384 and SHA-512 in a host object (decisions 127 and 128), the signed
product of the multiply decomposition, which the 16-word X25519 field
alone calls, and `mlk_poly_frommsg`'s read of a message bit (both
decision 125). Against the run of 58d534cb, on the EPYC 7763:

- **Under `0x3f` SHA-384 and SHA-512 take 0.51 to 0.57 of their time
  under gcc and 0.39 to 0.47 under clang.** 16 KiB of SHA-384 take 23.2
  µs under gcc where they took 45.1, and 22.8 µs under clang where they
  took 48.2. 64 bytes take 227 ns where they took 401, and 205 ns where
  they took 523. Under `CH_CPU_AVX2` these rows run `sha512_avx2.c`'s
  kernel (decision 128), where the tree of 58d534cb ran the portable C.
- **Under `0x1` they take 0.69 to 0.74 of their time under gcc and 0.52
  to 0.65 under clang**, on `sha512_compress_blocks.c`, the plain C
  every session of a host object runs (decision 127). 16 KiB of SHA-384
  take 31.2 µs under gcc where they took 45.0, and 31.4 µs under clang
  where they took 48.2. 64 bytes take 297 ns where they took 405, and
  271 ns where they took 523.
- **Under gcc the 16-word X25519 field takes 0.81 of its time**: 1.60 ms
  for either row under `0x1` where it took 1.97. Decision 125 wrote the
  decomposition's signed product as a ladder with no correction after
  the products, and timed no host row. Under clang the two rows moved by
  1.4% at most. Under gcc the handshakes under `0x1` moved with the
  field: a client's side of the three pinned handshakes takes 3.28 to
  3.33 ms where it took 4.03 to 4.15, and of the three on the hybrid
  group 3.39 to 3.47 ms where it took 4.14 to 4.25.
- **Under clang the 32-bit P-256 files and the RSA ladder read 0.89 to
  0.90 of their time under `0x1`, and no code of theirs changed.**
  P-256's three rows take 1.80 to 1.94 ms where they took 1.99 to 2.16,
  and an RSA-2048 signature 92.3 ms where it took 103.4. On the Xeon the
  same five rows moved by 0.3% at most, so the move is not a change to
  their code (docs/performance-pitfalls.md, on where the
  linker places a function).
- **RSA on 64-bit words moved without a change to its code, as it has
  before on this CPU.** Under gcc and `0x3f` an RSA-2048 signature takes
  1.27 ms where it took 1.35, and an RSA-3072 one 3.64 ms where it took
  3.83. Under clang the server sides of the RSA handshakes take 1.05
  times their time, 1.54 and 4.62 ms on the classic group where they
  took 1.47 and 4.38, while the signature's own rows moved by 0.1% at
  most. docs/performance-pitfalls.md has the two speeds.
- Under gcc ML-KEM-768's three rows and P-384's verification take 1.02
  to 1.03 times their time. No other row under `0x3f` moved by more than
  2% under gcc or 2.1% under clang.

On the Xeon Platinum 8573C:

- **This run's runner is again another machine of that model.**
  OpenSSL's rows in the primitives CSV took 0.95 to 0.99 of their time
  in the run of 58d534cb under gcc and 0.96 to 1.00 under clang, so the
  two runs compare by their ratios to OpenSSL.
- **Under `0x13f` SHA-384 and SHA-512 take 0.57 to 0.58 of their time
  under gcc and 0.44 to 0.63 under clang.** 16 KiB of SHA-384 take 26.8
  µs under gcc where they took 46.9, and 26.1 µs under clang where they
  took 41.4. 64 bytes take 252 ns where they took 433, and 225 ns where
  they took 511. Under `0x1` the plain C takes 30.4 and 31.3 µs where
  the portable C took 46.8 and 41.3, and 276 and 247 ns where it took
  432 and 512.
- **Under gcc the 16-word X25519 field takes 0.82 of its time**, 1.87 ms
  where it took 2.29, and under clang 1.03 times, 1.98 ms where it took
  1.92.

On the M1 Pro, against the run of d699bec6:

- **Under `0xe7` the 64-byte rows of the hashes read 0.49 to 0.82 of
  their time, and no code of theirs changed.** 2a80e289 made the bench's
  sink consume one byte of an output where it consumed every byte
  (docs/performance-pitfalls.md). HMAC and Poly1305 over 64
  bytes and HKDF's label expansion read 0.74 to 0.82 of their time for
  the same reason, and the same primitives' rows over 1,024 and 1,200
  bytes 0.87 to 0.95. The ChaCha20-Poly1305 seal
  over 64 bytes read 0.96. No other row under `0xe7` moved by more than
  3%.
- **Under `0x1` SHA-384 and SHA-512 take 0.40 to 0.57 of their time**,
  on `sha512_compress_blocks.c` (decision 127). 16 KiB of SHA-384 take
  29.3 µs where the portable C took 51.9, and 64 bytes 244 ns where they
  took 607, a part of which is the sink's.
- **Under `0x1` the handshake rows that no RSA signature fills take 0.91
  to 0.95 of their time.** A client's side of the pinned ECDSA P-256
  handshake takes 2.06 ms where it took 2.21. Under Apple clang the
  16-word X25519 field takes 885 µs where it took 901 (decision 125), so
  a client's two operations account for 34 µs of those
  149. Nothing read
  accounts for the rest.

## The run of 58d534cb

The x86-64 CSVs now hold runs of 2026-10-11 on the tree of
docs/decisions.md 124, 58d534cb, on an EPYC 7763 and on a Xeon Platinum
8573C. The two files this note reads still hold the runs of d699bec6:
decision 124 changed x86-64 code alone. Against the run of 9ac23a2e, on
the EPYC 7763:

- **Under clang ML-KEM-768 takes 0.90 to 0.92 of its time**: 16.7 µs
  for a key generation where it took 18.5, 18.6 µs for an encapsulation
  where it took 20.4, and 20.4 µs for a decapsulation where it took
  22.2. Under clang `keccak_avx2.c`'s permutation now aligns its frame
  to 32 bytes, as gcc's always did (decision 124). Under gcc the three
  rows moved by 1% at most.
- **Under clang a handshake on the hybrid group takes 0.97 to 0.98 of
  its time at the ends that changed**: the client side of each of the
  three pinned handshakes, 244, 195 and 215 µs where it took 249, 200
  and 220, and the server side of the ECDSA P-256 one, 152 µs where it
  took 157. The RSA handshakes' server sides, which a signature of 1.5
  and 4.4 ms fills, did not move, and under gcc no handshake moved by
  more than 0.5%.
- **The 64-byte rows of the hashes read 0.67 to 0.88 of their time
  under both compilers, and no code of theirs changed.** 2a80e289 made
  the bench's sink consume one byte of an output where it consumed
  every byte, a load, an add and a store for each (docs/performance-pitfalls.md).
  HMAC, HKDF's label expansion, Poly1305 and the
  ChaCha20-Poly1305 seal read 0.70 to 0.96 of their time for the same
  reason. No other row under `0x3f` moved by more than 2%.

On the Xeon Platinum 8573C:

- **This run's runner is another machine of that model, and a faster
  one.** OpenSSL's rows in the primitives CSV took 0.96 to 0.99 of their
  time in the run of 3be3f3f7 under gcc and 0.94 to 0.99 under clang, so
  the two runs compare by their ratios to OpenSSL.
- **Under clang ML-KEM-768 takes 0.92 to 0.93 of its time**, 17.6, 19.5
  and 21.6 µs where it took 19.1, 21.1 and 23.1, which puts its
  encapsulation at 0.94 of OpenSSL's time where it was 0.99.

## The run of 9ac23a2e

The x86-64 CSVs now hold runs of 2026-10-11 on the tree of
docs/decisions.md 123. The EPYC 7763's are of 9ac23a2e. The Xeon
Platinum 8573C's are of 3be3f3f7, which differs from 9ac23a2e in
bench.yml and in one paragraph of docs/performance.md, so it times the
same code. The two files this note reads still hold the runs of
d699bec6: decisions 120 to 123 changed x86-64 code alone. In a run of
9ac23a2e on the M1 Pro every row that counts instructions retired within
1% of what it retired in the earlier run, and each end of each handshake
made the same calls. Against the run of d699bec6, on the EPYC 7763:

- **RSA verifies in 0.45 to 0.62 of its time under `0x3f` and gcc, and
  in 0.42 to 0.58 under clang.** `CH_CPU_AVX2` without
  `CH_CPU_AVX512_IFMA` runs the public operation on `rsa_avx2.c`
  (decision 122). An RSA-4096 PKCS#1 v1.5 verification takes 63.0 µs
  under gcc where it took 140.
- **Under gcc RSA runs faster wherever it runs on `rsa_mont64.c`.** A
  gcc build for x86-64 runs that file's products in rows of four words
  on `_addcarry_u64` chains (decision 122). Under `CH_CPU_PROBED` alone,
  which states neither `CH_CPU_AVX2` nor `CH_CPU_AVX512_IFMA` and so
  runs the public operation on `rsa_mont64.c`, a verification takes 0.75
  to 0.86 of its time, and under `0x3f` a signature takes 0.91 and 0.85
  of it. Under clang, which keeps the loops, neither moved. A signature
  under `CH_CPU_PROBED` alone runs `rsa_sign.c`'s ladder, which calls
  nothing in `rsa_mont64.c`, and under gcc it did not move.
- **Under `0x3f` the client side of a pinned RSA-3072 handshake takes
  166 µs under gcc, where it took 212, and 149 µs under clang, where it
  took 193.** Under gcc the server side takes 3.90 ms where it took
  4.77.
- **An AES key expansion takes 24.4 ns for AES-128 and 25.9 ns for
  AES-256 under gcc, where it took 432 and 526** (decision 123), so
  `rec_seal` of a 1 KiB AES-128-GCM record under `0x1f` takes 400 ns
  where it took 810.
- **Three P-256 rows under `CH_CPU_PROBED` alone read 1.11 times their
  earlier time under clang, and the two RSA signatures 1.07 times.** The
  tree's code is not the cause. The pinned clang compiles
  `p256_field.c`, `p256_point.c`, `p256_scalar.c`, `p256_ecdh.c` and
  `p256_sign.c` to the same code bytes from both trees, and the RSA
  handshakes' server side, which signs on the same files in another
  program, did not move. docs/performance-pitfalls.md records the same
  effect on this CPU: where the linker places a loop moves a row by
  about a tenth.

On the Xeon Platinum 8573C:

- **The server side of a pinned RSA-2048 handshake takes 423 µs under
  gcc, where the run of d699bec6 read 1.30 ms, and the RSA-3072 one
  877 µs, where it read 3.70 ms.** Under `0x13f` the server signs on
  `rsa_ifma_sign.c` (decision 120): an RSA-2048 PSS signature takes
  320 µs where it took 1.24 ms.
- **This run's runner is another machine of that model, and a slower
  one.** OpenSSL's rows in the primitives CSV took 1.04 to 1.08 times
  their time in the run of d699bec6 under gcc and 1.09 to 1.17 times
  under clang, and most of chapulin's rows that no decision changed read
  slower by about as much, so the two runs compare by their ratios to
  OpenSSL. bench.yml's `avx512_model` input now holds the AVX-512 job to
  a CPU model: this run's first draw with AVX-512 IFMA was an AMD EPYC
  9V74.

## The run of d699bec6

Both CSVs now hold runs of d699bec6, on 2026-10-09, the tree of
docs/decisions.md 119, on which the bench's RSA verify rows hand
`ch_cfg.cpu` to the verifiers. The commit that landed, 6381f62a, differs
from d699bec6 in comments, in clang-format's line breaks and in one bit
name a CSV header lists, so it times the same code. The M1 Pro ran under
`0xe7`. Against the run of 7e58f05f on 2026-10-08, the tree of decision
117:

- **RSA verifies in 0.73 to 0.85 of its time, and signs in 0.80 of it
  under `0xe7`.** Decision 118 multiplies and squares in blocks of four
  words under clang for arm64. An RSA-2048 PSS signature takes 655 µs
  where it took 813 µs. Under `CH_CPU_PROBED` alone the signer still runs
  the 16x16 decomposition, and its time does not move.
- **The handshakes under `CH_CPU_PROBED` alone take 1.00 to 1.25 times
  their earlier time, and under `0xe7` none that runs no RSA moved.** The
  tree is not the cause. A build of 7e58f05f timed beside this tree's on
  the same afternoon took 2.21 to 2.27 ms for the client side of the
  pinned ECDSA handshake under `CH_CPU_PROBED` alone, as this tree's
  did, where the run of 7e58f05f recorded 1.90 ms. The machine's state
  differed between the two runs.
- **x86-64 now has two runners in docs/performance.md**: an EPYC 7763,
  which has no AVX-512, and a Xeon Platinum 8573C, which has AVX-512
  IFMA, so a session that states `CH_CPU_AVX512_IFMA` verifies RSA on
  `rsa_ifma.c` there (decision 119).

## The run of 54b479ca

Both CSVs held runs of 54b479ca, on 2026-10-06, the tree of
docs/decisions.md 100: ML-KEM's matrix sampler squeezes eight groups a
call. The M1 Pro ran under `0xe7`, as in the run of 914adee9 below. The
x86-64 runner was an AMD EPYC 9V74, where earlier runs were mostly on an
EPYC 7763, so its times compare with that run's only as ratios to
OpenSSL's.

| row | M1 Pro, 914adee9 | M1 Pro, 54b479ca |
| --- | --- | --- |
| mlkem768_keygen, µs | 20.4 | 13.9 |
| mlkem768_encaps, µs | 22.3 | 15.8 |
| mlkem768_decaps, µs | 24.5 | 18.0 |

- **ML-KEM-768 runs in 0.68 to 0.73 of its time on the M1 Pro.** With
  Keccak on the SHA-3 instructions, the three-byte squeezes had become
  the largest cost the sampler left.
- **On the x86-64 runner ML-KEM-768 takes 1.32 to 2.62 times OpenSSL's
  time**, where the EPYC 7763 run of e656fd3a read 1.61 to 3.04. Keccak's
  rounds and the NTTs take most of the rest under gcc 13 at `-O2`.

## The run of 914adee9

The M1 Pro's CSV now holds the run of 914adee9, on 2026-10-06, the tree
of docs/decisions.md 99: under `CH_CPU_CONSTANT_TIME_SHA3` an arm64
object that clang compiled runs Keccak on the ARMv8 SHA-3 instructions.
The M1 Pro's widest value is now `0xe7`, `0x67` with that bit. The
x86-64 runner has no such instructions, and its CSV still holds the run
of e656fd3a. The first column below is the run of e656fd3a under
`0x67`.

| row | M1 Pro, `0x67` | M1 Pro, `0xe7` |
| --- | --- | --- |
| sha3_256, 16 KB, ns per byte | 1.80 | 1.14 |
| sha3_256, 64 B, ns per byte | 4.72 | 3.12 |
| shake128_squeeze, 16 KB, ns per byte | 1.46 | 0.95 |
| shake256_squeeze, 16 KB, ns per byte | 1.79 | 1.17 |
| mlkem768_keygen, µs | 24.2 | 20.4 |
| mlkem768_encaps, µs | 26.3 | 22.3 |
| mlkem768_decaps, µs | 28.6 | 24.5 |
| ECDSA P-256 hybrid handshake, both ends, µs | 419 | 394 |
| ECDSA P-256 hybrid handshake, client side, µs | 262 | 245 |
| ECDSA P-256 hybrid handshake, server side, µs | 155 | 148 |

What the rows say:

- **SHA3-256 and SHAKE run in about 0.65 of their time over long
  messages.** That is OpenSSL's time for SHA3-256 over 16 KB, on the
  same four instructions.
- **ML-KEM-768 runs in 0.85 of its time.** A key generation took 316,072
  instructions, where it took 396,914, and each operation is now ahead
  of OpenSSL's.
- **A hybrid handshake runs in 0.94 of its time.** ML-KEM is a small
  part of it: each end runs two key expansions and one decapsulation or
  encapsulation, beside an ECDSA signature or verification.
- **The M1 Pro ran other work.** Its one-minute load average was 5.98
  at the start of the run and 4.69 at the end. Of the 80 rows this
  change did not touch, 71 read within 1% of the last run's, and their
  median is 0.996 of it. The four RSA-3072 verification rows read 5%
  below, under both values; this change runs no code they run.

## The run of e656fd3a

The tables below are from the run of e54b20c3. The CSVs now hold the
run of e656fd3a, on 2026-10-06, the tree of docs/decisions.md 98:
`sha3.c` writes its round out lane by lane and moves eight bytes at a
time. This section states what that run moved, and the tables and
rankings below have not been brought up to it. Each row is under its
machine's widest value, `0x67` on the M1 Pro and `0x3f` on the x86-64
runner, an AMD EPYC 7763 in both runs.

| row | M1 Pro, before | M1 Pro, now | x86-64, before | x86-64, now |
| --- | --- | --- | --- | --- |
| sha3_256, 16 KB, ns per byte | 3.68 | 1.80 | 18.0 | 3.12 |
| sha3_256, 64 B, ns per byte | 6.14 | 4.72 | 38.6 | 8.30 |
| shake128_squeeze, 16 KB, ns per byte | 1.89 | 1.46 | 14.3 | 3.16 |
| shake256_squeeze, 16 KB, ns per byte | 2.21 | 1.79 | 17.5 | 3.74 |
| mlkem768_keygen, µs | 24.6 | 24.2 | 138 | 58.2 |
| mlkem768_encaps, µs | 26.4 | 26.3 | 148 | 66.1 |
| mlkem768_decaps, µs | 28.6 | 28.6 | 162 | 80.3 |
| ECDSA P-256 hybrid handshake, both ends, µs | 414 | 419 | 1,135 | 814 |
| ECDSA P-256 hybrid handshake, client side, µs | 260 | 262 | 772 | 533 |
| ECDSA P-256 hybrid handshake, server side, µs | 153 | 155 | 357 | 274 |

What the rows say:

- **gcc gains from the round, clang from the bytes.** Under gcc 13 the
  x86-64 runner runs SHA3-256 in a sixth of the time and ML-KEM-768 in
  0.42 to 0.50 of it, because gcc never unrolled the standard's loops.
  Under Apple clang the M1 Pro runs SHA3-256 over 16 KB in half the
  time, because clang had unrolled the loops and the absorb's byte
  loop was what was left.
- **ML-KEM-768 did not move on the M1 Pro.** Its permutation was
  already unrolled there, and it squeezes three bytes a call, which
  eight bytes at a time cannot serve. Its instruction counts rose by
  0.3 to 0.8%: 393,746 to 396,914 for a key generation.
- **The M1 Pro ran other work.** Its one-minute load average was 3.5
  at the start of the run, and the rows this change did not touch read
  a median of 3% above the last run's, from 1% below to 8% above. Their
  instruction counts did not move, and both sides of a ratio beside
  OpenSSL are of one run.
- **The classic RSA handshakes on the x86-64 runner read 9 to 12%
  above the last run's, and the change is not why.** A pinned RSA-2048
  handshake's server side takes 2.07 ms where it took 1.88, in two
  runs, and it calls nothing in `sha3.c`. The signature's own row, in
  the other program, stayed at 1.74 ms. A build of this tree with
  `-falign-functions=64` put that row at 1.93 ms and left the
  handshake's at 2.07: on that CPU, under gcc 13, RSA on 64-bit words
  runs at one of two speeds by where the linker places it, and the
  handshake program now holds the slower placement. On the M1 Pro the
  same handshake's instruction count did not move. docs/performance-pitfalls.md
  lists it.

## Machine and method

- Apple M1 Pro (8 performance and 2 efficiency cores), macOS 26.6.2
  (Darwin 25.6.0), Apple clang 21.0.0, `-std=c11 -O2`, the packaged
  object's level. Tree e54b20c3, one run, on 2026-10-05.
- Since 2026-11-10 bench/primitives.sh and bench/aead.sh compile chapulin
  with the flags `make print-lib-cflags` prints, as bench/record.sh does.
  Their own list lacked `-fno-strict-aliasing`. Under gcc 13.3 on the
  EPYC 7763 a CSV from that list reads the ML-KEM-768 encapsulation 6% and
  the P-256 shared secret 4% below the library's code at tree 5a36a180,
  and within 1% of it after docs/decisions.md 212 and 214. clang's two
  rows read the same under both lists.
- Every timed program is a host object, which holds each fast path
  beside the portable code (docs/decisions.md entry 89), and each row
  runs under two `ch_cfg.cpu` values:
  - `0x1`, `CH_CPU_PROBED` alone, is a caller that states nothing. Every
    operation built on the widening multiply runs ct.h's 16x16
    decomposition, X25519 the 16-word field, RSA signing the ladder of
    rsa_sign.c, and the hashes portable C. A device object runs the same
    code for those. Three things a device object does not run, a host
    session runs whatever it states: ChaCha20 on the NEON path, where a
    device object runs chacha20.c's portable loop, which bench/aead.sh
    times; RSA's public operation on rsa_mont64.c's 64-bit words, where
    a device object runs rsa_mont.c's 32-bit words (docs/decisions.md
    95); and the two ECDSA verifiers on 64-bit words, P-256's on the
    wide files and P-384's on the p384_wide files, where a device object
    runs the 32-bit words of p256.c and p384.c (docs/decisions.md 96 and
    97).
  - `0x67` is every bit this CPU has that an object reads:
    `CH_CPU_CONSTANT_TIME_AES`, `CH_CPU_CONSTANT_TIME_MULTIPLY`,
    `CH_CPU_CONSTANT_TIME_SHA256` and `CH_CPU_CONSTANT_TIME_SHA512`. The
    multiply bit picks the native copies of poly1305.c and mlkem_poly.c,
    the vector Poly1305, x25519_wide.c's field, for P-256's key exchange
    and signing the wide files and their table of multiples of G
    (docs/decisions.md 94), and for RSA signing rsa_sign64.c, which
    signs by the Chinese remainder theorem and checks each signature
    (docs/decisions.md 95). The two hash bits run SHA-256, SHA-384 and
    SHA-512 on the CPU's instructions, and HMAC, HKDF and a handshake's
    key schedule and transcript over them (docs/decisions.md 93). The
    AES bit changes no row of this file. The CPU has the SHA-3
    instructions too, and `CH_CPU_CONSTANT_TIME_SHA3` picks nothing yet,
    so the value leaves it out.
- Each row is the median over 5 runs of each run's median of 101
  samples. Under `0x1` RSA signing and the RSA handshakes take 11 to 19
  samples a run; the CSV's samples column says which. The method is in
  bench/primitives.c.
- The clock is the thread's CPU time, so the time the machine gave to
  other work is in no sample. OpenSSL's rows are `openssl speed`, which
  divides by its process's user CPU time.
- The program asks macOS for the user-interactive class, which it
  places on performance cores first.
- The instructions column holds what one operation retired, as macOS
  counts them for the process. Linux gives the program no such count, so
  the column is empty there.

## Load and variance

The run started at a 1-minute load average of 2.13 and ended at 2.17,
and its five runs started at 2.13, 3.31, 3.31, 1.92 and 2.11.

The CPU clock kept that load out of most figures. Inside one run the
largest 25th-to-75th percentile spread is 11.1%, on sha256 at 16 KB
under `0x1`, and 5.7% among the handshakes. Between runs the largest
spread is 8.9%, on the same row, and 3.4% among the handshakes and among
OpenSSL's rows. SHA-3 and the SHAKEs, the DRBG, ChaCha20, the verifiers
and ML-KEM's key generation run the same code under both values. Their
two rows differ by 2.5% on p384_ecdsa_verify and by 0.6% at most on the
rest, which is the floor a difference between two rows of this run has
to pass.

The clock cannot keep out a run that macOS places on efficiency cores,
which take about three times as long for the same code. No row of this
run shows one: such a run moves a row's spread between runs past 100%,
and bench/primitives.sh warns of a row that moved by more than half.

`bench/primitives.sh --quick` numbers are not measurements. Its three
0.1 ms samples once read `p256_ecdsa_verify` at 3.06 ms, against 1.25 ms
in a full run.

## Handshakes, measured

One sample is one handshake, both ends in one process
(bench/primitives_handshake.c, the pairing
test/tcp_nonblocking_loop_test.c drives), from two fresh sessions to
both ends connected. Both ends state the same `ch_cfg.cpu` value. Client
side and server side are the time spent inside each end's calls. The
hybrid rows add `-DCH_KEX_PQ`: the client offers X25519MLKEM768 alone and
the server selects it. Milliseconds:

| handshake | `ch_cfg.cpu` | whole | client side | server side |
|---|---|---:|---:|---:|
| pinned RSA-2048 | 0x1 | 57.4 | 1.83 | 55.6 |
| pinned RSA-2048 | 0x67 | 1.16 | 0.11 | 1.05 |
| pinned RSA-3072 | 0x1 | 187.5 | 1.88 | 185.6 |
| pinned RSA-3072 | 0x67 | 3.35 | 0.16 | 3.19 |
| pinned ECDSA P-256 | 0x1 | 4.90 | 1.88 | 3.02 |
| pinned ECDSA P-256 | 0x67 | 0.29 | 0.17 | 0.12 |
| pinned RSA-2048, hybrid | 0x1 | 57.8 | 2.03 | 55.7 |
| pinned RSA-2048, hybrid | 0x67 | 1.29 | 0.20 | 1.09 |
| pinned RSA-3072, hybrid | 0x1 | 187.6 | 2.09 | 185.5 |
| pinned RSA-3072, hybrid | 0x67 | 3.49 | 0.25 | 3.24 |
| pinned ECDSA P-256, hybrid | 0x1 | 5.05 | 1.99 | 3.06 |
| pinned ECDSA P-256, hybrid | 0x67 | 0.41 | 0.26 | 0.15 |

Before docs/decisions.md 95 an RSA server's side took 37.5 ms and
146.3 ms under the multiply bit, on the native copy of the ladder, and
an RSA-3072 client's 0.77 ms, with its verifier on 32-bit words. Before
docs/decisions.md 96 an ECDSA client's side took 3.02 ms under `0x1` and
1.29 ms under `0x67`, with its verifier on 32-bit words.

The pairing gives the server no ticket key, so it times no resumed
handshake.

## Where a handshake's time goes

The call counts are measured, and identical under clang on macOS and gcc
13 on arm64 and x86-64 Linux. In every pinned handshake each end calls
x25519_base once and x25519 once. The client calls the verifier once
and HKDF-Expand-Label 18 times. The server calls the signer once and
HKDF-Expand-Label 17 times.

Each share below is a sum: the call count times that primitive's
per-operation median, as a percent of the measured side. The rest is the
measured side minus those sums. It holds the transcript hashing, the
Finished MACs, the record protection of the handshake flight and the
parsing.

| side | `ch_cfg.cpu` | x25519 pair | verify or sign | HKDF-Expand-Label | rest |
|---|---|---:|---:|---:|---:|
| RSA-3072 client | 0x1 | 93% | 4.6% | 1.4% | 1.2% |
| RSA-3072 client | 0x67 | 40% | 54% | 2.3% | 3.1% |
| ECDSA client | 0x1 | 93% | 5% | 1.4% | 0.8% |
| ECDSA client | 0x67 | 38% | 57% | 2.2% | 2.9% |
| RSA-3072 server | 0x1 | 0.9% | 99% | 0.0% | 0.1% |
| RSA-3072 server | 0x67 | 2.0% | 98% | 0.1% | -0.1% |
| ECDSA server | 0x1 | 58% | 41% | 0.8% | 0.6% |
| ECDSA server | 0x67 | 53% | 39% | 2.9% | 4.8% |

The rest runs from -0.1% to +4.8% of a side. So the public-key
operations account for nearly all of the time. Under `0x1` the x25519
pair is the largest part of every side but the RSA server's: an RSA
verifier runs on 64-bit words under both values (docs/decisions.md 95),
and takes 4.6% of an RSA-3072 client's side. Under `0x67` the pair
falls from 1,745 us to 64 us, and the verifier or the signer is the
largest part of every side but one. The one is the ECDSA server's side,
121 us. Its signer runs the wide P-256 files (docs/decisions.md 94) and
takes 48 us, the pair takes 64 us, and the 17 HKDF-Expand-Label calls
take 3.5 us on the SHA-256 instructions (docs/decisions.md 93).

What the hybrid adds shows under `0x67`. The client adds two ML-KEM-768
key generations and one decapsulation: handshake_flight.c calls
mlkem_keygen_dk once to build the ClientHello and once before it
decapsulates, and bench/results-primitives-calls.csv measures that
count. Its side grows by 90 to 93 us on the three handshakes, where
those three rows sum to 78 us. The server adds one encapsulation, and
the ECDSA server's side grows by 32 us, against that row's 26 us. The
rest of each difference is the larger hello and ServerHello to write,
hash and parse. An RSA server's side takes 1.05 ms or more under `0x67`
and 55 ms or more under `0x1`, so there the difference is near or below
the side's spread.

A resumed PSK handshake (psk_dhe_ke) skips the verifier and keeps the
x25519 pair and the key schedule. The RSA-3072 client side minus the
verify row is 1.79 ms under `0x1` and 0.073 ms under `0x67`.

## Ranking: once-per-handshake costs

Microseconds per operation under each value, then OpenSSL 3.6.5's
`openssl speed` row for the same operation on the same machine, where it
has one. The last column says who calls it and how often.

| primitive | 0x1 | 0x67 | OpenSSL | called by |
|---|---:|---:|---:|---|
| rsa_pss_sign_3072 | 183,687 | 3,129 | | server, once, RSA-3072 identity |
| rsa_pss_sign_2048 | 53,817 | 986 | | server, once, RSA-2048 identity |
| p256_sign | 1,230 | 47.6 | 17.2 | server, once, ECDSA identity |
| p256_ecdh | 1,131 | 76.7 | 39.6 | both ends, once each, when secp256r1 runs (docs/decisions.md 63) |
| p256_ecdh_keygen | 1,132 | 18.3 | 9.15 | both ends, once each, when secp256r1 runs |
| x25519, x25519_base | 873, 872 | 32.0, 32.0 | 29.2, 29.8 | both ends, once each |
| p384_ecdsa_verify | 258 | 265 | 299 | client, per P-384 signature, TRUST=webpki |
| rsa_pss_verify_4096 | 149 | 149 | | client, TRUST=webpki |
| rsa_pkcs1_verify_4096 | 142 | 142 | | client, per RSA-4096 link, webpki |
| p256_ecdsa_verify | 97.8 | 97.8 | 52.6 | client, once, TRUST=raw-ecdsa; per link, webpki |
| rsa_pss_verify_3072 | 85.8 | 85.8 | | client, once, TRUST=raw-rsa default |
| rsa_pkcs1_verify_3072 | 80.7 | 80.7 | 29.3 | client, per link, webpki |
| rsa_pss_verify_2048 | 40.1 | 40.1 | | client, once |
| rsa_pkcs1_verify_2048 | 36.5 | 36.5 | 13.9 | client, per link, webpki |
| mlkem768_decaps | 29.9 | 28.6 | 35.6 | client, once, when the hybrid runs |
| mlkem768_encaps | 27.5 | 26.4 | 22.6 | server, once, when it selects the hybrid |
| mlkem768_keygen | 24.4 | 24.6 | 34.4 | client, twice, when the hybrid runs |
| hkdf_expand_label | 1.43 | 0.21 | | client 18, server 17 |

`openssl speed` signs RSA with PKCS#1 v1.5 padding, which chapulin does
not sign, so the two signing rows have no OpenSSL figure here: it signs
RSA-2048 in 536 us and RSA-3072 in 1,562 us that way. Under `0x67`
chapulin signs by the Chinese remainder theorem on 64-bit words and
checks each signature with the public exponent before it returns it
(docs/decisions.md 95). Under `0x1` it runs rsa_sign.c's ladder on the
decomposition, with no CRT.

For a client under `0x1`, the x25519 pair is the largest cost in both
pinned modes. Under `0x67` the pair takes 64 us, and the verifier is
the largest cost of every client: 54% of an RSA-3072 client's side and
57% of an ECDSA client's. For a server with an RSA identity,
rsa_pss_sign is its whole side, to within the spread, under either
value. For a server with an ECDSA identity under `0x67`, the pair is the
largest cost and the signer, 48 us, the second.

## Ranking: per-byte costs

Nanoseconds per byte at 16 KB, then 64 B (32 B for the DRBG, whose
common draw is 32 bytes), under `0x1`; then under `0x67` where a bit
changes the row.

| primitive | 16 KB | 64 B | `0x67`, 16 KB | where a connection runs it |
|---|---:|---:|---:|---|
| hmac_sha256 | 4.57 | 26.2 | 0.41 | key schedule, Finished; short inputs |
| sha256 | 4.51 | 11.0 | 0.41 | transcript, inside HMAC and HKDF |
| sha3_256 | 3.68 | 6.14 | | inside ML-KEM |
| sha384, sha512 | 3.00, 3.00 | 8.60, 9.10 | 0.70, 0.70 | certificate signatures, webpki; the SHA-384 suite |
| chacha20_poly1305_seal | 2.38 | 8.70 | 0.63 | every sent record |
| chacha20_poly1305_open | 2.38 | 8.38 | 0.63 | every received record |
| shake256_squeeze | 2.21 | 5.08 | | inside ML-KEM |
| poly1305 | 1.90 | 2.31 | 0.16 | the hash half of the AEAD |
| shake128_squeeze | 1.89 | 5.08 | | inside ML-KEM |
| drbg | 1.48 | 3.52 | | every ch_rand_bytes call |
| chacha20 | 0.47 | 3.63 | | the cipher half of the AEAD |

A 1,200-byte record costs 3.20 us to seal under `0x1` and 1.13 us under
`0x67`. Record protection costs as much as the RSA-3072 client handshake
after about 789 KB sealed or opened under `0x1` and 250 KB under `0x67`,
and as much as the ECDSA client handshake after about 791 KB and
269 KB. A connection that moves less than that spends most of its
crypto time in the handshake.

Under `0x1` Poly1305 is the slower half of the AEAD by a factor of four,
1.90 ns against the vector ChaCha20's 0.47. The multiply bit takes it to
0.16, and ChaCha20 becomes three quarters of the seal.

The hash bits take SHA-256 from 4.51 ns a byte to 0.41, and SHA-384 and
SHA-512 from 3.00 to 0.70. No bit changes SHA3-256 and the SHAKEs, so
under `0x67` Keccak is the slowest hashing a connection runs, at 1.89 to
3.68 ns a byte.

## What the wider value changes

Time under `0x1` over time under `0x67`, from the rows above:

| row | ratio |
|---|---:|
| p256_ecdh_keygen | 61.8 |
| rsa_pss_sign_3072, rsa_pss_sign_2048 | 58.7, 54.6 |
| x25519, x25519_base | 27.3, 27.3 |
| p256_sign | 25.8 |
| p256_ecdh | 14.7 |
| poly1305, 16 KB | 12.2 |
| sha256, hmac_sha256, 16 KB | 11.1, 11.1 |
| hkdf_expand_label | 6.95 |
| sha384, sha512, 16 KB | 4.30, 4.28 |
| chacha20_poly1305_seal, 16 KB | 3.76 |
| mlkem768 keygen, encaps, decaps | 0.99 to 1.05 |
| RSA-3072 handshake, server side | 58.1 |
| ECDSA handshake, server side | 24.9 |
| RSA-3072 handshake, client side | 11.9 |
| ECDSA handshake, client side | 11.1 |

The three P-256 rows are docs/decisions.md 94's. Under the bit the field
has four 64-bit words where the 32-bit files have eight words. A key
generation and a signature add 64 entries of a table of multiples of G
where the ladder runs 512 additions, and a key exchange runs 253
doublings and 71 additions in the ladder's place. The native copies of
the 32-bit files, which the bit picked before that entry, gave 1.97 and
1.96.

The two RSA signing rows are docs/decisions.md 95's. Under the bit a
signature is two exponentiations on 64-bit words, one modulo each prime,
each over half the modulus with half the exponent, read four bits at a
time, and then one public operation that checks the signature. Under
`0x1` it is one ladder over the whole modulus on the 16x16
decomposition. The native copy of that ladder, which the bit picked
before that entry, gave 1.54 and 1.32.

The hash rows are docs/decisions.md 93's: under their bits SHA-256,
SHA-384 and SHA-512 run on the CPU's instructions, and HMAC and
HKDF-Expand-Label over them.

Three counts account for most of X25519's 27.3. A field multiply runs 25
products of 64 by 64 bits where the 16-word field runs 256 of 32 by 32,
each built from 16x16 pieces; a squaring runs 15 where the 16-word field
runs a whole multiply; and the inversion's fixed chain runs 11
multiplies where the 16-word field's square-and-multiply runs 252. A
device cannot build the wide field, so the device rows in
docs/performance.md and bench/results-insn*.csv keep the 16-word one.

ML-KEM barely moves: the multiply sits in its compression and its
message decoding alone, and its key generation runs neither.

The instructions column gives the same picture without a clock. One
operation retires, under `0x1` and then under `0x67`:

| row | `0x1` | `0x67` |
|---|---:|---:|
| x25519 | 12,720,651 | 372,427 |
| p256_sign | 16,312,251 | 533,546 |
| p256_ecdh | 15,086,439 | 917,639 |
| p256_ecdh_keygen | 15,081,621 | 232,634 |
| rsa_pss_sign_2048 | 753,849,959 | 16,899,879 |
| rsa_pss_sign_3072 | 2,526,164,861 | 53,045,984 |
| mlkem768_encaps | 439,656 | 421,779 |
| hkdf_expand_label | 14,761 | 2,089 |
| poly1305, per byte at 16 KB | 20.84 | 2.03 |
| sha256, per byte at 16 KB | 49.43 | 1.64 |
| sha384, per byte at 16 KB | 31.90 | 4.29 |
| pinned ECDSA P-256 handshake, both ends | 69,251,438 | 3,409,856 |
| pinned RSA-3072 handshake, both ends | 2,579,307,374 | 56,058,205 |

The two counts under `0x67` that docs/performance.md, "Where a server
handshake's instructions go", also holds agree with it: 0.37 M for one
X25519 scalar multiplication on the wide field against its 0.39 M, there
on a Neoverse-N2 build under QEMU, and 0.53 M for one P-256 signature
against the 0.53 M its plan states for this machine. That section's
5.51 M for a signature is the 32-bit files on the native multiply, which
an earlier run of this note put at 5.52 M and which no object holds now.
On them the key exchange retired 5.04 M and the ECDSA handshake 17.23 M.

## Instruction families that could speed each primitive

These are options to measure, not promised gains. The word widths are
what the code uses today. This M1 Pro reports FEAT_SHA256, FEAT_SHA512
and FEAT_SHA3 (`sysctl hw.optional.arm`).

| primitive | arm64 | x86-64 |
|---|---|---|
| x25519 (sixteen int64 words of 16 bits; 51-bit words under the multiply bit) | the wide field runs the native 64x64 multiply with UMULH over 51-bit words; NEON for two field products at once is still open | the wide field runs MUL; MULX (BMI2) with ADCX and ADOX (ADX), and AVX2 for several field products at once, are still open |
| the P-256 and P-384 verifiers (64-bit words in a host object, in every session; 32-bit words in a device object) | P-256's runs the wide files and P-384's the p384_wide files, on MUL and UMULH (docs/decisions.md 96 and 97); NEON UMULL and UMLAL for products in lanes are still open | they run the 64x64->128 multiply; MULX with ADCX and ADOX, AVX2 VPMULUDQ and AVX-512 IFMA (VPMADD52LUQ, VPMADD52HUQ) are still open |
| RSA verify and sign (64-bit words in a host object, and the CRT for a signature under the multiply bit; 32-bit words in a device object) | rsa_mont64.c runs MUL and UMULH (docs/decisions.md 95); NEON UMULL and UMLAL for products in lanes are still open | rsa_mont64.c runs the 64x64->128 multiply; MULX with ADCX and ADOX, and AVX-512 IFMA (VPMADD52LUQ, VPMADD52HUQ), are still open |
| P-256 key exchange and signing (32-bit words; four 64-bit words under the multiply bit) | the wide files run MUL and UMULH, and clang makes add-with-carry chains of their carries (docs/decisions.md 94) | the wide files run the 64x64->128 multiply, and their carries are ADC and SBB: gcc makes them of two intrinsics and clang of the overflow builtins (docs/decisions.md 94). MULX with ADCX and ADOX is still open |
| Poly1305 | under the multiply bit it runs four blocks at a time in NEON lanes (docs/decisions.md 83) | under the multiply bit it runs four blocks at a time in SSE2 lanes; an AVX2 Poly1305 is open (docs/decisions.md 90) |
| ChaCha20 | every host session runs NEON, eight blocks a pass (docs/decisions.md 86) | SSE2, four blocks a pass, and under `CH_CPU_AVX2` eight (docs/decisions.md 90); AVX-512, sixteen, is open |
| the DRBG, over chacha20_block | NEON for several blocks of a long draw | AVX2 for the same |
| SHA-256, HMAC, HKDF | under the SHA-256 bit, the ARMv8 SHA-256 instructions (SHA256H, SHA256H2, SHA256SU0, SHA256SU1) (docs/decisions.md 93) | under the SHA-256 bit, the SHA extensions (SHA256RNDS2, SHA256MSG1, SHA256MSG2) |
| SHA-384, SHA-512 | under the SHA-512 bit, the ARMv8.2 SHA-512 instructions (SHA512H, SHA512H2, SHA512SU0, SHA512SU1) (docs/decisions.md 93); every other host session runs plain C over whole blocks, sha512_compress_blocks.c (docs/decisions.md 127) | every host session runs plain C over whole blocks, sha512_compress_blocks.c (docs/decisions.md 127), and under `CH_CPU_AVX2` an object with the AES-GCM suites computes the message schedule four words to a 256-bit register (docs/decisions.md 128); the SHA512 extension (VSHA512RNDS2) is open, and is only on the newest parts |
| SHA3-256, SHAKE128, SHAKE256 | the ARMv8.2 SHA-3 instructions (EOR3, RAX1, XAR, BCAX); NEON for two Keccak states at once | AVX2 for four Keccak states at once, which suits ML-KEM's independent SHAKE streams; no Keccak instruction |
| ML-KEM-768 NTT and polynomial arithmetic | NEON, eight 16-bit lanes (SQDMULH, SQRDMULH for the reductions) | AVX2, sixteen 16-bit lanes (VPMULHW, VPMULLW) |
| AES-GCM | under the AES bit, the AES instructions and PMULL (bench/record.sh) | under the AES bit, AES-NI and PCLMULQDQ, and under `CH_CPU_VAES` the 256-bit forms (docs/decisions.md 90) |

## What these numbers do not show

- How ML-KEM's time splits between Keccak and the NTT. The SHAKE rows
  give Keccak's speed per byte, not how many bytes ML-KEM squeezes.
- A TRUST=webpki handshake. Its chain verify runs one verifier row per
  link, but no chain was timed here.
- Which half of a difference between the arm64 and x86-64 runs is the
  compiler and which is the CPU. The arm64 run used clang and the
  x86-64 run uses gcc, so no row separates the two.
- Whether the multiply and the hash instructions run in constant time
  here. `0x67` states that they do, and nothing in the bench sets
  PSTATE.DIT, so those rows time them in whatever mode macOS runs the
  program in. `make timing`'s t-test is the evidence this tree has, and
  cpu_cfg.h says what a caller states with each bit.
- OpenSSL's instruction counts. `openssl speed` prints none, so the
  instructions column holds chapulin's rows alone.

## Earlier runs

Other documents cite figures this note held before these rows existed.
The run at tree 0ae2dbe, on this machine on 2026-09-24, built a device
object's sources three ways and timed them on the wall clock at a load
average of 12 to 24:

- over the 16x16 decomposition, x25519 took 953 us, p256_ecdh 1,228 us,
  and the RSA-3072 client side 2.57 ms, of which the x25519 pair was
  74%;
- with `CH_NATIVE_WIDEMUL`, the 16-word x25519 took 428 us on the native
  multiply, which no object runs now;
- as the `X25519=wide` build, the wide field took 34.3 us and the
  RSA-3072 client side 0.77 ms.

docs/decisions.md entries 52 and 63 and srv_kex.h cite those.

The run this note held before this one was of tree 1f4a922, before
docs/decisions.md 96 and 97 moved the two ECDSA verifiers to 64-bit
words in every session of a host object. Under either value:

- p256_ecdsa_verify took 1,214 us and p384_ecdsa_verify 3,937 us, on
  32-bit words;
- an ECDSA client's side took 1.29 ms under `0x67`, of which the
  verifier was 94%, and 3.02 ms under `0x1`.

The run before that one was of tree 26fa782, with a second run for the
P-256 rows docs/decisions.md 94 changed, under `0x1` and `0x7`. Under
`0x7`:

- rsa_pss_sign took 37.2 ms for RSA-2048 and 148 ms for RSA-3072, on the
  native copy of the ladder, and an RSA-3072 server's side 146.3 ms;
- rsa_pss_verify took 272 us for RSA-2048 and 650 us for RSA-3072, on
  32-bit words, and the RSA-3072 client side 0.77 ms, or 2.72 ms under
  `0x1`;
- sha256 took 4.79 ns a byte at 16 KB and sha384 3.20, in portable C,
  and hkdf_expand_label 1.52 us;
- the ECDSA server's side took 0.16 ms, and 0.78 ms before decision 94.

docs/decisions.md entry 94 cites the last of those.

## x86-64

bench/results-primitives-linux-x86_64-gcc.csv is a run of the same script on a
GitHub-hosted runner: an AMD EPYC 7763 under Linux 6.17, gcc 13.3 at
`-std=c11 -O2`, tree e54b20c3, started by hand from
.github/workflows/bench.yml
(https://github.com/c4milo/chapulin/actions/runs/37334315762). The CPU
has AVX2, VAES, VPCLMULQDQ and the SHA extensions, so its second value
is `0x3f`: the AES, multiply and SHA-256 bits, `CH_CPU_AVX2` and
`CH_CPU_VAES`. No x86-64 CPU this tree targets has SHA-512 instructions,
so SHA-384 and SHA-512 run portable C under both values. The 1-minute
load average went from 0.96 to 1.00. The largest spread inside a run is
9.9%, on sha3_256 at 16 KB and on shake256_squeeze at 1 KB, and between
runs 10.2%, on shake256_squeeze at 16 KB, and OpenSSL's rows spread by
2.8% at most. The runner's CPU is not fixed: other runs of this script
drew an AMD EPYC 9V74 and, for this tree, a 9V45, so figures from two
runs are comparable only where both CSVs name one CPU. Linux gives the program no instruction
count, so that column is empty.

Handshakes, milliseconds:

| handshake | `ch_cfg.cpu` | whole | client side | server side |
|---|---|---:|---:|---:|
| pinned RSA-2048 | 0x1 | 94.5 | 4.12 | 90.4 |
| pinned RSA-2048 | 0x3f | 2.09 | 0.20 | 1.88 |
| pinned RSA-3072 | 0x1 | 296.3 | 4.21 | 292.1 |
| pinned RSA-3072 | 0x3f | 5.90 | 0.28 | 5.61 |
| pinned ECDSA P-256 | 0x1 | 11.1 | 4.14 | 6.96 |
| pinned ECDSA P-256 | 0x3f | 0.54 | 0.32 | 0.20 |
| pinned RSA-2048, hybrid | 0x1 | 95.0 | 4.59 | 90.4 |
| pinned RSA-2048, hybrid | 0x3f | 2.88 | 0.66 | 2.22 |
| pinned RSA-3072, hybrid | 0x1 | 296.7 | 4.69 | 292.0 |
| pinned RSA-3072, hybrid | 0x3f | 7.17 | 0.74 | 6.42 |
| pinned ECDSA P-256, hybrid | 0x1 | 11.7 | 4.60 | 7.13 |
| pinned ECDSA P-256, hybrid | 0x3f | 1.14 | 0.77 | 0.36 |

The hybrid resolves on a client's side under `0x3f`, which grows by 449
to 462 us, against 437 us for two key generations and one
decapsulation, and on the ECDSA server's, which grows by 154 us, against
148 us for one encapsulation. An RSA server's side is 1.9 ms or more
there, and its two rows differ by 0.34 and 0.81 ms in this run, more
than an encapsulation: the RSA-3072 hybrid row is 11% above the last
run's on this CPU.

Each row as a multiple of its time in bench/results-primitives-darwin-arm64-clang.csv,
each machine under its widest value:

| row | x86-64 over arm64 |
|---|---:|
| shake256_squeeze, shake128_squeeze, 16 KB | 7.93, 7.57 |
| mlkem768 keygen, encaps, decaps | 5.59 to 5.68 |
| sha3_256, 16 KB | 4.90 |
| sha384, sha512, 16 KB | 3.97, 3.96 |
| p384_ecdsa_verify | 2.65 |
| poly1305, 16 KB | 2.54 |
| p256_ecdsa_verify | 1.93 |
| x25519 | 1.92 |
| p256_ecdh | 1.92 |
| rsa_pss_sign_2048, rsa_pss_sign_3072 | 1.76, 1.75 |
| rsa_pss_verify_3072 | 1.59 |
| sha256 and hmac_sha256, 16 KB | 1.56, 1.56 |
| hkdf_expand_label | 1.54 |
| p256_sign | 1.40 |
| chacha20_poly1305_seal, 16 KB | 1.25 |
| chacha20, 16 KB | 0.81 |

The wider value gains more here than on arm64 for X25519, P-256 and the
seal, and less for Poly1305, RSA signing and SHA-256. Time under `0x1`
over time under `0x3f`:

| row | ratio |
|---|---:|
| p256_ecdh_keygen | 81.8 |
| rsa_pss_sign_3072, rsa_pss_sign_2048 | 52.6, 49.6 |
| p256_sign | 45.0 |
| x25519 | 32.0 |
| p256_ecdh | 19.2 |
| poly1305, 16 KB | 8.62 |
| sha256, hmac_sha256, 16 KB | 5.93, 5.92 |
| chacha20_poly1305_seal, 16 KB | 5.32 |
| hkdf_expand_label | 4.10 |
| sha384, sha512, 16 KB | 1.00 |
| ML-KEM-768 | 1.00 to 1.02 |
| RSA-3072 handshake, server side | 52.1 |
| ECDSA handshake, server side | 34.3 |
| RSA-3072 handshake, client side | 15.2 |
| ECDSA handshake, client side | 12.8 |

What these show:

- Keccak is the outlier. SHA-3 and SHAKE take 4.9 to 7.9 times their
  arm64 time, and ML-KEM, which runs on them, takes 5.6 to 5.7 times. So
  ML-KEM-768 is 3.8 to 6.8 times OpenSSL's time here, where on the M1
  Pro it is ahead of OpenSSL or within 17% of it.
- SHA-384 and SHA-512 take 4.0 times their arm64 time. The M1 Pro runs
  them on its SHA-512 instructions, and this CPU has none.
- The elliptic-curve and RSA rows take 1.4 to 1.9 times their arm64
  time, and p384_ecdsa_verify 2.7 times, on the six-word field of
  docs/decisions.md 97 under gcc. Before docs/decisions.md 95 RSA signing was the one that ran
  faster here than on the M1 Pro, in 0.54 to 0.65 of its time, on the
  native copy of the ladder.
- SHA-256 takes 1.56 times its arm64 time on the SHA extensions, and
  ChaCha20 runs in 0.81 of it on the AVX2 kernel.
- Under `0x3f` the x25519 pair is 44.5% of an RSA-3072 client side and
  the verifier 49%; under `0x1` the pair is 94% of it.

## Each machine's columns of the table beside OpenSSL

docs/performance-openssl.md holds the table, and docs/performance.md,
"chapulin beside OpenSSL", its charts. This section, moved from
docs/performance.md on 2026-11-27, says what each machine's columns show,
why a row is behind, and how each row moved from run to run.

What the M1 Pro's column shows:

- The column is one run of 2026-11-20 on the tree of 6443a0de beside OpenSSL 3.6.5, the
  release `tools/toolchain.env` pins, built as CI builds it (`no-shared no-docs`).
  `bench/notes-primitives.md` lists what moved since the run of c8df21fb.
- The run of 2026-10-28 on the tree of 0b1608d1 timed OpenSSL 3.6.4, the release
  `tools/toolchain.env` pinned then, built the same way. The run of 2026-10-12
  timed Homebrew's OpenSSL 3.6.5, and Homebrew's `openssl@3` is now 3.5.9. The two OpenSSL builds
  differ: 3.6.4 took 0.51 to 0.62 of 3.6.5's time for ML-KEM-768, 1.57 times for P-384
  verification, and 0.88 to 1.03 times for its other rows. So the ratios of those four rows moved
  with OpenSSL. Against the run of 2026-10-12, X25519 took 0.32 of its time for key generation and
  0.86 for a shared secret, and AES-GCM 0.82 to 0.86. chapulin's other rows took 0.97 to 1.08 times
  their time, in a run whose one-minute load average reached 9.3.
- SHA-256 and SHA-384 take 1.00 and 0.99 of OpenSSL's time over 16 KiB, and 0.49 and 0.69 of it
  over 64 bytes. Under their bits a session's hashes run on the ARMv8 SHA-256 and SHA-512
  instructions (decision 93), and so do the HMACs of a server's ECDSA nonce (decision 102). A hash
  call that takes no `ch_cfg.cpu` value runs no hash instruction: a certificate's, the RSA signer's
  and the DRBG's. Its SHA-256 and SHA-3 run portable C, and its SHA-384 the plain C of decision 127,
  `sha512_compress_blocks.c`, as does a session's without the SHA-512 bit. The CSV's rows under
  `ch_cfg.cpu 0x1` time that path: 29.4 µs over 16 KiB and 253 ns over 64 bytes, 2.49 and 1.36 times
  OpenSSL's time, where the portable C took 51.9 µs and 607 ns.
- The two ECDSA verifiers run on 64-bit words in every session, where the 32-bit words took 23 and
  13 times OpenSSL's time. P-384 verifies in 0.56 of OpenSSL's time:
  six 64-bit words, coordinates kept in the Montgomery domain and one pass over both scalars' signed
  digits (decision 97). P-256 verifies in 0.69 of OpenSSL's time, on variable-time Jacobian points in one
  pass, as P-384's (decision 104), with the field's additions inline (decision 114) and s's inverse
  by a binary GCD that stops once a is zero (decisions 115 and 116). The wide files' constant-time
  scalar multiplications took 1.89 times (decision 104), and before decisions 114 to 116 it took
  1.29 times.
- SHA3-256 takes 1.01 times OpenSSL's time over 16 KiB and 0.49 of it over 64 bytes. Under
  `CH_CPU_CONSTANT_TIME_SHA3` an arm64 object that clang compiled runs Keccak on the ARMv8 SHA-3
  instructions, as OpenSSL does (decision 99). On the portable code it took 1.58 and 0.89 times, and
  3.33 and 1.19 before `sha3.c` moved eight bytes at a time (decision 98).
- RSA verifies in 0.95 and 0.93 of OpenSSL's time, on `rsa_mont64.c`'s 64-bit words in every
  session, with R^2 from a long division of the public modulus and a square of its own (decisions
  103 and 106), under clang a step that adds the carry from the word below last (decision 117), and
  under clang for arm64 multiplications and squares in blocks of four words (decision 118). Before
  decision 118 it took 1.51 and 1.52 times, before decision 117 1.75 to 1.81 times, and on the
  32-bit words 18 to 21 times. `openssl speed` verifies under a key object that keeps the Montgomery
  values it computed the first time. A client verifies under each certificate's key once, and with
  the key built from its bytes before each verification OpenSSL took 26.2 and 47.3 µs (decision
  103). Under the multiply bit an RSA-2048 PSS signature takes 653 µs, by the Chinese remainder
  theorem with a check of every signature, where OpenSSL's PKCS#1 v1.5 signature takes 549 µs.
  Before decision 118, on `rsa_mont64.c`'s loops alone, it took 813 µs, and the ladder took 37.6 ms
  (decision 95).
- P-256's key generation and shared secret take 0.92 and 0.82 of OpenSSL's time, and its
  signature 0.77 of it. Under the multiply bit they run on four 64-bit words, k·G adds 43 entries of
  an 86 KiB table of multiples of G (decisions 94 and 109), 41 of them on nine products and two
  squares (decision 111), the key exchange doubles and adds in Jacobian coordinates (decision 112),
  the field and the scalar square on ten products (decision 105), the field adds and subtracts
  inline (decision 114), an inverse runs Pornin's binary GCD (decision 115), and a server's nonce
  runs on the SHA-256 instructions (decision 102). On the 32-bit words they took 15 to 63 times.
  Before decisions 114 and 115 they took 1.35, 1.43 and 1.23 times, before decisions 111 and 112
  1.57, 1.67 and 1.35, and before decisions 108 and 109 1.99, 1.91 and 1.56. A field multiply in C
  is what is left, and docs/performance.md, "Where a server handshake's instructions go", orders the work.
- X25519 takes 0.37 of OpenSSL's time for key generation and 0.98 of it for a shared secret. Under
  the multiply bit a public key adds 64 entries of a 30 KiB table of multiples of edwards25519's
  base point (decision 148), and the ladder swaps the points once a step (decision 152). AES-GCM
  takes 0.95 to 0.97 of OpenSSL's time, on the passes of decisions 158 and 161 under `0x83`, and
  ChaCha20-Poly1305 0.98 and 0.97 of it.
- ML-KEM-768 takes 0.43 of OpenSSL's time for key generation, 0.41 for encapsulation and 0.62
  for decapsulation. Against Homebrew's 3.6.5 it took 0.33, 0.58 and 0.40 of its time in
  the run of 2026-10-12. Its hashes run on the SHA-3 instructions, its matrix sampler squeezes eight
  groups a call (decision 100), and its NTT and base multiplication run on NEON (decision 101).
- OpenSSL's encapsulation row makes its key object from the key's bytes at each call, as a TLS
  server does and as chapulin's rows start (decision 239). Its key generation and decapsulation rows
  run on one key object, which holds the matrix OpenSSL expanded when it made the key. Decoding the
  public key first took Homebrew's OpenSSL 3.6.5's encapsulation on this M1 Pro from 23.9 µs to
  36.0 µs (decision 100).

What the columns of the x86-64 CPU without AVX-512 show, where they differ from the M1 Pro's:

- Both compilers' columns are one run of 2026-11-29 on the tree of 2ca6be68 (bench run
  46236702077), beside OpenSSL 3.6.5, on an AMD EPYC 7763. Its rows run under `ch_cfg.cpu 0xc3f`.
  No ratio moved by more than 0.02 from the run of c8df21fb but ML-KEM-768's encapsulation, whose
  OpenSSL row is now decision 239's, and `bench/notes-primitives.md` lists the moves.
- The run of 2026-11-14 on the tree of 224e894f (bench run 43602999116) added decisions 229 to
  233 to the run of fb5a0c21. RSA's PKCS#1 v1.5 verification took 0.93 and 0.88 of OpenSSL's time
  at 2,048 bits, where it took 1.02 and 0.95 (decision 233), and ML-KEM-768's encapsulation 0.72
  and 0.68, where it took 0.80 and 0.74 (decision 232). X25519's shared secret read 1.00 under
  gcc, where OpenSSL 3.6.5's takes 0.95 of 3.6.4's time.
- The run of 2026-11-17 on the tree of c8df21f drew an AMD EPYC 7763 too, the CPU the runs on the
  trees of decisions 107, 109, 110, 113, 116, 117, 119, 123, 124, 128 and 130 and on 0b1608d1,
  38f9a395, 401cb38b, 129bdc75, 531fa3da and 2cd2c9e4 drew as well. Its rows ran under `ch_cfg.cpu
  0xc3f`, which holds `CH_CPU_BMI2_ADX` and `CH_CPU_BMI1`. The bench job stops on a CPU with
  AVX-512, so these columns never run `rsa_ifma.c` or the 512-bit AES-GCM kernel. The runner's CPU
  changes from run to run, so a column compares rows of one run with each other, and with an earlier
  run's only on the same CPU. On the tree of 2cd2c9e4, against the run of 2026-11-02 on the tree of
  531fa3da, OpenSSL's rows took 0.99 to 1.01 of their time. ML-DSA-87's key generation, signature
  and verification took 0.33, 0.71 and 0.57 of their time under gcc, and 0.17, 0.70 and 0.54 under
  clang, on the masked passes of decision 176 and the four-way sampler of decision 178. Under gcc
  RSA's two signatures took 0.87 and 0.95 of their time, and P-384's verification 1.04 times. Under
  clang they took 0.95 and 0.95. No change to their code accounts for those, and no other row of
  this table moved by more than 3%. On the tree of 531fa3da, against the run of 2026-11-01 on the
  tree of 129bdc75, OpenSSL's rows took 0.98 to 1.02 of their time. P-256's shared secret and
  verification took 0.88 and 0.96 of their time under gcc, and 0.94 and 0.95 under clang, where its
  key generation took 0.97, on the inline product of decision 175. Under gcc RSA's two signatures
  took 1.20 and 1.06 times their time, and no change to their code accounts for that: RSA on 64-bit
  words runs at one of two speeds on this CPU by where the linker places it
  (docs/performance-pitfalls.md). No other row of this table moved by more than 3%. On the tree of
  401cb38b, against the run of 2026-10-29 on the tree of 38f9a395, OpenSSL's rows took 1.00 to 1.01
  of their time. P-256's key generation, shared secret, signature and verification took 0.82, 0.80,
  0.87 and 0.75 of their time under gcc, and 0.91, 0.89, 0.94 and 0.89 under clang, on
  `p256_adx.h`'s copy of the wide files (decision 171). Under gcc RSA's two signatures took 0.93 and
  0.95 of their time, SHA-384 over 64 bytes 0.89 and P-384's verification 1.03 times, and under
  clang an X25519 shared secret took 1.04 times its time. No change to their code accounts for
  those, and no other row of this table moved by more than 2%. On the tree of 38f9a395, against the
  run of 2026-10-28 on the tree of 0b1608d1, OpenSSL's rows took 1.00 to 1.02 of their time. An
  X25519 shared secret took 0.94 of its time under gcc and 0.79 under clang, on `x25519_adx.c`
  (decisions 163 and 165). SHA-384 over 64 bytes took 1.17 times its time under gcc and 0.96 of it
  under clang, and no change to its code accounts for that. No other row moved by more than 2%. On
  the tree of 0b1608d1, against the run on the tree of decision 130, OpenSSL's rows took 0.99 to
  1.01 of their time. X25519 took 0.27 of its time for key generation and 0.74 for a shared secret
  under gcc, and 0.30 and 0.90 under clang (decisions 148 and 152). Under gcc RSA's two signatures
  took 1.04 and 1.06 times their time, P-256's signature 1.04 times and ML-KEM-768's three rows
  0.97, and no other row moved by more than 2%. Under clang SHA-256 and SHA-384 over 64 bytes took
  1.07 and 1.10 times their time, and no other row moved by more than 2%. On the tree of decision
  130, against the run on the tree of decision 128, under gcc no row of this table moved by more
  than 2%, and under clang SHA-256 over 64 bytes took 1.04 times its time. On the tree of decision
  128, against the run on the tree of decision 124, one change had moved rows of this table: SHA-384
  took 0.51 of its time over 16 KiB and 0.57 over 64 bytes under gcc, and 0.47 and 0.39 under clang
  (decisions 127 and 128, the SHA bullet below). Under gcc three more kinds of row had moved by more
  than 2%: RSA's two signatures took 0.94 and 0.95 of their time, and ML-KEM-768's three rows and
  P-384's verification 1.02 to 1.03 times. No change to their code accounts for those. Between the
  two trees the code those rows run changed in one place: `mlk_poly_frommsg` reads a message bit
  through a volatile object (decision 125), and a key generation does not call it. RSA on 64-bit
  words runs at one of two speeds on this CPU by where the linker places it
  (docs/performance-pitfalls.md). Under clang no other row of this table had moved by more than
  2.1%. On the tree of decision 124, against the run on the tree of decision 123, two changes had
  moved rows. Under clang ML-KEM-768's three rows took 0.90 to 0.92 of their time and the
  ChaCha20-Poly1305 seal 0.97: decision 124 aligned the frames of the two AVX2 kernels they run on.
  Under both compilers the rows of the hashes, HMAC, HKDF's label expansion, Poly1305 and the
  ChaCha20-Poly1305 seal took 0.67 to 0.96 of their time, and the 64-byte hashes 0.67 to 0.88,
  because the bench's sink now consumes one byte of an output where it consumed every byte
  (docs/performance-pitfalls.md). On the tree of decision 123, against the run on the tree of
  decision 119, RSA's verifications and the AES-GCM rows had moved, and under gcc RSA's signatures,
  as the bullets below state. The RSA handshakes moved with them, and this note reads those. Against
  the run on the tree of decision 113, decisions 114 to 116 took P-256's key generation, shared
  secret, signature and verification under gcc from 1.64, 1.97, 1.60 and 1.63 times OpenSSL's time
  to 1.49, 1.80, 1.21 and 1.41 on the tree of decision 119, and before that decisions 111 to 113
  took the first three from 2.08, 2.16 and 1.84 times, and X25519's two rows from 1.82 and 1.68 to
  1.60 and 1.49.
- The clang column is the same object built by the pinned clang 23 on the same CPU in the same job.
  clang's code is faster on the wide fields' carry chains: P-256 takes 0.94 to 0.97 of gcc's time,
  which puts its signature at 0.84 of OpenSSL's time and its verification at 0.77, and P-384
  verifies in 0.79 of gcc's time. It is also faster for ML-KEM-768, 0.89 to 0.96 of gcc's time,
  AES-GCM, 0.87 to 0.90, and ML-DSA-87's signature and verification, 0.93 and 0.90. ML-DSA-87's key
  generation takes 1.18 times gcc's time. Every ML-KEM-768, ML-DSA-87 and AES-GCM row is ahead of
  OpenSSL. RSA verifies in 0.95 to 0.98 of gcc's time, both on `rsa_avx2.c`. RSA-3072 and RSA-2048
  sign in 0.94 of gcc's time, where gcc runs the signer's products in rows of four words on
  `_addcarry_u64` chains and clang keeps `rsa_mont64.c`'s loops (decision 122). RSA-2048 signed in
  0.94 of gcc's time in the run on the tree of 531fa3da, where gcc's signature ran at its slower
  speed, and in 1.08 times it in the run of 2026-11-01. SHA-384 takes 1.00 of gcc's time over 16 KiB
  and 0.95 of it over 64 bytes, both on `sha512_avx2.c`.
- AES-GCM is ahead of OpenSSL. Under the VAES bit the seal and the open run the VAES and VPCLMULQDQ
  kernels of decision 90, and with the key expansion they take 0.67 to 0.72 of OpenSSL's time under
  gcc, where they took 0.76 to 0.83 on the tree of decision 119. `aes_hw.c` now expands a key a
  round key at a time in vector registers (decision 123): under gcc the AES-128 expansion takes 24
  ns where it took 432, and the AES-256 expansion 25 ns where it took 526. ChaCha20-Poly1305 takes
  0.86 and 0.85 of OpenSSL's time to seal and to open under gcc, and 0.89 and 0.88 under clang. Under
  `CH_CPU_AVX2` and the multiply bit its keystream runs eight blocks a pass in 256-bit vectors
  (decision 90) and its Poly1305 eight blocks at a time in four AVX2 lanes (decision 110). From 1
  KiB the seal and the open run both in one pass (decision 199). Sealing a 16 KiB record, less the
  tag's fixed work, takes 6.45 µs under gcc, where OpenSSL takes 7.47. Alone, the keystream takes
  5.74 µs and Poly1305 2.76.
- ML-KEM-768's key generation, encapsulation and decapsulation take 0.40, 0.38 and 0.56 of OpenSSL's
  time under gcc, and 0.38, 0.36 and 0.50 under clang, against rows that hold a key's expanded
  matrix (decision 100). OpenSSL's encapsulation row makes its key from bytes at each call
  (decision 239), and against a reused key the run of c8df21fb read 0.72 and 0.68. Before decision 232 its encapsulation and decapsulation took 0.80 and 0.61
  under gcc. Under `CH_CPU_AVX2` its matrix runs on four Keccak states side by side (decision 107),
  and its NTT and base multiplication run on SSE2 (decision 101), as do its reduction and message
  expansion. Its decode, key check and rank 3's compressions run on AVX2 (decision 232).
- ML-DSA-87's key generation, signature and verification take 0.57, 0.56 and 0.32 of OpenSSL's time
  under gcc, and 0.67, 0.53 and 0.28 of it under clang. A host object's signer computes A and the
  NTTs of s1, s2 and t0 once for each signature, not in each round (decision 191). The run of
  2026-11-08 on b04ba4e5 recorded the column again for it: a signature took 0.76 of its time on the
  tree of 15c37ef4 under gcc and 0.80 under clang, and every other row 0.92 to 1.05 of its time.
  Under `CH_CPU_AVX2` its transforms and products run on `mldsa_vector.c`'s eight AVX2 lanes, the
  signer's only beside the multiply bit (decisions 172 and 174). Its matrix A runs four entries at a
  time on the four-way Keccak (decision 178), and RejBoundedPoly moves its kept values by ten masked
  passes (decision 176). In the run on the tree of 531fa3da, before those two, the three took 3.91,
  1.08 and 0.59 times under gcc.
- P-384 verifies in 0.63 of OpenSSL's time under gcc and P-256 in 0.81 of it, on the 64-bit words of
  decisions 97 and 96 and, for P-256, the Jacobian points of decision 104, the inverse of decisions
  115 and 116 and the product and square on MULX and ADX of decisions 171 and 175, where the 32-bit
  words took 8.8 and 30 times.
- SHA-256 runs in 0.99 of OpenSSL's time over 16 KiB and in 0.58 of it over 64 bytes under gcc, on
  the SHA extensions (decision 93). SHA-384 takes 1.05 times OpenSSL's time over 16 KiB and 0.70 of
  it over 64 bytes under gcc, and 1.04 times and 0.68 of it under clang. A session of a host object
  compresses on `sha512_compress_blocks.c`, plain C with no bit (decision 127), and one with
  `CH_CPU_AVX2` in a `SUITE=aesgcm` object on `sha512_avx2.c`, whose message schedule runs in
  256-bit registers, a quarter of a schedule step after each round (decision 128). The table's rows
  run the second. The first, the CSV's rows under `ch_cfg.cpu 0x1`, takes 1.42 times OpenSSL's time
  over 16 KiB and 0.89 of it over 64 bytes under gcc, and 1.44 times and 0.83 of it under clang. On
  the tree of decision 124, which held no x86-64 SHA-512 code, the portable C took 2.06 and 1.21
  times under gcc and 2.20 and 1.57 times under clang (decision 93). SHA3-256 takes 1.04 times and
  0.77 of it under gcc, and 1.05 times and 0.75 of it under clang, with six lanes kept inverted
  between rounds (decision 195). The plain round took 1.33 and 0.93 times under gcc and 1.23 and
  0.87 times under clang, and `sha3.c`'s loops 7.68 and 5.02 times under gcc (decision 98).
- P-256's key generation and shared secret take 0.96 and 0.97 of OpenSSL's time under gcc and 0.93
  and 0.92 under clang, and its signature 0.88 and 0.84 of it (decision 232). Before decision 232
  they took 0.99, 0.99 and 0.90 of it under gcc and 0.93, 0.92 and 0.83 under clang, and before
  decision 224 1.09, 1.10 and 0.95 times under gcc. They run on the wide files with the table of
  decision 109, the additions of decision 111, the Jacobian key exchange of decision 112, the inline
  additions of decision 114, the binary GCD of decision 115, since decision 224 the affine multiples
  and the step orders that let a core run two products at once, and since decision 232 fewer
  instructions in each round of the binary GCD. The native copies of the 32-bit files took 21 to 90
  times. Under `CH_CPU_BMI2_ADX` beside the multiply bit the points run on `p256_adx.h`'s copy of
  those files, whose product and square are MULX, ADCX and ADOX in inline assembly that reduces in
  the same statement (decision 171), inline in each point formula (decision 175). In the run of
  2026-11-01, with each product a call, the shared secret took 1.44 times. On the wide files, in the
  run of 2026-10-29, the three took 1.54, 1.81 and 1.26 times. gcc compiles the wide files' carry
  steps from the two x86-64 intrinsics (decision 94).
- RSA verifies in 0.93 and 0.84 of OpenSSL's time under gcc and in 0.88 and 0.82 of it under clang.
  This CPU has no AVX-512 IFMA, so under `CH_CPU_AVX2` the public operation runs in `rsa_avx2.c`'s
  28-bit digits, four to a 256-bit register (decision 122). It starts from the signature times
  2^(Dn) mod m, which the long division writes, so it runs seventeen products, and each product
  zeroes one register of its window (decision 233). Before decision 233 it took 1.02 and 0.91 times
  under gcc and 0.95 and 0.86 under clang, in bench run 43385076493. On the tree of decision 119 it
  ran on `rsa_mont64.c`'s loops and took 1.87 and 1.99 times under gcc (decisions 95 and 117). An
  RSA-2048 PSS signature takes 1.02 ms under gcc and 936 µs under clang, where OpenSSL's PKCS#1 v1.5
  signature takes 658 and 659 µs. Under gcc it took 1.53 ms in the run on the tree of 531fa3da,
  on the same code, 1.28 ms in the run of 2026-11-01 and 1.38 ms in the run of 2026-10-29, on the
  same code, 1.35 ms in the run of 2026-10-28, 1.27 ms in the run on the tree of decision 130, 1.35
  ms on the tree of decision 124, on the same code, and 1.48 ms on the tree of decision
  119. The signer runs on 64-bit words under the multiply bit, and under gcc its products run in
  rows of four words on `_addcarry_u64` chains (decision 122).
- X25519 takes 0.44 of OpenSSL's time for key generation and 1.00 of it for a shared secret on gcc's
  code, and 0.41 and 0.95 of it on clang's. A public key adds entries of the table of decision 148
  on the wide field. Under `CH_CPU_BMI2_ADX` beside the multiply bit a shared secret runs on
  `x25519_adx.c`'s four 64-bit words, whose products, sums and differences are MULX, ADCX and ADOX
  in inline assembly (decision 165). On the wide field, in the run of 2026-10-28, it took 1.09 times
  OpenSSL's time under gcc and 1.17 times under clang. Both compilers emit the same instructions for
  the assembly, and the ladder around it is C: clang's code takes 0.95 of gcc's time for a shared
  secret.

What the AVX-512 machine's columns show:

- Both compilers' columns are one run of 2026-11-29 on the tree of 2ca6be68, on an Intel Xeon
  6975P-C (bench run 46236702077), beside OpenSSL 3.6.5, the release `tools/toolchain.env` pins.
  Its rows run under `ch_cfg.cpu 0xf3f`: the bits the CPU without AVX-512 states, `CH_CPU_BMI1`
  among them, `CH_CPU_AVX512_IFMA` and `CH_CPU_AVX512`. The ChaCha20-Poly1305 rows run under
  `0x11f` and the AES-GCM rows under `0x31f`.
- The column takes any CPU with AVX-512 IFMA that the job draws, since 2026-11-17. This run
  asked the job for a 6975P-C, the model of the run of 64976029. The run before that one drew a
  Xeon Platinum 8370C, and the runs before that a Xeon Platinum 8573C, so the ratios of one model
  do not compare with another's. In lab runs of 2026-11-18, 22 of 31 runners with AVX-512 IFMA
  were a 6975P-C. The history chart draws the points of the CPU that its last point states, so it
  holds these two runs. Two runs on one model run on two hosts, so they compare by their ratios
  to OpenSSL alone.
- ChaCha20-Poly1305 takes 0.87 of OpenSSL's time to seal under gcc and 0.93 under clang, and the
  same to open. Each seal and open of 2,048 bytes or more runs in one pass: each pass of sixteen
  blocks in 512-bit vectors also absorbs four Poly1305 groups in eight AVX-512 IFMA lanes
  (decision 226), and under clang each group's four chunks run after the half rounds (decision
  238). Of a 16 KiB record under gcc the keystream alone takes 2.66 µs and Poly1305 alone 0.92,
  and the seal 3.44.
- In cycles that seal took fewer than OpenSSL's on each of five CPU models with AVX-512 IFMA before
  decision 238: 0.72 to 0.87 of them under gcc and 0.74 to 0.97 under clang. On the 8370C the
  column's run of 0315cbf4 read 1.09 and 1.18 times OpenSSL's time. There the IFMA Poly1305 lowers
  the core clock to 2.79 to 2.84 GHz, where the 512-bit keystream and OpenSSL's seal run at 3.38
  GHz.
- On the Xeon Platinum 8573C seven runs of the one pass read 0.89 to 0.99 of OpenSSL's time under
  gcc and 0.93 to 0.99 under clang. The two-pass seal took 1.09 and 1.03 times OpenSSL 3.6.4's
  time there. Lab run 43608282872 timed three forms of `chacha20.c` in turn on one 8573C host: the
  tree of then, that tree without the wipe below `chacha20_block`, and the file before decision
  229. The three sealed 16 KiB in 4.51 to 4.57 µs under gcc, 0.96 of OpenSSL's time there, and the
  wipe took 5 to 15 ns a message.
- SHA3-256 over 16 KiB takes 0.97 of OpenSSL's time under gcc and 0.95 under clang, and over 64
  bytes 0.67 and 0.66 of it: the round of decision 216 reads one state and writes a second one, and
  under `CH_CPU_BMI1` beside `CH_CPU_BMI2_ADX` it runs on ANDN and RORX (decision 217). SHA-384
  takes 1.07 times OpenSSL's time over 16 KiB under gcc and 1.04 times under clang, on
  `sha512_avx2.c` (decisions 128 and 230).
- ML-DSA-87's key generation, signature and verification take 0.66, 0.72 and 0.41 of OpenSSL's
  time under gcc, and 0.81, 0.70 and 0.38 under clang. Key generation takes 133 µs under gcc and
  163 µs under clang. ML-KEM-768's encapsulation takes 0.45 of OpenSSL's encapsulation to a key
  made from bytes under gcc and 0.43 of it under clang (decision 239), and its key generation and
  decapsulation 0.41 to 0.70 of OpenSSL's. Its decode,
  key check and rank 3's compressions run on AVX2 (decision 232). On the 8573C its encapsulation
  took 1.00 and 0.96 of OpenSSL's time before decision 232, and 0.93 and 0.88 after it.
- P-256's shared secret takes 0.83 of OpenSSL's time under gcc and 0.79 under clang. Its key
  generation takes 1.00 and 0.99 of OpenSSL's time, its signature 0.85 and 0.84, and
  its verification 0.70 and 0.68 (decisions 196, 204, 205, 212, 224 and 232). P-384 verifies in
  0.86 and 0.55 of OpenSSL's time. Under `CH_CPU_BMI2_ADX` P-256's product and square run on
  MULX, ADCX and ADOX (decision 171). On the 8370C the shared secret took 1.03 times OpenSSL's
  time under gcc and the key generation 1.10 times.
- X25519 takes 0.42 of OpenSSL's time for key generation and 0.99 of it for a shared secret under
  gcc, and 0.39 and 0.94 under clang. Under `CH_CPU_BMI2_ADX` a shared secret runs on
  `x25519_adx.c`'s four 64-bit words, whose products are MULX's (decision 165).
- RSA verifies in 0.47 and 0.41 of OpenSSL's time under gcc and 0.47 and 0.43 under clang. Under
  `CH_CPU_AVX512_IFMA` the public operation runs in `rsa_ifma.c`'s 52-bit digits on AVX-512 IFMA
  (decision 119). An RSA-2048 PSS signature takes 272 µs under gcc and 251 µs under clang, where
  OpenSSL's PKCS#1 v1.5 signature takes 261 µs under each. An RSA-3072 one takes 623 and 596 µs,
  where OpenSSL's takes 747 and 735 (decision 120).
- AES-GCM takes 0.92 to 0.98 of OpenSSL's time under gcc and 0.93 to 1.00 under clang: the
  AES-256-GCM seal under clang reads 1.13 µs against 1.13. Under `CH_CPU_AVX512` beside the VAES
  and AES bits each seal and open runs whole in one call of `gcm_avx512_kernel.c`: 32 blocks a
  step in eight 512-bit registers, with GHASH between the AES rounds (decision 130).

What the arm64 machine's columns show:

- Both compilers' columns are one run of 2026-11-29 on the tree of 2ca6be68, on an Arm Neoverse
  N2, the core of GitHub's `ubuntu-26.04-arm` runner (bench run 46236702077), beside OpenSSL
  3.6.5. The gcc column is gcc 15.2. The run of de8ea4b5 was gcc 13.3 on `ubuntu-24.04-arm`, and
  gcc 13 builds no SVE2 copy of the NEON ChaCha20 (decision 242). Its rows run under
  `ch_cfg.cpu 0x3067`: `CH_CPU_PROBED`, the AES and multiply bits, `CH_CPU_CONSTANT_TIME_SHA256`,
  `CH_CPU_CONSTANT_TIME_SHA512`, `CH_CPU_SVE2` and `CH_CPU_CONSTANT_TIME_EOR3`. On an N2 the bench
  leaves `CH_CPU_CONSTANT_TIME_SHA3` clear (decision 240) and states the EOR3 bit (decision 244).
  The AES-GCM rows run under `0x2003` and the ChaCha20-Poly1305 rows under `0x1007`.
- ChaCha20-Poly1305 over 16 KiB takes 0.94 of OpenSSL's time under gcc and 0.96 under clang, on
  `chacha20_sve2.c`'s copy (decision 242). The run of de8ea4b5 read 1.38 and 1.34.
- chapulin takes more time than OpenSSL on 9 rows under gcc and on 8 under clang. RSA
  verification takes 1.48 and 1.51 times OpenSSL's time under gcc, and 1.08 and 1.04 times under
  clang. P-256's key generation, shared secret and signature take 1.05 to 1.21 times it under gcc.
  ML-KEM-768's decapsulation takes 1.03 times it under gcc, where the run of afa7a675 read 0.97:
  chapulin's time is 26.1 µs in both runs, and OpenSSL's went from 26.8 µs to 25.3.
- Decision 243 gave gcc 15 back the time it took from SHA-2 and P-256. SHA-384 over 16 KiB takes
  1.07 times OpenSSL's time, where the run of 6d4a8172 read 1.15. SHA-256 takes 1.04 under gcc and
  1.01 under clang, where it read 1.10 and 1.07. P-256 key generation takes 1.21, where it read
  1.24.
- SHA3-256 over 16 KiB takes 1.09 and 1.03 times OpenSSL's time (decisions 240 and 241).
  ML-KEM-768's encapsulation takes 0.74 and 0.68 of OpenSSL's encapsulation to a key made from
  bytes (decision 239).
- AES-GCM takes 0.94 to 0.98 of OpenSSL's time, on `gcm_arm64_eor3.c`'s passes under the EOR3
  bit (decisions 158 and 244). The run of f5782fe3, with the SHA-3 bit clear and no EOR3 bit,
  read 0.97 to 1.00. ML-DSA-87 verifies in 0.61 and 0.57 of OpenSSL's time, and P-384 in 0.55
  and 0.53 of it.
