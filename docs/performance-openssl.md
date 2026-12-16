# chapulin beside OpenSSL

[docs/performance.md](performance.md), "chapulin beside OpenSSL", shows chapulin's speed beside
OpenSSL's as four charts, one for each CPU. This page holds the times behind the bars, the machines
that ran them, how each figure is taken, and each row's speed at every run.

## The goal

Camilo set the goal on 2026-10-03: chapulin beats OpenSSL on every primitive TLS runs, in C an
auditor can read. The table below states the goal as numbers. It has one row per primitive and three
cells per machine and compiler: chapulin's time for one operation, OpenSSL's time for it on the same
machine in the same run, and the first over the second. A ratio above 1 is a row where chapulin is
behind, and it is in bold. Work on a primitive starts from its row here, and the scripts that wrote
the row judge the change. The table holds two x86-64 CPUs, one without AVX-512 and one with AVX-512
IFMA. On the second, a host object whose caller sets `CH_CPU_AVX512_IFMA` verifies RSA on
`rsa_ifma.c` (decision 119) and runs the ChaCha20 keystream on `chacha20_avx512.c` (decision 121),
and with `CH_CPU_CONSTANT_TIME_MULTIPLY` beside it signs RSA on `rsa_ifma_sign.c` (decision 120) and
runs Poly1305 on `poly1305_ifma.c` (decision 121). One whose caller sets `CH_CPU_AVX512` beside the
VAES and AES bits runs each AES-GCM seal and open on a 512-bit kernel (decision 130), and beside
`CH_CPU_AVX2` runs the four-way Keccak of ML-DSA-87 and ML-KEM-768 on AVX-512VL (decision 311).
Each CPU has two groups of cells: gcc, which CI compiles with, and the pinned clang 23, a newer
clang than Zig 0.16's clang 21, which `build.zig` compiles the object with for a Zig project such
as colibri.

## The charts

The four charts of [docs/performance.md](performance.md), "chapulin beside OpenSSL", draw the rows
of the table as speed, one chart for each CPU. A bar is chapulin's speed in multiples of OpenSSL's:
OpenSSL's time over chapulin's, the inverse of the table's ratio. So a bar past the dashed line at 1
is a row where chapulin is faster. A row whose OpenSSL cell times another operation has no bar.

Each release tag draws the charts from a run of its own tree, and the branch `charts` holds the
latest release's (decision 254). `tools/speed_release.py` draws them through the readers that the
table reads. A dashed tick on each bar shows the previous release's speed. A bar's value ends with
▲ or ▼ when its speed moved 5% or more, and more than the spread of the four cells: chapulin's and
OpenSSL's, in both releases. No release measures the M1 Pro, which a person measures by hand, or
the x86-64 CPU without AVX-512, which GitHub's runners draw by chance. A release draws their charts
from the CSVs at its tag and marks no bar of them.
`python3 tools/speed_chart.py <folder>` draws the charts of this page's CSVs into a folder.

The four history charts draw the same rows at each run since 2026-10-08, one panel for each row.
A point holds the speeds the bars draw, with the CPU, the date and the tree the CSVs state.
`bench/history-speed-vs-openssl.csv` holds the points until 2026-12-03, from git's commits of the
CSVs and from each recorded run. Since then each release adds a point for each column whose CSVs
moved, and keeps the history in its archive and on the branch `charts`.

![Lines of chapulin's speed in multiples of OpenSSL's at each run on the Apple M1 Pro, one panel for each row](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-history-m1-pro.svg)

![Lines of chapulin's speed in multiples of OpenSSL's at each run on the x86-64 CPU without AVX-512 that the last run drew, under gcc and clang, one panel for each row](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-history-x86-64.svg)

![Lines of chapulin's speed in multiples of OpenSSL's at each run on the x86-64 CPU with AVX-512 IFMA that the last run drew, under gcc and clang, one panel for each row](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-history-x86-64-avx512.svg)

![Lines of chapulin's speed in multiples of OpenSSL's at each run on an Arm Neoverse N2, under gcc and clang, one panel for each row](https://raw.githubusercontent.com/c4milo/chapulin/charts/speed-history-arm64.svg)

## The table

| one operation | M1 Pro, chapulin | M1 Pro, OpenSSL | ratio | x86-64 gcc, chapulin | x86-64 gcc, OpenSSL | ratio | x86-64 clang, chapulin | x86-64 clang, OpenSSL | ratio | x86-64 AVX-512 gcc, chapulin | x86-64 AVX-512 gcc, OpenSSL | ratio | x86-64 AVX-512 clang, chapulin | x86-64 AVX-512 clang, OpenSSL | ratio | arm64 gcc, chapulin | arm64 gcc, OpenSSL | ratio | arm64 clang, chapulin | arm64 clang, OpenSSL | ratio |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SHA-256, 16 KiB | 6.90 µs | 6.92 µs | 1.00 | 11.7 µs | 11.8 µs | 0.99 | 11.7 µs | 11.8 µs | 1.00 | 8.77 µs | 8.83 µs | 0.99 | 8.78 µs | 8.82 µs | 0.99 | 7.99 µs | 7.65 µs | **1.04** | 7.76 µs | 7.65 µs | **1.02** |
| SHA-256, 64 bytes | 71.4 ns | 147 ns | 0.49 | 124 ns | 169 ns | 0.74 | 136 ns | 167 ns | 0.81 | 96.7 ns | 114 ns | 0.85 | 101 ns | 114 ns | 0.88 | 98.6 ns | 134 ns | 0.74 | 96.2 ns | 134 ns | 0.72 |
| SHA-384, 16 KiB | 11.7 µs | 11.8 µs | 0.99 | 25.1 µs | 24.5 µs | **1.03** | 26.0 µs | 24.5 µs | **1.06** | 21.6 µs | 20.2 µs | **1.07** | 21.0 µs | 20.2 µs | **1.04** | 13.6 µs | 12.5 µs | **1.09** | 13.2 µs | 12.5 µs | **1.06** |
| SHA-384, 64 bytes | 127 ns | 186 ns | 0.69 | 238 ns | 288 ns | 0.83 | 244 ns | 287 ns | 0.85 | 192 ns | 235 ns | 0.82 | 191 ns | 235 ns | 0.81 | 151 ns | 182 ns | 0.83 | 140 ns | 182 ns | 0.77 |
| SHA3-256, 16 KiB | 18.8 µs | 18.7 µs | **1.01** | 44.8 µs | 41.8 µs | **1.07** | 44.7 µs | 41.9 µs | **1.07** | 28.5 µs | 29.8 µs | 0.95 | 28.5 µs | 29.7 µs | 0.96 | 27.8 µs | 29.7 µs | 0.94 | 30.6 µs | 29.7 µs | **1.03** |
| SHA3-256, 64 bytes | 167 ns | 341 ns | 0.49 | 387 ns | 485 ns | 0.80 | 392 ns | 496 ns | 0.79 | 244 ns | 343 ns | 0.71 | 241 ns | 343 ns | 0.70 | 271 ns | 356 ns | 0.76 | 293 ns | 356 ns | 0.82 |
| X25519 key generation | 9.97 µs | 27.3 µs | 0.37 | 17.5 µs | 37.5 µs | 0.47 | 15.9 µs | 37.7 µs | 0.42 | 10.7 µs | 25.7 µs | 0.42 | 9.88 µs | 25.5 µs | 0.39 | 14.5 µs | 23.6 µs | 0.61 | 12.8 µs | 23.7 µs | 0.54 |
| X25519 shared secret | 27.7 µs | 28.4 µs | 0.98 | 40.8 µs | 40.8 µs | **1.00** | 37.2 µs | 40.8 µs | 0.91 | 27.7 µs | 28.0 µs | 0.99 | 25.4 µs | 28.0 µs | 0.91 | 36.2 µs | 37.1 µs | 0.97 | 39.3 µs | 37.1 µs | **1.06** |
| P-256 key generation | 8.72 µs | 9.45 µs | 0.92 | 13.4 µs | 12.4 µs | **1.08** | 13.0 µs | 12.4 µs | **1.05** | 9.77 µs | 9.10 µs | **1.07** | 9.60 µs | 9.12 µs | **1.05** | 12.8 µs | 10.1 µs | **1.26** | 11.0 µs | 10.1 µs | **1.09** |
| P-256 shared secret | 33.5 µs | 40.8 µs | 0.82 | 58.0 µs | 57.8 µs | **1.00** | 53.9 µs | 57.8 µs | 0.93 | 38.7 µs | 46.2 µs | 0.84 | 36.7 µs | 46.3 µs | 0.79 | 51.2 µs | 47.4 µs | **1.08** | 43.3 µs | 47.4 µs | 0.91 |
| ECDSA P-256 sign | 13.8 µs | 17.8 µs | 0.77 | 21.4 µs | 23.7 µs | 0.90 | 20.7 µs | 23.7 µs | 0.88 | 15.7 µs | 18.1 µs | 0.87 | 15.4 µs | 18.1 µs | 0.85 | 19.7 µs | 18.7 µs | **1.05** | 16.7 µs | 18.7 µs | 0.89 |
| ECDSA P-256 verify | 36.9 µs | 53.6 µs | 0.69 | 62.5 µs | 75.2 µs | 0.83 | 58.3 µs | 75.4 µs | 0.77 | 42.1 µs | 59.5 µs | 0.71 | 40.4 µs | 59.6 µs | 0.68 | 54.4 µs | 61.6 µs | 0.88 | 46.4 µs | 61.6 µs | 0.75 |
| ECDSA P-384 verify | 269 µs | 477 µs | 0.56 | 469 µs | 786 µs | 0.60 | 407 µs | 792 µs | 0.51 | 331 µs | 466 µs | 0.71 | 258 µs | 467 µs | 0.55 | 355 µs | 641 µs | 0.55 | 346 µs | 644 µs | 0.54 |
| RSA-2048 PSS sign | 653 µs | 549 µs, PKCS#1 v1.5 sign | — | 1.10 ms | 742 µs, PKCS#1 v1.5 sign | — | 1.07 ms | 747 µs, PKCS#1 v1.5 sign | — | 261 µs | 254 µs, PKCS#1 v1.5 sign | — | 246 µs | 255 µs, PKCS#1 v1.5 sign | — | 1.30 ms | 765 µs, PKCS#1 v1.5 sign | — | 1.01 ms | 765 µs, PKCS#1 v1.5 sign | — |
| RSA-2048 PSS verify | 17.1 µs | 14.1 µs, PKCS#1 v1.5 verify | — | 22.4 µs | 21.0 µs, PKCS#1 v1.5 verify | — | 22.0 µs | 21.0 µs, PKCS#1 v1.5 verify | — | 9.71 µs | 14.9 µs, PKCS#1 v1.5 verify | — | 9.89 µs | 15.0 µs, PKCS#1 v1.5 verify | — | 33.2 µs | 19.3 µs, PKCS#1 v1.5 verify | — | 24.6 µs | 19.3 µs, PKCS#1 v1.5 verify | — |
| RSA-2048 PKCS#1 v1.5 verify | 13.5 µs | 14.1 µs | 0.95 | 18.5 µs | 21.0 µs | 0.88 | 17.7 µs | 21.0 µs | 0.84 | 6.77 µs | 14.9 µs | 0.45 | 6.85 µs | 15.0 µs | 0.46 | 28.3 µs | 19.3 µs | **1.47** | 20.8 µs | 19.3 µs | **1.08** |
| RSA-3072 PSS sign | 1.93 ms | 1.60 ms, PKCS#1 v1.5 sign | — | 3.09 ms | 2.27 ms, PKCS#1 v1.5 sign | — | 3.05 ms | 2.27 ms, PKCS#1 v1.5 sign | — | 593 µs | 708 µs, PKCS#1 v1.5 sign | — | 582 µs | 709 µs, PKCS#1 v1.5 sign | — | 3.93 ms | 2.26 ms, PKCS#1 v1.5 sign | — | 2.96 ms | 2.26 ms, PKCS#1 v1.5 sign | — |
| RSA-3072 PSS verify | 32.8 µs | 30.1 µs, PKCS#1 v1.5 verify | — | 41.0 µs | 45.1 µs, PKCS#1 v1.5 verify | — | 40.1 µs | 45.1 µs, PKCS#1 v1.5 verify | — | 15.8 µs | 32.1 µs, PKCS#1 v1.5 verify | — | 16.5 µs | 32.1 µs, PKCS#1 v1.5 verify | — | 68.5 µs | 41.7 µs, PKCS#1 v1.5 verify | — | 48.1 µs | 41.7 µs, PKCS#1 v1.5 verify | — |
| RSA-3072 PKCS#1 v1.5 verify | 28.1 µs | 30.1 µs | 0.93 | 36.5 µs | 45.1 µs | 0.81 | 35.1 µs | 45.1 µs | 0.78 | 12.5 µs | 32.1 µs | 0.39 | 13.2 µs | 32.1 µs | 0.41 | 62.2 µs | 41.7 µs | **1.49** | 43.1 µs | 41.7 µs | **1.03** |
| ML-KEM-768 key generation | 9.21 µs | 21.5 µs | 0.43 | 14.4 µs | 39.3 µs | 0.37 | 14.4 µs | 39.2 µs | 0.37 | 8.81 µs | 28.9 µs | 0.30 | 8.77 µs | 28.8 µs | 0.30 | 18.4 µs | 28.0 µs | 0.66 | 18.2 µs | 28.0 µs | 0.65 |
| ML-KEM-768 encapsulation | 10.3 µs | 25.2 µs | 0.41 | 14.4 µs | 42.7 µs | 0.34 | 14.1 µs | 42.9 µs | 0.33 | 8.88 µs | 30.6 µs | 0.29 | 8.92 µs | 30.6 µs | 0.29 | 20.5 µs | 30.4 µs | 0.68 | 20.3 µs | 30.5 µs | 0.67 |
| ML-KEM-768 decapsulation | 11.3 µs | 18.2 µs | 0.62 | 17.1 µs | 35.6 µs | 0.48 | 16.4 µs | 35.6 µs | 0.46 | 10.7 µs | 26.1 µs | 0.41 | 10.5 µs | 26.1 µs | 0.40 | 23.3 µs | 25.2 µs | 0.92 | 22.7 µs | 25.2 µs | 0.90 |
| ML-DSA-87 key generation | 126 µs | 168 µs | 0.75 | 95.3 µs | 176 µs | 0.54 | 87.2 µs | 178 µs | 0.49 | 47.1 µs | 70.5 µs | 0.67 | 47.3 µs | 70.3 µs | 0.67 | 144 µs | 155 µs | 0.93 | 151 µs | 155 µs | 0.97 |
| ML-DSA-87 sign | 400 µs | 698 µs | 0.57 | 332 µs | 395 µs | 0.84 | 295 µs | 395 µs | 0.75 | 166 µs | 200 µs | 0.83 | 164 µs | 200 µs | 0.82 | 493 µs | 492 µs | **1.00** | 474 µs | 502 µs | 0.94 |
| ML-DSA-87 verify | 60.1 µs | 174 µs | 0.35 | 89.3 µs | 155 µs | 0.58 | 80.1 µs | 154 µs | 0.52 | 38.6 µs | 57.1 µs | 0.68 | 38.7 µs | 57.2 µs | 0.68 | 121 µs | 150 µs | 0.80 | 126 µs | 150 µs | 0.84 |
| AES-128-GCM, the key set and one 16 KiB record sealed | 2.01 µs | 2.06 µs | 0.97 | 3.71 µs | 4.55 µs | 0.82 | 2.57 µs | 4.54 µs | 0.57 | 899 ns | 950 ns | 0.95 | 898 ns | 954 ns | 0.94 | 3.52 µs | 3.72 µs | 0.95 | 3.64 µs | 3.72 µs | 0.98 |
| AES-128-GCM, the key set and one 16 KiB record opened | 2.00 µs | 2.08 µs | 0.96 | 3.72 µs | 4.62 µs | 0.81 | 2.55 µs | 4.63 µs | 0.55 | 912 ns | 964 ns | 0.95 | 884 ns | 965 ns | 0.92 | 3.59 µs | 3.82 µs | 0.94 | 3.63 µs | 3.82 µs | 0.95 |
| AES-256-GCM, the key set and one 16 KiB record sealed | 2.42 µs | 2.50 µs | 0.97 | 4.43 µs | 4.86 µs | 0.91 | 2.93 µs | 4.87 µs | 0.60 | 1.06 µs | 1.09 µs | 0.97 | 1.08 µs | 1.11 µs | 0.97 | 4.27 µs | 4.35 µs | 0.98 | 4.23 µs | 4.35 µs | 0.97 |
| AES-256-GCM, the key set and one 16 KiB record opened | 2.35 µs | 2.48 µs | 0.95 | 4.45 µs | 4.93 µs | 0.90 | 2.91 µs | 4.95 µs | 0.59 | 1.05 µs | 1.14 µs | 0.92 | 1.07 µs | 1.16 µs | 0.92 | 4.23 µs | 4.34 µs | 0.98 | 4.23 µs | 4.34 µs | 0.98 |
| ChaCha20-Poly1305, 16 KiB encrypted and hashed, no tag | 8.96 µs | 9.18 µs | 0.98 | 7.41 µs | 8.88 µs | 0.83 | 7.80 µs | 8.87 µs | 0.88 | 3.30 µs | 3.62 µs | 0.91 | 3.51 µs | 3.65 µs | 0.96 | 12.2 µs | 13.0 µs | 0.93 | 12.5 µs | 13.0 µs | 0.96 |
| ChaCha20-Poly1305, 16 KiB hashed and decrypted, no tag | 8.95 µs | 9.19 µs | 0.97 | 7.46 µs | 8.88 µs | 0.84 | 7.78 µs | 8.89 µs | 0.88 | 3.29 µs | 3.64 µs | 0.91 | 3.49 µs | 3.68 µs | 0.95 | 12.2 µs | 13.0 µs | 0.94 | 12.5 µs | 13.0 µs | 0.96 |

## The machines

The machines, as the CSV headers state them:

- **M1 Pro**: Apple M1 Pro, Darwin 25.6.0, Apple clang version 21.0.0 (clang-2100.3.34.2), OpenSSL 3.6.5, `ch_cfg.cpu 0xe7`, and `0x83` for the AES-GCM rows and `0x7` for the ChaCha20-Poly1305 rows, as `CH_CPU_CONSTANT_TIME_SHA3` runs AES-GCM's passes with EOR3 (decision 158) and no other hash bit changes a record; one-minute load average 2.90 before the primitives' run and 3.09 after it, and 3.14 and 3.55 around the AEAD rows' run
- **x86-64 gcc**: AMD EPYC 9V74 80-Core Processor, Linux 7.0.0-1020-azure, gcc (Ubuntu 16.2.0-3ubuntu1) 16.2.0, OpenSSL 4.1.1, `ch_cfg.cpu 0xc3f`, and `0x1f` for the AEAD rows, which no hash bit changes; one-minute load average 1.04 before the primitives' run and 1.12 after it, and 1.02 and 1.10 around the AEAD rows' run
- **x86-64 clang**: AMD EPYC 9V74 80-Core Processor, Linux 7.0.0-1020-azure, Ubuntu clang version 23.1.8 (++20261215074335+8bd1f7f0e771-1~exp1~20261215074453.106), OpenSSL 4.1.1, `ch_cfg.cpu 0xc3f`, and `0x1f` for the AEAD rows, which no hash bit changes; one-minute load average 1.15 before the primitives' run and 1.18 after it, and 1.06 and 1.06 around the AEAD rows' run
- **x86-64 AVX-512 gcc**: Intel(R) Xeon(R) 6975P-C, Linux 7.0.0-1018-aws, gcc (Ubuntu 16.2.0-3ubuntu1) 16.2.0, OpenSSL 4.1.1, `ch_cfg.cpu 0xf3f`, and `0x31f` for the AES-GCM rows and `0x11f` for the ChaCha20-Poly1305 rows, which no hash bit changes; one-minute load average 1.00 before the primitives' run and 1.02 after it, and 0.98 and 1.02 around the AEAD rows' run
- **x86-64 AVX-512 clang**: Intel(R) Xeon(R) 6975P-C, Linux 7.0.0-1018-aws, Ubuntu clang version 23.1.8 (++20261215074335+8bd1f7f0e771-1~exp1~20261215074453.106), OpenSSL 4.1.1, `ch_cfg.cpu 0xf3f`, and `0x31f` for the AES-GCM rows and `0x11f` for the ChaCha20-Poly1305 rows, which no hash bit changes; one-minute load average 0.97 before the primitives' run and 1.00 after it, and 1.01 and 1.00 around the AEAD rows' run
- **arm64 gcc**: ARM Neoverse-N2, Linux 7.0.0-1024-azure, gcc (Ubuntu 16.2.0-3ubuntu1) 16.2.0, OpenSSL 4.1.1, `ch_cfg.cpu 0x3067`, and `0x2003` for the AES-GCM rows and `0x1007` for the ChaCha20-Poly1305 rows, as `CH_CPU_CONSTANT_TIME_EOR3` runs AES-GCM's passes with EOR3 (decisions 158 and 244) and `CH_CPU_SVE2` ChaCha20's on its SVE2 copy (decision 242), and no other hash bit changes a record; one-minute load average 1.14 before the primitives' run and 1.08 after it, and 0.92 and 1.07 around the AEAD rows' run
- **arm64 clang**: ARM Neoverse-N2, Linux 7.0.0-1024-azure, Ubuntu clang version 23.1.8 (++20261215074335+8bd1f7f0e771-1~exp1~20261215074453.106), OpenSSL 4.1.1, `ch_cfg.cpu 0x3067`, and `0x2003` for the AES-GCM rows and `0x1007` for the ChaCha20-Poly1305 rows, as `CH_CPU_CONSTANT_TIME_EOR3` runs AES-GCM's passes with EOR3 (decisions 158 and 244) and `CH_CPU_SVE2` ChaCha20's on its SVE2 copy (decision 242), and no other hash bit changes a record; one-minute load average 1.12 before the primitives' run and 1.11 after it, and 1.05 and 1.05 around the AEAD rows' run

[`bench/primitives.sh`](../bench/primitives.sh) (`make bench-primitives`) writes the rows above the
AEADs to a CSV for each machine and compiler, such as
[`bench/results-primitives-darwin-arm64-clang.csv`](../bench/results-primitives-darwin-arm64-clang.csv),
and [`bench/record.sh`](../bench/record.sh) writes the six AEAD rows to the record CSVs of
[docs/performance.md](performance.md), "Where a record's time goes".
[`tools/bench_scoreboard.py`](../tools/bench_scoreboard.py) renders the table and the machines'
lines from those files, and `make lint-bench-numbers` fails when this document disagrees with them.

## How the figures are taken

- **chapulin.** Every timed program is a host object, and each row runs under the `ch_cfg.cpu`
  value a caller on that CPU states, every bit the CPU has (decision 89). The machine's line above
  names the value. The CSV also holds each row under `ch_cfg.cpu 0x1`, `CH_CPU_PROBED` alone, which
  a caller that states nothing runs: the 16x16 multiply decomposition and the 16-word X25519 field,
  which a device object runs too. [`bench/notes-primitives.md`](../bench/notes-primitives.md) reads
  those rows and the handshakes'.
- **OpenSSL.** `openssl speed -mr -seconds 1`, on the binary that
  [`bench/openssl.sh`](../bench/openssl.sh) finds. On a runner that is the OpenSSL 4 release that
  `tools/toolchain.env` pins as `OPENSSL_4_VERSION` (decision 302). A column recorded before that
  decision timed the 3.x pin. Each machine's line names its version. The ML-KEM-768 encapsulation
  row is [`bench/openssl_kem.c`](../bench/openssl_kem.c)'s, built against that binary's library:
  each operation makes a key object from the 1,184 bytes of an encapsulation key and encapsulates to
  it, as a TLS server does with the key the client sends (decision 239). A column recorded before
  that decision holds `openssl speed`'s row, which reuses one key object.
- **The clock.** `openssl speed` divides the operations it ran by the user CPU time its process
  took. `bench/primitives.c` times each sample on its thread's CPU clock. So neither side counts
  the time a loaded machine gave to other work. The load in a machine's line can still move both
  through the caches and the cores they share with that work, and on an M1 Pro through a run that
  macOS places on efficiency cores, which run the same code in about three times the time.
  `bench/primitives.sh` warns of a row whose runs differ by more than half, and the CSV's
  `run_spread_pct` states each row's spread. The AEAD rows are `bench/record.c`'s, batches of 1 ms
  on the wall clock.
- **The runs.** Each figure is the median of five runs. One run of `bench/primitives.sh` is every
  chapulin row and then one second of each OpenSSL row, so the two sides of a ratio are never more
  than a run apart.
- **Instructions.** On macOS the primitives CSV also holds the instructions each chapulin
  operation retired, as `/usr/bin/time -l` counts them for a process. A count does not move with
  the machine's load, so it shows what a change did to a row where a time cannot.

## What a row compares

- **RSA.** `openssl speed` signs and verifies RSA with PKCS#1 v1.5 padding. chapulin signs PSS
  alone, so each PSS row shows OpenSSL's PKCS#1 v1.5 time and no ratio. The two PKCS#1 v1.5 verify
  rows compare one operation: chapulin checks a SHA-256 DigestInfo, and `openssl speed` a 36-byte
  value without one.
- **Key generation and encapsulation.** chapulin's calls take their random bytes as arguments, so
  its rows time no draw. OpenSSL's rows draw theirs, and its key generation also builds a key
  object. chapulin's ML-KEM-768 encapsulation reads the key's bytes and runs FIPS 203's modulus
  check at each call, as OpenSSL's row does when it makes the key object. Its decapsulation reads
  the decapsulation key's bytes at each call too, while OpenSSL's row decapsulates under the key
  object its key generation made, as a TLS client does.
- **ECDSA.** chapulin derives its nonce by RFC 6979 and signs a 32-byte digest. `openssl speed`
  draws its nonce and signs 20 bytes.
- **AES-GCM.** One operation of `speed -aead` in OpenSSL 3.6 to 4.1 sets the key and the IV, hashes
  13 bytes of associated data, encrypts 16,384 bytes and computes the tag. chapulin's row is the
  operation `record.c` runs for every record: it expands the key, seals 16,385 bytes with the
  record's 5-byte header as associated data, and wipes the expanded key. On arm64 `bench/record.sh`
  times AES-GCM under `ch_cfg.cpu 0x3`, and the multiply bit changes no AES-GCM path. Where the CPU
  has FEAT_SHA3 it also times it under `0x83`, which runs the copy with EOR3 (decision 158). On the
  x86-64 CPU without AVX-512 it times AES-GCM under `0x1f`. On the one with AVX-512 it times AES-GCM
  under `0x31f`, under which `CH_CPU_AVX512` beside the VAES and AES bits runs each seal and open
  whole on the 512-bit kernel (decision 130), and `CH_CPU_AVX512_IFMA` changes no AES-GCM path.
- **ChaCha20-Poly1305.** One operation of `speed -aead` in OpenSSL 3.6 to 4.1 is one update over
  16,384 bytes: ChaCha20 and Poly1305 over them, with no nonce, associated data or tag. chapulin's
  row is its seal or open of one record less the tag's fixed work, which is the same work on the
  bytes. [docs/performance.md](performance.md), "Where a record's time goes", has the rows for a
  whole record, for `rec_seal` and for each stage.

The bold cells of the table are the rows where chapulin takes more time than OpenSSL.
[`bench/notes-primitives.md`](../bench/notes-primitives.md), "Each machine's columns of the table
beside OpenSSL", says what each machine's columns show, why each bold row is behind, and how each
row moved from run to run.

## To record a column again

After a change to a primitive, run:

```sh
make bench-primitives              # every row above the AEADs; about nine minutes
make bench-record                  # the six AEAD rows; about a minute
python3 tools/bench_scoreboard.py  # prints the table and the machines' lines to paste here
make lint-bench-numbers
```

The four x86-64 column groups are bench.yml's `record-x86_64` job, a matrix of two jobs. Each job
runs both scripts under gcc and under the pinned clang on its own GitHub runner: one on a CPU
without AVX-512, and one, with `BENCH_MACHINE=avx512`, on a CPU with AVX-512 IFMA. A runner's CPU
model is drawn, not chosen, so each job first reads `/proc/cpuinfo` and stops when it drew the wrong
kind; `gh run rerun <run> --failed` draws again. The runners with AVX-512 IFMA are several CPU
models, and a record compares with the one before it only on the same model.
`gh workflow run bench.yml --ref <branch>` starts both jobs, and with `-f avx512_model=8573C` the
second also stops unless its model name holds that text. The CSVs the jobs keep in their
`results-linux-x86_64` and `results-linux-x86_64-avx512` artifacts,
`results-primitives-linux-x86_64[-avx512]-<compiler>.csv` and
`results-record-linux-x86_64[-avx512]-<compiler>.csv` for gcc and clang, go into `bench/`.

The two arm64 column groups are bench.yml's `record-arm64` job, which starts with the others. It
runs both scripts under gcc and the pinned clang on GitHub's `ubuntu-26.04-arm` runner, whose core
is an Arm Neoverse N2, and it stops on any other core. Its gcc is 15, which builds the SVE2 copy of
the NEON ChaCha20 (decision 242). The CSVs it keeps in its
`results-linux-arm64-n2` artifact, `results-primitives-linux-arm64-n2-<compiler>.csv` and
`results-record-linux-arm64-n2-<compiler>.csv`, go into `bench/`.
