# Verification

This page states what is proved, at what bound, what is only tested,
and what rests on neither. The README's "Verification and testing"
section summarizes it.

Four layers cover four different failure classes:

- **Proofs cover memory safety.** See [What the proofs cover](#what-the-proofs-cover)
  and [Harnesses](#harnesses).
- **Vectors cover known answers.** See [Known-answer vectors](#known-answer-vectors).
- **A Lean spec covers what the code computes.** See
  [The differential oracle](#the-differential-oracle).
- **Some properties rest on tests, not proofs.** See
  [What rests on tests, not proofs](#what-rests-on-tests-not-proofs).

## What the proofs cover

186 of the 234 C sources in `src/` are compiled into a
[CBMC](https://www.cprover.org/cbmc/) harness that a launch line in
`proof/run.sh` runs. For every input within the harness's bound, the
proof shows the source is free of:

- out-of-bounds access;
- invalid pointers;
- bad shifts;
- division by zero;
- signed overflow, except in the harnesses that run without that check:
  `x25519`, `x25519_mul_alias_a`, `x25519_mul_alias_b`,
  `x25519_mul_inputs_alias` and `x25519_sqr` (see [x25519](#x25519)).

The wide X25519 field's harnesses also check unsigned wrap, which C
defines and the other checks never see, because that field's bounds are
all on unsigned values (see [x25519_wide](#x25519_wide)). The wide P-256
files' harnesses check it for the same reason
(see [p256_wide](#p256_wide)). So do four of the harnesses of RSA's
64-bit arithmetic, whose claim is that no sum in it wraps
(see [rsa_mont64](#rsa_mont64)), the two that prove how the signer on
those words reads an exponent (see [rsa_sign64](#rsa_sign64)), the
harnesses of the AVX-512 IFMA and AVX2 products' sums (see
[rsa_ifma](#rsa_ifma) and [rsa_avx2](#rsa_avx2)), the two that bound
the AVX-512 IFMA Poly1305's sums and powers of r (see
[poly1305_ifma](#poly1305_ifma)), and the harness of P-384's 64-bit
field, whose claim is the same (see [p384_wide](#p384_wide)).

Where a bound equals the module's real maximum, the proof covers all
inputs.

### Sources with no launched harness

The other 48 sources are in no such harness:

| Source | Why | What covers it instead |
|---|---|---|
| `aes_hw.c` | It calls the compiler's AES intrinsics, which CBMC cannot unwind. | `bin/aes_equiv_test` holds its cipher and both architectures' key expansions to `quic_aes_soft.c`, and searches the stack each expansion leaves ([The host object's AES key expansions](#the-host-objects-aes-key-expansions)). |
| `ghash_hw.c` | It runs GHASH on the carry-less multiply intrinsics, through `ghash_vector.h`. | `bin/ghash_equiv_test` holds it to `gcm.c`'s proven portable multiply. |
| `gcm_hw.c` | It runs counter mode on the AES intrinsics, and on x86-64 the one-pass seal and open on the AES and carry-less multiply intrinsics. | `bin/aes_equiv_test` holds its counter mode to `quic_aes_soft.c`, and `bin/ghash_equiv_test` holds its seal and open to `gcm.c`'s proven one-block loop and portable GHASH. |
| `gcm_arm64.c`, `gcm_arm64_eor3.c` | They run AES-GCM's whole seal and open on arm64, on the AES intrinsics and on inline assembly in `gcm_arm64_passes.h`, the second copy with EOR3 (decision 158). | `bin/aes_equiv_test` holds every seal and open of each copy to `quic_aes_soft.c` and a bitwise GHASH at every length from 0 to 300 bytes and beside pass counts up to 128, and `bin/ghash_equiv_test` holds them to `gcm.c`'s proven portable GHASH and searches the stack and the state each call leaves. `bin/quic_test_hw`, the Wycheproof host binary and `bin/diff_quic_hw` run the published vectors on them. |
| `gcm_vaes.c` | It runs `gcm_hw.c`'s three loops on the 256-bit VAES and VPCLMULQDQ intrinsics. | On an x86-64 CPU with those instructions, `bin/aes_equiv_test` holds its counter mode to `quic_aes_soft.c`, and `bin/ghash_equiv_test`, `bin/quic_test_hw` and the Wycheproof host binary run its seal and open against `gcm.c`'s proven one-block loop and portable GHASH and the published vectors ([The x86-64 kernels](#the-x86-64-kernels)). |
| `gcm_avx512_kernel.c` | It runs AES-GCM's whole seal and open on the 512-bit VAES, VPCLMULQDQ and AVX-512 intrinsics, and has a body on x86-64 alone. | On an x86-64 CPU with what `CH_CPU_AVX512` names, `bin/gcm_avx512_equiv_test` holds every seal and open to `gcm.c` on `gcm_hw.c`'s loops, which `bin/ghash_equiv_test` holds to the proven portable GHASH, at the ends of guarded pages, and `bin/quic_test_hw` and the Wycheproof host binary run the published vectors on it; the nightly's `rsa-ifma-sde` job runs them under Intel SDE ([The 512-bit AES-GCM kernel](#the-512-bit-aes-gcm-kernel)). |
| `chacha20_vector.c` | It runs ChaCha20 on NEON or SSE2 intrinsics, which CBMC cannot unwind. | `bin/chacha20_equiv_test` holds it to `chacha20.c`'s proven loop, and RFC 8439's vectors and the Wycheproof suite run on it ([The vector ChaCha20](#the-vector-chacha20)). |
| `chacha20_sve2.c` | It is `chacha20_vector.c` compiled once more with each quarter round's XOR-and-rotate step on SVE2's XAR intrinsic, and has a body on arm64 alone. | On an arm64 CPU with SVE2, `bin/chacha20_equiv_test` holds it to `chacha20.c`'s proven loop and searches the stack it leaves, on CI's Neoverse N2 and under QEMU at SVE vector lengths of 16 to 256 bytes, and `bin/unit_host` and the Wycheproof host binary run RFC 8439's vectors and the Wycheproof suite on it ([The SVE2 copy](#the-sve2-copy)). |
| `chacha20_avx2.c` | It runs ChaCha20 on AVX2 intrinsics. | On an x86-64 CPU with AVX2, `bin/chacha20_equiv_test` holds it to `chacha20.c`'s proven loop and reads ymm0 to ymm15 back as zero after a call, and `bin/unit_host` and the Wycheproof host binary run RFC 8439's vectors and the Wycheproof suite on it ([The x86-64 kernels](#the-x86-64-kernels)). |
| `avx512_wipe.c` | It is one block of inline assembly, which CBMC does not read, and holds no C a harness could drive. It has a body on x86-64 alone. | On a CPU with AVX-512F, `bin/avx512_wipe_test` sets every bit of zmm0 to zmm31 and k1 to k7, calls it, and requires each register to read back as zero; the nightly's `rsa-ifma-sde` job runs the binary under Intel SDE. |
| `poly1305_vector.c` | It runs Poly1305's block loop on NEON or SSE2 intrinsics. | `bin/poly1305_equiv_test` holds it to `poly1305.c`'s proven loop, `bin/diff_poly1305_vector` holds it to the Lean model whose bounds `Spec/Poly1305Vector.lean` proves, and RFC 8439's vectors and the Wycheproof suite run on it ([The vector Poly1305](#the-vector-poly1305)). |
| `poly1305_avx2.c` | It runs Poly1305's block loop on AVX2 intrinsics, and has a body in an x86-64 host object's native copy alone. | On a CPU with AVX2, `bin/poly1305_equiv_test` holds it to `poly1305.c`'s proven loop and reads ymm0 to ymm15 back as zero after a call, and the Wycheproof suite's four longest messages run on it ([The AVX2 Poly1305](#the-avx2-poly1305)). |
| `aead_avx2.c` | It runs the one-pass ChaCha20-Poly1305 seal and open on the AVX2 intrinsics of `chacha20_avx2_lanes.h`, beside `poly1305_wide.h`'s block step, which the `poly1305_wide` harnesses prove, and has a body in an x86-64 host object alone (decisions 199 and 206). | On a CPU with AVX2, `bin/aead_avx2_equiv_test` holds both entries to the two-pass AEAD at every length to 3,072 bytes and at 16 KiB, searches the stack below each for the key, r's two limbs and r^2 to r^8, measures the depth of each against `AEAD_AVX2_BELOW_LEN` (decision 288), and reads ymm0 to ymm15 back as zero after each. It also holds `poly1305_wide.h`'s sum of three words, in the form its build compiles, to a sum in 128-bit arithmetic. `bin/x86_kernels_test` counts the calls under each `ch_cfg.cpu` value. |
| `mlkem_vector.c` | It runs ML-KEM's NTT and the row sums of its base multiplication on NEON or SSE2 intrinsics, through `mlkem_lanes.h` and `mlkem_lanes_sums.h`, and reads the forward NTT's twiddle factors from `mlkem_zetas_lanes.h`. | `bin/mlkem_vector_equiv_test` holds it to `mlkem_poly.c`'s proven loops, `make lint-mlkem-zetas-lanes` holds the table to its script, and the ML-KEM-768 vectors and the Wycheproof suite run on it ([The vector NTT](#the-vector-ntt)). |
| `mldsa_vector.c` | It runs ML-DSA-87's NTT, inverse NTT and two NTT-domain products on NEON intrinsics for arm64, with the transforms in `mldsa_neon_ntt.h`, RejBoundedPoly's passes and read-out in `mldsa_eta_neon.h` (decision 321) and the signer's round loops in `mldsa_round_neon.h` (decision 322), and AVX2 intrinsics for x86-64, with the signer's round loops, RejBoundedPoly's entries on SSE2 in `mldsa_eta_sse2.h` (decision 317) and on AVX2 in `mldsa_eta_avx2.h` (decision 336), and its passes and read-out on AVX2 in `mldsa_eta_avx2.h` (decision 319), and has a body in a host object alone. | `bin/mldsa_vector_equiv_test` holds it to `mldsa_poly.c`'s and `mldsa_sign_poly.c`'s proven loops, `bin/mldsa_runtime_test` counts which calls run it, and the signer's, Wycheproof's and the CNSA 2.0 server's tests sign and verify on it ([The ML-DSA-87 lanes](#the-ml-dsa-87-lanes)). |
| `mldsa_ball_lanes.h` | It runs SampleInBall's steps and its readout's loop over the coefficients on NEON or SSE2 intrinsics, and `mldsa_sign_pack.c` includes it in a host object alone. | `bin/mldsa_signer_test_host` holds every coefficient to FIPS 204's branching loop on chosen and random streams, under several `ch_cfg.cpu` values, and the `mldsa_sign_ball` harnesses prove the loops it stands for (decision 315). |
| `keccak_avx2.c` | It runs Keccak-f[1600] on four states at once in AVX2 intrinsics, and has a body on x86-64 alone. | On a CPU with AVX2, `bin/mlkem_avx2_equiv_test` holds its four SHAKE128 streams to `sha3.c`'s proven code for ten blocks each, and `bin/mldsa_avx2_equiv_test` holds the four SHAKE256 streams of `keccak_avx2_shake256` to `sha3.c` and searches the stack and ymm0 to ymm15 after it ([The four-way Keccak](#the-four-way-keccak)). |
| `keccak_avx512.c` | It runs the four-way Keccak's round in AVX-512VL intrinsics and the eight-way Keccak's in AVX-512F intrinsics, and has a body on x86-64 alone. | On a CPU with AVX-512VL, and in the nightly under Intel SDE, both equivalence tests hold its streams to `sha3.c`'s proven code, and `bin/mldsa_avx2_equiv_test` reads every vector register and k1 to k7 back as zero after each entry for secret input, and searches the stack below `keccak_avx512_shake256_x8` (decision 337, [The four-way Keccak](#the-four-way-keccak)). |
| `mlkem_avx2.c` | It is `mlkem.c` compiled once more beside a row sampler and a noise source that call `keccak_avx2.c`, so it has a body on x86-64 alone. | The `mlkem` harness proves `mlkem.c`'s text but for `mlk_matvec_row` and the noise source, which the copy supplies, and `bin/mlkem_avx2_equiv_test` holds the copy's keys, ciphertexts and secrets to `mlkem.c`'s and searches the stack below its calls for the noise streams ([The four-way Keccak](#the-four-way-keccak)). |
| `keccak_neon.c` | It runs Keccak-f[1600] on two states at once in NEON intrinsics, plain and on FEAT_SHA3's instructions, and on three states, two of them on FEAT_SHA3's instructions and one in general registers. It has a body on arm64 alone. | `bin/keccak_neon_equiv_test` holds both forms' two SHAKE128 streams and the three-way loop's three to `sha3.c`'s proven code for ten blocks each, the two forms and the three-way loop to each other on random states, and the three SHAKE256 streams of `keccak_neon_shake256` to `sha3.c` under each of its three forms, and searches the stack and v0 to v31 after it ([The two-way and three-way Keccak](#the-two-way-and-three-way-keccak)). |
| `mlkem_neon.c` | It samples three entries of a row of ML-KEM's matrix on `keccak_neon.c`'s three states, and gives K-PKE's noise source its call of `keccak_neon_shake256`, so it has a body on arm64 alone. | It runs `mlk_sample_groups_neon` on each block, then `mlk_sample_groups`, which the `mlkem_poly` harness proves inside `mlk_sample_ntt`, on the groups the steps leave. `bin/keccak_neon_equiv_test` holds the step to `mlk_sample_groups` and each entry it samples to `mlk_sample_ntt`'s for every row, first entry and transpose at ranks 3 and 4 (decisions 342 and 343). |
| `mldsa_neon.c` | It samples three entries of a row of ML-DSA-87's matrix A on `keccak_neon.c`'s three states, and one or two on one state each, so it has a body on arm64 alone. | The `mldsa_poly` harness proves `mld_sample_groups` inside `mld_sample_ntt`. `bin/keccak_neon_equiv_test` holds each entry and each result to `mld_sample_ntt`'s for every row, first entry and count, and `bin/mldsa_runtime_test` counts the threes of streams and their permutations under each `ch_cfg.cpu` value (decisions 198 and 343). |
| `mldsa_avx2.c` | It samples up to four entries of a row of ML-DSA-87's matrix A on `keccak_avx2.c`'s four states, and keeps their candidates eight groups a step on AVX2, so it has a body on x86-64 alone. | The `mldsa_poly` harness proves `mld_sample_groups`, which runs the groups each step leaves, inside `mld_sample_ntt`. On a CPU with AVX2, `bin/mldsa_avx2_equiv_test` holds `mld_sample_groups_avx2` to `mld_sample_groups` over every pattern of kept candidates, each entry of `mldsa_rejection_table.h` to its rule, each entry it samples to `mld_sample_ntt`'s for every row, first entry and count, and the keys, signatures and verdicts of the calls that take `CH_CPU_AVX2` to those of the calls that take no value. `bin/mldsa_runtime_test` counts its calls under each `ch_cfg.cpu` value, and `test/mlkem-builds.sh` requires both callers to call it and its entry to read the table (decisions 178 and 314). |
| `sha256_hw.c` | It runs SHA-256 on the CPU's SHA-256 intrinsics, which CBMC cannot unwind. | `bin/sha2_equiv_test` holds it to `sha256.c`'s proven code, and FIPS 180-4's vectors and the Wycheproof HMAC and HKDF suites run on it ([The hash instructions](#the-hash-instructions)). |
| `sha512_hw.c` | Its arm64 arm runs SHA-384 and SHA-512 on arm64's SHA-512 intrinsics. Its x86-64 arm is `sha512.c`'s first arm compiled once more over `sha512_avx2.c`. | `bin/sha2_equiv_test` holds each arm to the proven code of `sha512.c`'s second arm and `sha512_compress.c`, and FIPS 180-4's vectors, RFC 4231's and the Wycheproof HMAC-SHA-384 and HKDF-SHA-384 suites run on it ([The hash instructions](#the-hash-instructions), [SHA-512 on AVX2](#sha-512-on-avx2)). The `sha512_host` harness proves the text of the x86-64 arm under its own names, over `sha512_compress_blocks.c`. |
| `sha512_avx2.c` | It runs SHA-512's compression function with its message schedule on AVX2 intrinsics, and has a body on x86-64 alone. | On a CPU with AVX2, `bin/sha2_equiv_test` holds it, under `sha512_hw.c`'s five calls, to the proven code of `sha512.c`'s second arm and `sha512_compress.c`, searches the stack each kind of call leaves and reads ymm0 to ymm15 back as zero after a call, and FIPS 180-4's vectors, RFC 4231's and the Wycheproof HMAC-SHA-384 and HKDF-SHA-384 suites run on it. `make lint-schedule-order` reads the order of its instructions as each compiler wrote them ([SHA-512 on AVX2](#sha-512-on-avx2)). |
| `sha3_hw.c` | Its arm64 arm runs Keccak-f[1600] on arm64's SHA-3 intrinsics, and has no body under a compiler other than clang, because gcc 13 keeps lanes of the state in stack slots it picks (decision 99). Its x86-64 arm is `sha3.c` compiled once more under `target("bmi,bmi2")`, whose round `sha3_round` proves as C (decision 217). | Where it has a body, `bin/sha3_hw_equiv_test` holds it to `sha3.c`'s proven code, compares it with FIPS 202 as `proof/sha3_reference.h` writes it, and searches the stack each kind of call leaves for any lane the call computed. |
| `hkdf_hw.c`, `keysched_hw.c` | Each is its file compiled once more for a host object, with its SHA-256 calls on `sha256_hw.c`, its SHA-384 calls on `sha512_hw.c`, and under the names `hash_hw.h` gives (decisions 93 and 128). | The file's own harnesses prove the same text under its own names, `bin/sha2_equiv_test` holds each copy's output to its file's, and `test/hash-builds.sh` reads which hash each calls. |
| `build.c` | It holds one const record and no function, so there is no path for a harness to drive. | `lib-check` reads every field back. |
| `session_report.c` | Each call converts the caller's storage once and reads one field of it, with no branch and no index (decision 185). `ch_peer_certificate`, which `session_report.h` declares too, does more, so it is `peer_chain.c`'s and the [peer_chain](#peer_chain) harness proves it. | The loop tests read the calls against the fields after each handshake, and `lib-check` requires each call in the object's export list. |
| `p521_field_native.c`, `p521_point_native.c`, `p521_ecdh_native.c` | Each is its file compiled once more for a host server object, on the native multiply and under the names `widemul_native.h` gives (decision 261). | The file's own harnesses, `p521_field`, `p521_point`, `p521_point_ladder` and `p521_ecdh`, which compile the same text on the native multiply because `proof/run.sh` passes them `CH_NATIVE_WIDEMUL`. |
| `poly1305_native.c`, `mlkem_poly_native.c` | Each is its file compiled once more for a host object, on the native multiply and under the names `widemul_native.h` gives (decisions 87 and 89). | The file's own harnesses, which compile it on the native multiply because `proof/run.sh` passes them `CH_NATIVE_WIDEMUL`: the same text under other names, but for the arms of `poly1305.c`'s `whole_blocks` that hand whole groups of blocks to the vector paths, and on x86-64 `poly1305_update_avx2` and `poly1305_update_ifma`, which only `poly1305_native.c` compiles ([The host object's two multiplies](#the-host-objects-two-multiplies)). |
| `p256_adx_point.c`, `p256_adx_mul.c`, `p256_adx_verify_point.c`, `p256_adx_verify.c` | Each is a wide P-256 file compiled once more under the names `p256_adx_names.h` gives, whose products and squares are `p256_adx_field.c`'s (decision 171). It has a body on x86-64 alone. | The wide file's own harnesses prove the same text over the stubs of the field or of the points, and `bin/p256_adx_equiv_test` and `bin/p256_adx_verify_equiv_test` hold the copy to the files under their own names on a CPU with BMI2 and ADX. |
| `p256_arm64_point.c`, `p256_arm64_mul.c`, `p256_arm64_verify_point.c`, `p256_arm64_verify.c` | Each is a wide P-256 file compiled once more under the names `p256_arm64_names.h` gives, whose products and squares are `p256_arm64_field.c`'s (decision 215). It has a body on arm64 alone. | The wide file's own harnesses prove the same text over the stubs of the field or of the points, and `bin/p256_arm64_equiv_test` and `bin/p256_arm64_verify_equiv_test` hold the copy to the files under their own names on arm64. |
| `poly1305_vector_native.c` | It is `poly1305_vector.c` under the names `widemul_native.h` gives, on the same intrinsics. | `bin/poly1305_equiv_test` holds `poly1305_vector.c` to `poly1305.c`'s proven loop, and the host object's binaries run the copy over RFC 8439's vectors and the Wycheproof suite. |
| `poly1305_avx2_native.c` | It is `poly1305_avx2.c` under the names `widemul_native.h` gives, on the same intrinsics. | `bin/poly1305_equiv_test` holds the copy to `poly1305.c`'s proven loop on a CPU with AVX2. |
| `poly1305_ifma_native.c` | It is `poly1305_ifma.c` under the names `widemul_native.h` gives, on the AVX-512 IFMA intrinsics in `poly1305_ifma_lanes.h`, which CBMC cannot read. | The `poly1305_ifma` harnesses prove the same text over a model of each instruction ([poly1305_ifma](#poly1305_ifma)), and on a CPU with AVX-512 IFMA `bin/poly1305_equiv_test` holds the copy to `poly1305.c`'s proven loop and searches the stack below a call for every power of r it computes; the nightly's `rsa-ifma-sde` job runs it under Intel SDE. |
| `tls.c` | No harness. Its send path, `ch_write`, `ch_write_parts` and `ch_writable_len`, is `tls_write.c`, which [writable_len](#writable_len) and [write_parts](#write_parts) prove, and a tcp-nonblocking build's is `tcp_seal.c`, which [tcp_seal](#tcp_seal-tcp_seal_suite-and-tcp_seal_rest) proves. | `bin/unit`, `bin/tcp_blocking_loop_test`, `bin/tcp_nonblocking_loop_test` and the webpki loop tests |

`aes_extern.c` is proved, but only up to the `ch_aes_block` the caller
writes, which has no body here to prove ([aes_extern](#aes_extern)).
`tcp_nonblocking_frame.c` is in two harnesses: `ch_tcp_record_len` and
`ch_tcp_whole_len` in [record_whole_len](#record_whole_len), and the
rest of the file in [srv_tcp_nonblocking](#srv_tcp_nonblocking).
`tls_write.c` holds `ch_write`, `ch_write_parts`, `ch_writable_len` and
their helpers alone, and [writable_len](#writable_len) drives the calls in each build
the file compiles differently in. `tls_write_rules.h` holds the rules it shares
with `tcp_seal.c`, and both harnesses compile them.

`make check` runs `make proof-coverage`, which counts them and
regenerates the source-by-source table in `bin/proof-coverage.md`. It
fails when this section's count, the list of harnesses run without the
signed-overflow check, the table above or the harness entries below
disagree with `proof/run.sh`.

## How the proofs run

The proofs run in two tiers:

- **Fast tier.** `make check-slow` runs it through `make prove`. CI
  runs it in the check workflow's `prove` job on every push to main, but
  not on a pull request, which gets `make check` and no proof job.
- **Slow tier.** `make prove-slow` runs its harnesses. CI runs them
  nightly, one job each.

A slow-tier entry below carries the verdict of the last nightly job that
finished, not of the current commit. A harness that starts and returns
no verdict proves nothing, and this page cannot tell that apart from one
that passed. For the slow entries, read the nightly.

[`docs/proofs.md`](proofs.md) is the harness playbook: the measured
cost model and the rules that keep a formula solvable.

CBMC found one real bug during development: `carry()` left-shifted a
negative value, which is undefined behavior even though compilers
tolerate it. The code multiplies instead now.

## Harnesses

Each entry opens with its harnesses and each one's tier, as
`proof/run.sh` launches them. A harness marked "no launch line" exists
and proves nothing. The entry then states what the harnesses prove, the
bound, and what they leave unproved. `make proof-coverage` fails when a
launched harness has no entry here, or when an entry gives a harness a
tier `proof/run.sh` does not.

The entries are grouped by area:

- [Constant-time helpers and buffers](#constant-time-helpers-and-buffers)
- [Hashes, key derivation and the DRBG](#hashes-key-derivation-and-the-drbg)
- [Symmetric ciphers and AEADs](#symmetric-ciphers-and-aeads)
- [Key exchange](#key-exchange)
- [Signatures](#signatures)
- [Record layer and transport I/O](#record-layer-and-transport-io)
- [Client handshake](#client-handshake)
- [Server](#server)
- [QUIC](#quic)
- [Certificates: provisioning and the ca modes](#certificates-provisioning-and-the-ca-modes)
- [Certificates: TRUST=webpki](#certificates-trustwebpki)

### Constant-time helpers and buffers

#### ct

- **Harness:** `ct` (fast)
- **Proves:** `ct_memeq` matches a plain compare, and
  `proof/ct_wipe_stub.c`, the `ct_wipe` contract stub, writes zero to
  p[0..n) and no byte past it.
- **Bound:** inputs ≤ 64 B.
- **Not proved:** the stub is not the `ct_wipe` that ships. It is the
  byte loop `ct_wipe` was before docs/decisions.md 91, one volatile store
  per byte, and every launch line that links `ct.c` links it in place of
  `ct_wipe.c`. So each of those harnesses proves its own code over the
  loop, and its formula and its `ct_wipe.0` unwind bound did not change
  when the shipped body did. The two have one contract, zero over
  p[0..n) and no other byte written: this harness proves it of the stub,
  and `ct_wipe` and `ct_wipe_u32` prove it of `ct_wipe.c`
  (docs/decisions.md 91 and 144).

#### ct_wipe and ct_wipe_u32

- **Harnesses:** `ct_wipe` (fast), `ct_wipe_u32` (fast)
- **Proves:** `ct_wipe.c`, the `ct_wipe` that ships, is memory-safe and
  UB-free, writes zero to p[0..n) and no other byte, and does no pointer
  arithmetic when n is 0, so a null p with nothing to wipe is safe.
  `ct_wipe` proves the 16-byte word of a 64-bit target, and
  `ct_wipe_u32` removes `__SIZEOF_INT128__` before it includes the file,
  so it proves the 4-byte word of a 32-bit target.
- **Bound:** a heap buffer of up to 96 bytes, every offset into it, and
  every n up to 64 that fits, with one nondet index for every byte. The
  offset gives every count of head bytes, and n gives up to 4 words of
  16 bytes or 16 words of 4 bytes, and every count of tail bytes. A
  larger n adds passes of the word loop, each of which stores the same
  type at the next address.
- **Not proved:** that no compiler deletes, merges or replaces a store.
  The volatile lvalues are what forbids that, and it is a property of
  the compiler's output, not of the C. docs/decisions.md 144 records the
  assembly read for each compiler and target. `make
  lint-runtime-symbols` holds `ct_wipe.c`'s object to no call at all, on
  rv32ic and hosted at `-O2` on arm64 and x86-64, and
  `bin/poly1305_equiv_test` checks the stack after a wipe whose body the
  compiler can see. CBMC applies no effective-type rule, so the proof
  does not show that a compiler orders the word stores against the
  caller's own stores. That rests on gcc's and clang's documented
  meaning of the attribute.

#### ctwidemul

- **Harness:** `ctwidemul` (fast)
- **Proves:** the 16x16 decomposition in `ct.h` is free of undefined
  behavior and keeps its shifts in range, and returns the same product
  as the C operator it stands in for. This equality is what carries
  every other proof to a target that runs the decomposition; see
  [What carries the proofs to the target](#what-carries-the-proofs-to-the-target).
- **Bound:** undefined behavior and shift range at full 32-bit width;
  the products themselves at 8-bit operands, the widest bound whose
  formula converges.

#### softmul

- **Harness:** `softmul` (fast)
- **Proves:** `softmul.c`'s constant-time `__mulsi3` and `__muldi3` are
  free of undefined behavior over unconstrained 32-bit and 64-bit
  inputs, run the fixed loop counts they claim, and return the same
  product as the C operator at 8-bit operands.
- **Bound:** the undefined behavior, pointer and unwinding checks run on
  unconstrained inputs; the product equality at operands ≤ 0xFF on both
  sides. Both functions still run all 32 and 64 iterations, but the
  equality does not cover the accumulator's upper half, since an 8x8
  product is 16 bits. 12-bit operands returned no verdict in 5 minutes.

#### buf

- **Harness:** `buf` (fast)
- **Proves:** any 12-operation reader/writer run stays safe, and the
  length never exceeds the capacity.
- **Bound:** buffers ≤ 64 B.

### Hashes, key derivation and the DRBG

#### sha256

- **Harness:** `sha256` (slow)
- **Proves:** safe for any two-chunk split.
- **Bound:** messages ≤ 96 B. That covers every fill state the padding
  path can see: the fill is the length mod 64, and 0..96 covers all 64
  residues.

#### sha512

- **Harnesses:** `sha512` (slow), `sha512_compress` (fast)
- **Proves:**
  - `sha512`: the framing is safe for both SHA-512 and SHA-384, with the
    compression function stubbed to its contract. The framing is the
    block assembly across a two-chunk split, the padding and the 128-bit
    length. Each call's wipe of the stack below it writes inside
    `sha512_wipe_frame`'s array (decision 270).
  - `sha512_compress`: the compression function is safe over any state
    and any block, which discharges that stub.
- **Bound:** framing: messages ≤ 192 B, every fill state the padding
  path can see, since the fill is the length mod 128 and 0..192 covers
  all 128 residues. Compression: the full domain.

#### sha512_host, sha512_compress_blocks

- **Harnesses:** `sha512_host` (fast), `sha512_compress_blocks` (fast), `sha512_compress_blocks_steps` (fast), `sha512_compress_blocks_advancing` (fast)
- **Build:** SHA-512 as a host object compiles it, under
  `-DCH_CPU_RUNTIME`: `sha512.c`'s first arm, and
  `sha512_compress_blocks.c`, which that arm compresses on in every
  session (decision 127). The [sha512](#sha512) harnesses compile the
  second arm, a device object's, and `sha512_compress.c`.
- **Proves:**
  - `sha512_host`: the first arm's framing is safe for both hashes, with
    the compression function stubbed to its contract.
    `sha512_update` runs from any context whose fill is below a block
    and leaves it below a block, which is what lets each call start from
    any such context; `sha512_final` and `sha384_final` run from any
    such context; and `sha512_of` and `sha384_of` run whole, with the
    wipe of their context. The wipe of the stack below each compression
    call runs in every one. An update of no bytes takes a NULL pointer.
  - `sha512_compress_blocks`: the compression function is safe over any
    state and no block, one block and two, each on an array of exactly
    that many blocks and the first on a NULL pointer, which discharges
    that stub.
  - `sha512_compress_blocks_steps`: over every input, each of the four
    sigma functions, written as nested rotates, equals FIPS 180-4's
    equations 4.10 to 4.13; `choice` and `majority` equal equations 4.8
    and 4.9; `next_word` returns and writes §6.4.2 step 1's word at each
    of the ring's sixteen indices; and `eight_rounds`, whose calls
    rename the working variables, leaves what eight rounds of step 3
    that move them leave, from any variables, words and constants.
  - `sha512_compress_blocks_advancing`: over every input,
    `eight_rounds_advancing` at each of the two indices the file calls
    it with leaves the working variables and the ring that the
    standard's eight steps leave.
- **Bound:** framing: an input of up to 320 bytes, a heap object of
  exactly its length, and any context whose fill is below a block. That
  runs the padding from every fill, a chunk that fills the pending block
  and then holds two whole blocks, and a tail. Compression: any state
  and zero to two blocks. The steps: every input, 64-bit words
  throughout.
- **Not proved:** that `sha512_compress_blocks` writes the state
  `sha512_compress` writes. The whole function against the reference in
  one formula returned no verdict in nine minutes at a 1.4 GB peak, so
  the proof is of the five steps, and the load of a block's words, the
  order of the calls and the sum that ends a block rest on tests; see
  [SHA-512 in a host object](#sha-512-in-a-host-object). The compression
  harness's two blocks take the path from one block to the next once,
  and the framing's stub asserts a count of one or two, the counts that
  harness runs: a longer run of blocks repeats that path. Nor that the
  wipe covers the frame the compression function used, which is the
  compiler's layout and a test's to measure. CBMC reads the file's
  volatile reads as plain reads, and the call of `wipe_frame` through a
  volatile pointer as a call of the function it was initialized with.

#### sha3

- **Harnesses:** `sha3` (fast), `sha3_stream` (fast), `sha3_round` (fast)
- **Proves:**
  - `sha3`: every mode is safe for a one-call message and XOF output
    from a fresh context. SHAKE128 starts from `shake128_init` or from
    `shake128_init_public`, a nondeterministic choice.
  - `sha3_stream`: the SHAKE streaming calls are safe from any context
    state (arbitrary lanes, either rate, every position, either value of
    `wipes_below`), for split absorbs and squeezes.
  - Both: in the object the harnesses compile, which runs
    `keccak_f1600_plain`, each entry that runs the permutation then wipes
    the stack below its body (decision 219), unless the context's
    `wipes_below` is 0, which only `shake128_init_public` writes
    (decision 236, INV-71). The wipe is memory-safe and
    UB-free, the call through the volatile pointer runs `wipe_frame`, and
    `wipe_frame`'s one wipe covers its array of `SHA3_BELOW_LEN` bytes and
    no byte outside it: `ct_wipe` is the stub of bounds-checked stores
    (`proof/ct_wipe_stub.c`), and the unwinding assertion on its loop
    bounds it at the array's length.
  - `sha3_round`: `sha3.c`'s round, written out lane by lane, leaves the
    state that FIPS 202's round leaves, for every state and every round
    constant. The reference is `proof/sha3_reference.h`: the standard's
    five step algorithms as loops, with the rho offsets and the round
    constants computed by the standard's rules. The table of round
    constants holds the 24 values the standard's shift register gives,
    and `keccak_f1600` leaves the state that 24 rounds of the reference
    leave from the state of zeros (decision 98, INV-45). The same holds
    for the inverted lanes form of `sha3_inverted_lanes.h`, which an
    x86-64 host object runs: its round, on a state with six lanes
    inverted, leaves the reference round's state with the same six lanes
    inverted, for every state and every round constant, and its 24
    rounds between the two calls of `invert_lanes` leave the reference's
    state from zeros (decision 195). That round reads one array and
    writes a second one, and the scratch state its 24 rounds write holds
    zeros when the permutation returns (decision 216). And for the ANDN
    form of `sha3_andn.h`, which `sha3_hw.c`'s x86-64 copy runs: its
    round, from one array to a second one, leaves the reference round's
    state for every state and every round constant, its 24 rounds leave
    the reference's state from zeros, and its scratch state then holds
    zeros (decision 217). And for the deferred form of
    `sha3_deferred.h`, which an arm64 host object that gcc compiled
    runs: on a state with lane L rotated right by
    `SHA3_DEFERRED_SHIFT[L]`, its round leaves the reference round's
    state with each lane rotated the same way, for every state and every
    round constant, and its 24 rounds between the rotations in and out
    leave the reference's state from zeros (decision 323).
- **Bound:** one-call: messages ≤ 200 B, output ≤ 400 B. Streaming:
  chunks ≤ 32 B. The round: the full domain. The 24 rounds: one state.
- **Tested instead:** that absorb, the padding and squeeze move the
  standard's bytes. `bin/sha3_equiv_test` holds every entry of `sha3.h`
  to the reference's sponge, which moves one byte at a time, over 34,875
  outputs, with the four forms of the permutation on every machine; `bin/sha3_test` runs the FIPS 202 vectors; and the spec
  differential runs every mode against the Lean model. The same binary
  searches the stack below ten kinds of call, in every object. It looks
  for any value the call computed, and for its complement
  (`test/sha3_residue.h`, decisions 218 and 219). Where the object wipes
  below each call, which runs `keccak_f1600_plain` or, under gcc for
  arm64, `sha3_deferred.h`'s form (decisions 241 and 323), it first calls
  each entry's
  body by its own name
  with no wipe after it. It requires the depth the body writes within
  `SHA3_BELOW_LEN`, and at least one word of the set in the stack.
  `bin/sha3_equiv_test` is a device object's build, and
  `bin/sha3_equiv_test_host` a host object's. `make check` runs the host
  build for x86-64 under Rosetta on an Apple silicon Mac
  (`check-rosetta`). The qemu lane's `sha3-stack` part runs it with
  `-fno-omit-frame-pointer` under gcc and clang. The `cross-check` lanes
  run the device build for mips32r2 and rv32. The lane's `sha3-device`
  part runs it for x86-64 and arm64 under gcc and clang, and for
  mips32r2 under gcc. The search is a test: no harness proves what a
  compiler keeps in a stack slot, or where the array of the wipe lies.

#### hkdf

- **Harnesses:** `hkdf` (fast), `hkdf_expand` (slow), `hkdf_expand_label` (slow)
- **Proves:** HMAC and extract (`hkdf`), expand (`hkdf_expand`) and
  expand-label (`hkdf_expand_label`) are safe over the proven sha256
  contract.
- **Bound:** keys ≤ 96 B; HMAC and extract messages ≤ 48 B; expand and
  expand-label output ≤ 96 B, and info ≤ `HKDF_INFO_MAX`, which is 54 at
  the default label cap of 12, the cap these harnesses prove.
- **Not proved:** `EXPORTER=on` raises the label cap to 32 and the info
  bound to 74, and no launched harness proves that domain (see
  [keysched_exporter](#keysched_exporter)).

#### hkdf384

- **Harnesses:** `hkdf384` (fast), `hkdf384_expand` (slow), `hkdf384_expand_label` (slow)
- **Proves:** the same calls under `CH_HASH_SHA384`, the build
  `TLS_AES_256_GCM_SHA384` needs, over the proven sha256 and sha512
  contracts:
  - `hmac_sha384` directly;
  - extract with `hash_len` free over 32 and 48, so both arms of the
    `hmac` dispatcher;
  - expand and expand-label at `hash_len` 48.
- **Bound:** keys ≤ 160 B; HMAC and extract messages ≤ 48 B; expand and
  expand-label output ≤ 144 B, info ≤ 70 B, context ≤ 48 B.
- **Not proved:** the SHA-256 arm of that build, 32-byte hashes in its
  48-byte buffers. The [hkdf](#hkdf) harnesses prove the SHA-256 arm in
  buffers sized to it.

#### hkdf512

- **Harness:** `hkdf512` (fast)
- **Build:** `CH_HASH`, which a `HASH=on` object defines (decision 246).
- **Proves:** `hmac_sha512` directly, `hmac_sha384` beside it, and
  extract with `hash_len` free over 32, 48 and 64, so all three arms of
  the `hmac` dispatcher, over the proven sha256 and sha512 contracts.
- **Bound:** the [hkdf384](#hkdf384) harness's: keys ≤ 160 B and
  messages ≤ 48 B.
- **Not proved:** expand at `hash_len` 64, which no harness launches;
  `bin/diff` holds it to `Spec.Hkdf`'s `sha512H`, and `bin/hash_test` and
  the Wycheproof hash test to RFC 5869's construction and Wycheproof's
  HKDF-SHA-512 suite.
- **Measured:** 402 properties, 8 s, 0.18 GB peak, on 2026-11-25 (cbmc
  6.11.0, kissat 4.0.4, x86-64 Linux, `/usr/bin/time -v`).

#### keysched, keysched384

- **Harnesses:** `keysched` (fast), `keysched384` (fast)
- **Proves:** every `ks_*` entry point is memory-safe and UB-free over
  unconstrained secrets and lengths, with hkdf real and the hashes
  stubbed to their contracts, at the default label cap of 12.
  `keysched384` is the same harness under `CH_HASH_SHA384` at `hash_len`
  48.
- **Bound:** secrets 32 B; 48 B for `keysched384`.
- **Not proved:** what the outputs hold. Nothing here asserts it.

#### keysched_exporter

- **Harness:** `keysched_exporter` (no launch line)
- **Not proved.** `proof/keysched_exporter_harness.c` runs the keysched
  harness under `EXPORTER=on`, which adds `ks_exp_master` and
  `ks_exporter` and widens hkdf's label cap to 32. Its formula returns
  no verdict: none in 10 minutes with the label length free, and none in
  7 min 50 s with it fixed at 13 and 32. `proof/run.sh` records both.
- **Tested instead:** `bin/exporter_test`, whose four vectors are
  cross-checked against an independent from-spec implementation rather
  than published, since RFC 9846 prints none.

#### drbg

- **Harness:** `drbg` (fast)
- **Proves:** the generator stays safe for any seed `ch_drbg_seed` takes
  and any request, seeded and across rekeys, with SHA-256 and ChaCha20
  stubbed to their contracts.
- **Bound:** seeds of 32 to 96 B, requests ≤ 96 B.
- **Not proved:** that a seed under 32 bytes faults, and that the key is
  the seed's SHA-256. `bin/drbg_test` tests both.

### Symmetric ciphers and AEADs

#### chacha20

- **Harness:** `chacha20` (fast)
- **Proves:** safe at any counter, in place and into a distinct buffer,
  and the wipe of `CHACHA20_BELOW_LEN` bytes below each entry writes
  inside `wipe_frame`'s array, over the stub's loop (decision 229).
- **Bound:** ≤ 160 B: three blocks, full, full and partial.
- **Not proved:** a host object's vector path, whose intrinsics CBMC
  cannot unwind. The harness compiles `chacha20.c` without
  `-DCH_CPU_RUNTIME`, as a device object does, and
  [The vector ChaCha20](#the-vector-chacha20) states what holds the
  vector path to this loop.

#### poly1305

- **Harness:** `poly1305` (fast)
- **Proves:** safe for any three-chunk split; 64-bit products stay in
  range. The wipe of `POLY1305_BELOW_LEN` bytes below each entry
  writes inside `wipe_frame_loop`'s array, over the stub's loop
  (decision 288).
- **Bound:** messages ≤ 80 B: five blocks, crossing the buffered-block
  path in every alignment.
- **Not proved:** the five-call shape `aead.c` uses. The aead harnesses
  stub Poly1305, so that shape rests on the unit vectors, Wycheproof and
  the differential. Nor a host object's vector Poly1305, whose intrinsics
  CBMC cannot unwind. The harness compiles `poly1305.c` without
  `-DCH_CPU_RUNTIME`, so `whole_blocks` calls the loop it proves, and
  [The vector Poly1305](#the-vector-poly1305) states what holds the
  vector path to that loop.

#### poly1305_ifma

- **Harnesses:** `poly1305_ifma_lanes` (fast), `poly1305_ifma_sums` (fast), `poly1305_ifma_product` (fast), `poly1305_ifma_blocks` (fast)
- **Build:** Poly1305's block loop on AVX-512 IFMA (`poly1305_ifma.c`),
  under `-DCH_CPU_RUNTIME` and `-DCH_POLY1305_IFMA_MODEL`, over
  `test/poly1305_ifma_model_lanes.h`, the model of each instruction in
  portable C that `bin/poly1305_equiv_test` runs on every machine. The
  two lane multiplications are contracts (`proof/poly1305_ifma_stubs.h`):
  each asserts that its operands are below 2^52 and adds a value below
  the power of two their bit lengths give. `poly1305_ifma_blocks` takes
  any value from each instead. `poly1305_ifma_sums` and
  `poly1305_ifma_product` add `--unsigned-overflow-check`.
- **Proves:**
  - `poly1305_ifma_lanes`: on the model's real multiply, each lane
    multiplication adds a value in its contract's set, for every sum and
    every pair of operands below 2^52.
  - `poly1305_ifma_sums`: no sum wraps and every multiplication's
    operands are below 2^52, at each step of the kernel's loop, from
    digits within the bounds the stubs name, digits 0 and 1 below
    2^44 + 2^17 and digit 2 below 2^42 + 2^17: `digits_of_words` on any
    accumulator whose words are at most 2^26; a group's `group_sums` and
    `carry` over any 256 bytes and any two multipliers within the bounds,
    which leave the lanes within them again; and the lane totals,
    `words_of_totals` and `carry_scalar` at the end.
  - `poly1305_ifma_product`: `multiplier_product` from any two
    multipliers within the bounds, the same struct or two, wraps no sum,
    takes no operand of 2^52 or more, and writes a product within them.
    `compute_powers` runs that step five times on r, whose digits
    `digits_of_words` writes within the bounds, and on products, and its
    selects copy lanes of those or 1, so its four multipliers keep the
    bounds by induction; the Lean model's `powers_mod` proves that
    composition.
  - `poly1305_ifma_blocks`: `poly1305_ifma_blocks` whole, `compute_powers`
    included, reads and writes inside the message, the context, its frame
    and the struct of powers it wipes, at one group and at two, which run
    every statement.
- **Bound:** one group of sixteen blocks for `poly1305_ifma_sums`, which
  the loop repeats from the bounds it proves; one and two groups for
  `poly1305_ifma_blocks`.
- **Not proved:** any value the kernel computes.
  `spec/lean/Spec/Poly1305Ifma.lean` proves on a model of the C that a
  group step computes (h + first) x + second y modulo 2^130 - 5 for its
  two multipliers x and y, that `compute_powers` gives each lane the
  power of r its blocks need, and the same bounds on the products
  themselves. `bin/diff_poly1305_ifma` compares that model with the C on
  samples, and `bin/poly1305_equiv_test` holds the C to `poly1305.c`'s
  loop
  ([The AVX-512 IFMA Poly1305](#the-avx-512-ifma-poly1305)). No proof
  joins the lanes' groups into Horner's rule over the whole message. The
  instructions in `poly1305_ifma_lanes.h`, which CBMC cannot read, are
  held to `poly1305.c`'s loop only by `bin/poly1305_equiv_test`, on a CPU
  with AVX-512 IFMA or under SDE.

#### aead_avx512

- **Harnesses:** `aead_avx512` (fast), `aead_avx512_row` (fast), `aead_avx512_last` (fast), `aead_avx512_halves` (fast), `aead_avx512_row_halves` (fast)
- **Build:** the AVX-512 one-pass ChaCha20-Poly1305 (`aead_avx512.c`,
  decision 226) and `chacha20_avx512.c`, whose kernel the open runs over
  its last bytes, under `-DCH_CPU_RUNTIME`, `-DCH_AEAD_AVX512_MODEL`,
  `-DCH_CHACHA20_AVX512_MODEL` and `-DCH_POLY1305_IFMA_MODEL`, over
  `test/chacha20_avx512_model_lanes.h` and
  `test/poly1305_ifma_model_lanes.h`, the models of each instruction in
  portable C that `bin/aead_avx512_equiv_test` runs on every machine.
  goto-cc takes gcc's layout of a pass's groups, and the two `_halves`
  harnesses define `AEAD_AVX512_CHUNKS_AFTER_HALF_ROUNDS` to 1 for clang's
  (decision 238).
  Each IFMA multiplication adds any value (`proof/poly1305_ifma_stubs.h`),
  `ct_wipe` is the stub's loop, and `poly1305_update_unwiped_native`,
  which the bytes after the last group run, is a stub that reads each
  byte.
- **Proves:** `aead_avx512_seal` and `aead_avx512_open` whole read inside
  their input and the context, and write inside their output, the
  context, their frames and the struct of powers they wipe, with the
  output on the input or apart from it, at 2,048 bytes and a rest of 0,
  37 or 300: a last whole pass, a row pass beside the last whole pass,
  and a pass of sixteen blocks over the rest; in clang's layout, at a rest
  of 0 and 37. Those run every statement of both files but
  `chacha20_avx512.c`'s row pass alone, which a message of 1 to 256 bytes
  runs and no message of 2,048 bytes or more does.
- **Bound:** the three lengths above, one a harness, and two of them in
  clang's layout. One harness with the three lengths gave no verdict in
  77 minutes of symbolic execution.
- **Not proved:** any value either file computes. The poly1305_ifma
  harnesses prove the bounds of a group's sums and of the powers of r on
  the same text, which `poly1305_ifma_group.h` holds for both files, and
  `bin/aead_avx512_equiv_test` holds the C over the models to the
  two-pass AEAD. The instructions in `chacha20_avx512_lanes.h` and
  `poly1305_ifma_lanes.h`, which CBMC cannot read, are held to the
  two-pass AEAD by `bin/aead_avx512_equiv_test` alone, on a CPU with
  AVX-512 IFMA or under SDE
  ([The AVX-512 one pass](#the-avx-512-one-pass)).

#### aead

- **Harnesses:** `aead` (fast), `aead_forge` (fast), `aead_overlap` (fast), `aead_inplace` (no launch line)
- **Proves:**
  - `aead`: seal and open round-trip.
  - `aead_forge`: a forged tag writes zero bytes.
  - `aead_overlap`: backward-overlap decrypt works.

  ChaCha20 and Poly1305 are stubbed to their contracts, which their own
  harnesses prove: a keystream that is the same for the same key, nonce
  and counter, and a tag that is a function of the bytes absorbed.
  Compiling them in returned no verdict in five hours; the stubbed
  formulas take about three seconds. The top of `proof/aead_stubs.h`
  states what the stubs give up, and why the composition is an argument
  rather than a machine-checked step.
- **Bound:** plaintext ≤ 16 B, aad ≤ 16 B.
- **Not proved:** sealing fully in place (`pt == ct`, the shape every
  outgoing record uses). `proof/aead_inplace_harness.c` states it, but
  the formula has returned no verdict, so it carries no launch line.

#### aes

- **Harness:** `aes` (fast)
- **Build:** `TRANSPORT=quic-nonblocking` only.
- **Proves:** the AES-128 key schedule and forward cipher and both
  `aes_public_key` constructors are safe over unconstrained inputs, in
  the aliasing shape the callers use (`in == out`) and at every
  Destination Connection ID length RFC 9000 §17.2 admits. It also covers
  the first length past the cap, where the call refuses without reading
  the pointer. The QUIC version the constructors choose a salt, labels
  and a Retry key by is any value, not only one the callers admit, so
  both entries of each per-version table, version 1's and version 2's,
  are read inside the formula. HKDF is stubbed to its contract
  (`proof/aes_stubs.h`), which the three `hkdf` harnesses prove. Which
  salt, labels and key a version gets is not proved: RFC 9001's and RFC
  9369's Appendix A vectors in `bin/quic_test` and the Lean differential
  test that.
- **Bound:** connection IDs ≤ `CH_QUIC_DCID_MAX` (20 B); the rest of the
  domain is fixed-size.

#### aes_extern

- **Harness:** `aes_extern` (fast)
- **Proves:** `aes_extern.c`'s four entries, which a `SUITE=aesgcm
  AES=extern` build compiles, are safe over unconstrained inputs.
  - Each expansion writes the key and then zeros at exactly the bound
    `aes_block.h` states.
  - Each cipher entry calls `ch_aes_block` once, with the stored key,
    the key length its name says (16 or 32 bytes), a readable input and
    a writable output, `in == out` included.
- **Bound:** the full domain.
- **Not proved:** the cipher the image's peripheral computes, and its
  timing. The hook is a contract stub the harness defines. The
  `AES=extern` test binaries run a stand-in hook over the published
  vectors, Wycheproof and e2e.

#### aes256, aes_traffic

- **Harnesses:** `aes256` (fast), `aes_traffic` (fast)
- **Proves:**
  - `aes256`: the software AES-256 key schedule and forward cipher that
    `-DCH_AES_256_TEST` compiles are safe over unconstrained inputs, and
    `aes_encrypt_schedule` runs ten or fourteen rounds by the round
    count the schedule records. That software cipher is the reference
    `bin/aes_equiv_test` holds the instructions to.
  - `aes_traffic`: `aes_traffic_key_init` writes AES-128's round count
    for a 16-byte key and AES-256's for a 32-byte one, and the dispatch
    runs the cipher that count names, for one block and for counter
    mode's whole blocks, over contract stubs of `aes_hw.c`'s entries, in
    the TCP host object, which holds the instructions alone.
- **Bound:** the full domain.
- **Not proved:** the instructions' AES-256 cipher a suite build runs. CBMC
  cannot read an intrinsic, so `bin/aes_equiv_test` holds it to the
  software one over 200,400 pairs.

#### aes_runtime

- **Harness:** `aes_runtime` (fast)
- **Build:** `TRANSPORT=quic-nonblocking SUITE=aesgcm` as a host object
  (`-DCH_CPU_RUNTIME`), the object that holds the AES instructions and
  the table.
- **Proves:** `aes.c` is safe over unconstrained inputs and puts each key
  on the cipher `docs/decisions.md` entries 81 and 89 name, over contract
  stubs of both ciphers' six entries, each of which asserts the buffers
  `aes_block.h` states and whether the key in hand may run on it:
  - an Initial key expands and runs on the instructions only when the
    session's `ch_cfg.cpu` holds `CH_CPU_CONSTANT_TIME_AES`, and on the
    table for every other value, and both of its schedules record which;
  - the Retry key expands and runs on the table under any value;
  - the table runs no traffic key of either length.
- **Bound:** the full domain: every 32-bit `ch_cfg.cpu`, every admitted
  connection ID length and every endpoint byte.
- **Not proved:** either cipher's arithmetic, which `aes` proves for the
  table and `bin/aes_equiv_test` tests for the instructions; and `gcm.c`'s
  choice between the two GHASH bodies and between the one-block counter
  loop and `gcm_hw.c`, which `bin/aes_runtime_test` counts and
  `gcm.c`'s `instruction_rounds` asserts.

#### gcm

- **Harnesses:** `gcm_safety` (slow), `gcm_refusal` (slow), `ghash` (slow), `gcm` (no launch line), `gcm_forge` (no launch line)
- **Proves:**
  - `gcm_safety`: `gcm_seal`, `gcm_open` and `gcm_ghash` read and write
    only inside their buffers and commit no undefined behavior, for any
    key schedule, any nonce, and both aliasing shapes the header admits:
    separate buffers, and `pt == ct`, which is how `quic_initial.c`
    decrypts a payload in place.
  - `gcm_refusal`: `gcm_open` releases no plaintext. For any tag at
    all, a call that returns 0 leaves zeros in the n bytes of its output,
    and no call writes a byte past them. The open decrypts while it
    hashes and wipes what it wrote on a mismatch (`docs/decisions.md`
    entry 85). The same harness runs twice more, once per arm, with a
    define that asserts that arm is unreachable, and both runs must
    fail.
  - `ghash`: the same safety for GHASH alone, at sixteen blocks per
    argument, where the whole-module formula gets two.
- **Bound:** plaintext and associated data ≤ 32 B each for safety and
  refusal: two blocks, every length either side of the block boundary,
  on both arguments. ≤ 256 B each for `ghash`.
- **Not proved:**
  - that a genuine seal opens back to the plaintext it sealed;
  - that a forged tag is refused.

  `proof/gcm_harness.c` and `proof/gcm_forge_harness.c` state them, but
  neither formula returns a verdict, so neither carries a launch line,
  and `proof/run.sh` records both measurements. Those two rest on tests
  instead: SP 800-38D's four AES-128 cases, RFC 9001 Appendix A.2's
  client Initial packet and A.4's Retry tag, RFC 9369 Appendix A.2's
  and A.3's Initial packets and A.4's Retry tag in QUIC version 2, 67
  AES-128-GCM and 66 AES-256-GCM Wycheproof cases on all four
  builds, and the Lean differential.
- **The host object's GHASH and counter mode:** every harness compiles
  the portable GHASH and the one-block counter loop. A host object runs
  `ghash_hw.c`'s GHASH on the carry-less multiply instead, for a schedule
  on the AES instructions, three products
  a block and eight blocks a pass against the powers of H each call
  computes, with the reduction on the same instruction, and runs
  counter mode's whole blocks through `gcm_hw.c`'s `gcm_counter_blocks_hw`,
  several at a time, and a seal's and an open's whole passes of eight
  blocks through `gcm_seal_passes_hw` and `gcm_open_passes_hw`, which run
  counter mode and GHASH over the ciphertext in one loop. No harness reads
  any of them. `gcm_refusal`'s wipe on a mismatch sits in `gcm.c` after
  both paths, so it holds for both. `bin/ghash_equiv_test` holds both to
  the portable paths byte for byte, the opens in place and below the
  ciphertext included,
  `bin/aes_equiv_test` holds the multi-block counter mode to the soft
  cipher at every block count through three passes and across the 2^32
  counter wrap, and the vectors, the host Wycheproof test and
  `bin/diff_quic_hw` run over both.

#### gcm_avx512_wipe

- **Harnesses:** `gcm_avx512_wipe` (fast), `gcm_avx512_wipe_quic` (fast)
- **Build:** a host object (`-DCH_CPU_RUNTIME`) with `SUITE=aesgcm` for
  `gcm_avx512_wipe`, and with `TRANSPORT=quic-nonblocking` and no suite
  for `gcm_avx512_wipe_quic`, each under `-DCH_GCM_AVX512_MODEL`, which
  opens `gcm_avx512.c`'s x86-64 guard on the machine cbmc runs on.
- **Proves:** `gcm_seal_avx512` and `gcm_open_avx512`, the two entries of
  the 512-bit kernel (decision 130), are safe for each round count
  `gcm_avx512.h` admits, and each one calls the kernel's function for its
  direction and round count once, with its own arguments, then wipes
  `GCM_AVX512_BELOW_LEN` bytes once through `wipe_frame`, inside that
  function's array, and then calls `avx512_wipe_registers` once. The
  kernel's four functions, `ct_wipe` and the register wipe are stubs that
  record each call; each kernel stub asserts the buffers
  `gcm_avx512_kernel.h` requires at its own key size, and the harness's
  `ct_wipe` is `proof/ct_wipe_stub.c`'s loop.
- **Bound:** associated data and text up to 2^32 bytes each, in separate
  buffers or in place.
- **Not proved:** that the array lies where the kernel's frames lay,
  which is not a property of C and which `bin/gcm_avx512_equiv_test`
  measures; and anything the kernel computes, which CBMC cannot read
  ([The 512-bit AES-GCM kernel](#the-512-bit-aes-gcm-kernel)).

### Key exchange

#### x25519

- **Harnesses:** `x25519_ops` (fast), `x25519` (slow), `x25519_mul` (fast), `x25519_mul_ct` (fast), `x25519_mul_alias_a` (slow), `x25519_mul_alias_b` (slow), `x25519_mul_inputs_alias` (slow), `x25519_sqr` (slow), `x25519_step` (slow), `x25519_tail` (fast)
- **Proves:**
  - carry, add, sub, pack, cswap and unpack are safe with every check
    on, add and sub in the ladder's aliased shape too, and the ladder's
    scalar bit index stays in bounds (fast tier);
  - mul's index walk is safe in every caller aliasing shape: distinct,
    output aliasing either input, and sqr's all-one-object. These run
    with the signed-overflow class off (slow tier, one shape set per
    formula);
  - a separate lemma proves mul's int64 accumulation and fold cannot
    overflow (fast tier).

  Every one of these holds only inside the word range under **Bound**.
  `x25519_step` and `x25519_tail` prove the ladder keeps its words
  there. One loop step, on the shipped `step()`, takes any state with
  every word in (-2^17, 2^17) back into that bound and hands mul only
  operands under 2^18; mul's output, one `invert` round, and the final
  multiply and pack do the same. The 255 steps and 254 rounds follow by
  induction from a base case read off `ladder()`'s prologue.

  Both harnesses replace mul's multiply with a magnitude contract
  (`proof/x25519_stubs.h`) that `x25519_mul` discharges on the native
  multiply and `x25519_mul_ct` on the shipped decomposition; see
  [x25519's ladder proof abstracts the multiply to its magnitude](#x25519s-ladder-proof-abstracts-the-multiply-to-its-magnitude).
- **Bound:** words ≤ 2^24; into carry, ≤ 2^58; between the ladder's
  operations, < 2^17.

#### x25519_wide

- **Harnesses:** `x25519_wide_mul` (fast), `x25519_wide_sqr` (fast), `x25519_wide_ops` (fast), `x25519_wide_step` (fast), `x25519_wide_invert` (fast), `x25519_wide_tail` (fast), `x25519_wide_mul128` (fast), `x25519_wide_select` (fast), `x25519_wide_edwards` (fast)
- **Build:** a host object's wide field (`x25519_wide.c`, INV-34), under
  `-DCH_CPU_RUNTIME`, with `--unsigned-overflow-check` on every line, and
  the key generation the file includes from `x25519_wide_edwards.h` with
  the table in `x25519_wide_table.h` (decision 148).
- **Proves:**
  - On the real 64x64->128 multiply, `mul` and `sqr` over any operands
    whose words are under 2^54 wrap nothing: every column sum stays
    under 2^115, so every carry that `column_carry` narrows to a word is
    exact, and every carry is under 2^64. They leave words 0, 2, 3 and
    4 under 2^51 and word 1 under 2^51 + 2^13.
  - add, sub, `mul_a24`, cswap, unpack and pack are safe at the same
    bounds; cswap swaps exactly when its bit is 1, and pack writes a
    value below p.
  - `x25519_wide_step` proves one loop step, on the shipped `step()`,
    from any state inside INV-34's bounds back into them.
    `x25519_wide_invert` proves the whole inversion chain, and
    `x25519_wide_tail` the output form of every product and the final
    multiply and pack. Those three replace the multiply with a contract,
    operands a under 2^55 and b under 2^60 to a product under
    2^(width_of(a) + width_of(b)), at most 2^115
    (`proof/x25519_wide_bound.h`), which `x25519_wide_mul128` proves on
    the real multiply. Under it columns 1 to 4 stay under 2^115, so
    those proofs see each word-wide carry as exact too (decision 152).
  - The 255 steps follow by induction from a base case read off
    `x25519_wide_ladder()`'s prologue.
  - The key generation. `x25519_wide_select` proves, on the real bodies,
    that `recode()` writes every clamped scalar as 64 digits in [-8, 8]
    whose sum e_0 + 16 e_1 + ... + 16^63 e_63 is the scalar, and that
    `select_entry()` returns, word for word, the row's entry at the
    digit's size, its negative for a negative digit, and the identity
    for zero, for every digit and every row whose words are under 2^51,
    which every row of the shipped table is (`tools/x25519_wide.py`).
    `x25519_wide_edwards` proves one addition of an entry, through
    `select_entry()` on such a row at any digit, and one doubling, each with
    the four products after it, from any point inside INV-34's bounds
    back into them, over the multiply contract, with every operand of a
    product under 2^54. It also proves the tail's sums: Z + Y under
    2^54, and Z - Y, carried twice, in the form `x25519_wide_invert`
    proves `invert()` on. The 64 additions and four doublings follow by
    induction from the identity, (0, 1, 1, 0). A row of the shipped
    table at a symbolic index ran out of memory in cbmc's conversion to
    SSA, so neither harness reads the table itself: the script and
    `make lint-x25519-wide` hold its words under 2^51, and the
    equivalence binary holds its values.

  One step over the real products also converged, in 64 s at 4.5 GB,
  and has no launch line. The field's two entries, `x25519_wide` and
  `x25519_wide_base`, are `x25519.c`'s clamp and all-zero check compiled
  a second time around this ladder and the key generation. No harness
  drives them: [x25519](#x25519) proves that text around the 16-word
  ladder, and the vectors below run it around this field.

  `spec/lean/Spec/X25519Edwards.lean` proves the key generation's
  arithmetic: its formulas compute the Edwards addition law, which is
  complete on this curve, and u = (1 + y) / (1 - y) takes every sum to
  the sum on the Montgomery curve, so the loop writes the u of s times
  the image of B. `spec/lean/Spec/X25519Base.lean` states that over
  `ZMod p` for RFC 7748's B. `montU_toMont_base` proves that the image
  of B has u 9. The kernel computes L B, and `addOrderOf_base` proves
  that the image has order L, since L is prime by a second Pratt
  certificate. `toU_keygen` then proves that for every clamped scalar s
  the loop writes the u of s times the point with u 9.
  `spec/lean/Spec/X25519Ladder.lean` proves that the ladder of
  `spec/lean/Spec/X25519.lean` on u = 9 returns the u of k times that
  point, for every k below 2^255, so the key generation and that ladder
  write the same u (`toU_keygen_eq_ladder`).
  `bin/diff_x25519_wide` holds the formulas to the model. `tools/x25519_wide.py` and
  `make lint-x25519-wide` hold the table to RFC 7748's curve, and
  `bin/x25519_equiv_test` holds the key generation to the 16-word
  field's ladder and to this field's ladder on 9: RFC 7748 section
  6.1's two public keys, scalars that read every entry of the table and
  its negative, scalars whose digits cancel down to small multiples of
  B, and 10,000 random scalars. bin/diff_x25519_wide holds it to the
  Lean ladder of spec/lean/Spec/X25519.lean on 500 random scalars.
  The ladder swaps the points once a step, as that Lean ladder does
  (decision 152), and bin/diff_x25519_wide holds `x25519_wide_ladder` to
  it on 1,000 scalars that no clamp has touched, so the last swap runs
  with bit 0 at 1 too.
- **Bound:** operand words < 2^54; between the ladder's operations,
  word 1 < 2^51 + 2^20 and every other word < 2^51.

#### poly1305_wide

- **Harnesses:** `poly1305_wide` (fast), `poly1305_wide_words` (fast)
- **Build:** `poly1305_wide.h`, the 64-bit-limb Poly1305 step that
  `aead_avx2.c`'s one pass runs (decision 206), under `-DCH_CPU_RUNTIME`,
  with `--unsigned-overflow-check` on both lines.
- **Proves:**
  - On the real 64x64->128 multiply, one block step from any `h0` and
    `h1`, `h2` at most 4, any clamped `r` and any block wraps no sum,
    carry or product, and leaves `h2` at most 4, so every step of a pass
    stays inside the domain by induction.
  - The conversion from `poly1305.c`'s words leaves `h2` at most 4, the
    key's `r1` is below 2^60, and the conversion back leaves every word
    below 2^26.
  - `spec/lean/Spec/Poly1305Wide.lean`'s `block_mod` proves that a step
    computes `(h + m + 2^128) r` modulo 2^130 - 5 on the numbers these
    checks keep in range, and `bin/diff_poly1305_wide` holds the C to
    that model limb for limb.
  - Both harnesses and the differential read the step's sum of three
    words in C (`POLY1305_WIDE_ADC` at 0). A gcc build for x86-64
    compiles the sum as one statement of ADD, ADC and ADC, which CBMC does
    not read: `bin/aead_avx2_equiv_test` holds that statement to a sum in
    128-bit arithmetic (decision 211).
- **Bound:** one block; `h2` at most 4.

#### x25519_adx

- **Harnesses:** `x25519_adx_ops` (fast), `x25519_adx_mul` (fast), `x25519_adx_sqr` (fast), `x25519_adx_ladder` (fast)
- **Build:** the x86-64 field on four 64-bit words (`x25519_adx.c`,
  INV-65, decision 165), under `-DCH_CPU_RUNTIME` and
  `-DCH_X25519_ADX_MODEL`, over `test/x25519_adx_model.h`, the five
  operations in portable C that `bin/x25519_adx_model_test` runs. CBMC
  reads no assembly, so no line reads `x25519_adx_asm.h`. Every line but
  `x25519_adx_ladder` adds `--unsigned-overflow-check`.
- **Proves:**
  - `x25519_adx_ops`: the sum, the difference, the product by 121666 and
    `model_reduce`, the reduction of a product's eight words, wrap no
    word on any words. So the last add of 38 times a carry to word 0
    carries out of no word, and the last subtraction of 38 times a
    borrow borrows from none. `adx_reduce` writes a value below p from
    any words, and `adx_cswap` swaps exactly when its bit is 1. The sum
    and the difference also run with the output on either operand.
  - `x25519_adx_mul` and `x25519_adx_sqr`: on the real 64x64->128
    multiply, no column sum of the product or the square wraps on any
    words, also with the output on the first operand.
  - `x25519_adx_ladder`: `x25519_adx()`, with the clamp, the ladder, the
    inversion, the final reduction and each wipe, reads and writes
    inside its arrays on any scalar and point, with the five operations
    replaced by stubs that read their operands and write any words. The
    operations take any words, so the stubs cover every value they
    write.
- **Bound:** none. Every operation is total over four words, and each
  line runs it on any words.
- **Not proved:** that the assembly writes the model's words. CBMC cannot
  read it, and `bin/x25519_adx_equiv_test` compares the two on a CPU with
  BMI2 and ADX or under QEMU. Nor any value: `spec/lean/Spec/X25519Adx.lean`
  proves the values on a model of the C, which `bin/diff_x25519_adx`
  compares with the C on samples ([The radix-2^64 X25519
  field](#the-radix-264-x25519-field)).

#### p256_adx

- **Harnesses:** `p256_adx_reduce` (fast), `p256_adx_mul` (fast), `p256_adx_sqr` (fast)
- **Build:** the x86-64 P-256 field's product and square
  (`p256_adx_field.c`, INV-66, decision 171), under `-DCH_CPU_RUNTIME`
  and `-DCH_P256_ADX_MODEL`, over `test/p256_adx_model.h`, the two
  statements in portable C that `bin/p256_adx_model_test` runs. CBMC
  reads no assembly, so no line reads `p256_adx_asm.h`. Every line adds
  `--unsigned-overflow-check`.
- **Proves:**
  - `p256_adx_reduce`: the model's four rounds and its final subtraction
    wrap no word on any eight words, each round's carry out is 0 or 1,
    and the final subtraction writes the words
    `p256_wide_fe_reduce_once` writes on any four words and any carry of
    0 or 1.
  - `p256_adx_mul` and `p256_adx_sqr`: on the real 64x64->128 multiply,
    no column sum of the product wraps on any words, with the output
    apart from the operands and over each of them.
- **Bound:** none. Each routine is total over four words, and each line
  runs it on any words.
- **Not proved:** that a round writes the words `reduce_round` writes. A
  formula that held one model round, a multiply by p's top word, against
  `reduce_round`'s shifted copies ran 20 minutes with no verdict. Nor
  that the assembly writes the model's words: `bin/p256_adx_equiv_test`
  compares the two on a CPU with BMI2 and ADX or under QEMU. The values
  are `spec/lean/Spec/P256Adx.lean`'s, which `bin/diff_p256_adx` compares
  with the C on samples ([The x86-64 P-256 field](#the-x86-64-p-256-field)).

#### p256_arm64

- **Harnesses:** `p256_arm64_mul` (fast), `p256_arm64_sqr` (fast)
- **Build:** the arm64 P-256 field's product and square
  (`p256_arm64_field.c`, INV-70, decision 215), under `-DCH_CPU_RUNTIME`
  and `-DCH_P256_ARM64_MODEL`, over `test/p256_arm64_model.h`, the two
  statements in portable C that `bin/p256_arm64_model_test` runs: four
  rows of `p256_wide_mul_row`, or `p256_wide_sqr_product`, on the overflow
  builtins, then `test/p256_adx_model.h`'s `model_reduce`. CBMC reads no
  assembly, so no line reads `p256_arm64_asm.h`. Every line adds
  `--unsigned-overflow-check`.
- **Proves:** on the real 64x64->128 multiply, no word of the rows, of the
  square's products or of the reduction wraps on any words, with the
  output apart from the operands and over each of them.
- **Bound:** none. Each routine is total over four words, and each line
  runs it on any words.
- **Not proved:** the reduction's own claims, which `p256_adx_reduce`
  proves of `model_reduce` on any eight words ([p256_adx](#p256_adx)).
  Nor that the assembly writes the model's words: `bin/p256_arm64_equiv_test`
  compares the two on arm64, and the qemu lane's `p256-arm64` part does
  under `qemu-aarch64`. The values are `spec/lean/Spec/P256Adx.lean`'s,
  which `bin/diff_p256_arm64` compares with the C on samples ([The arm64
  P-256 field](#the-arm64-p-256-field)).

#### mlkem

- **Harnesses:** `mlkem` (fast), `mlkem_poly` (fast), `mlkem_1024` (fast), `mlkem_poly_1024` (fast), `mlkem_two_ranks_768` (fast), `mlkem_two_ranks_1024` (fast), `mlkem_poly_two_ranks` (fast), `mlkem_sums_reduce` (fast), `mlkem_mulcache` (fast), `mlkem_sample_bound` (fast), `mlkem_ntt` (slow), `mlkem_invntt_low` (slow), `mlkem_invntt_high` (slow), `mlkem_ntt_layers` (slow), `mlkem_ntt_layer5` (slow), `mlkem_ntt_layer6_low` (slow), `mlkem_ntt_layer6_high` (slow), `mlkem_invntt_layers` (slow), `mlkem_basemul` (slow), `mlkem_basemul_first` (slow)
- **Proves:**
  - keygen, encaps and decaps are safe for every seed, message, and
    hostile key or ciphertext, with the polynomial layer stubbed to its
    contracts;
  - the polynomial layer is safe over full-range int16 coefficients.
    That is a superset of anything the KEM layer passes it, so no
    coefficient value can overflow the reduction arithmetic;
  - the row sums of the base multiplication keep the bounds of decision
    344 (`mlkem_poly.h`): operands a in [0, 4095] and b in [-1664, 1664],
    and each sum within j terms before term j. Each reads b1·ζ from b's
    cache, which `mlk_poly_mulcache_compute` writes within 3398 from b
    within 1664 (`mlkem_mulcache`). They are safe and write
    each sum within j + 1 terms. The reduction of sums within
    MLKEM_K_MAX terms writes coefficients within 2929
    (`mlkem_sums_reduce`). The three sources of the operands write
    within their bounds. ByteDecode_12 writes within 4095
    (`mlkem_poly`). SampleNTT writes below q, an entry at its cap
    included (`mlkem_sample_bound`): one group of the sampler keeps
    every coefficient below the count in [0, q), and
    `mlk_sample_clear_short` writes zero to an entry short of 256. The
    NTT writes within 1664: its last call is `mlk_poly_reduce`, which
    `mlkem_sums_reduce` proves within 1664 from every input. The KEM
    layer's stubs assume each of these results and assert each bound at
    each call;
  - the two transforms keep every coefficient inside int16 over their
    input domains (decision 345). The NTT takes coefficients within
    `MLK_NTT_INPUT_MAX`, 3327, and `mlkem_ntt_layers` runs its butterfly
    once for each twiddle factor of layers 0 to 4, on two coefficients
    within the layer's bound, and requires both outputs within the next
    layer's. `mlkem_ntt_layer5` does the same for layer 5, and
    `mlkem_ntt_layer6_low` and `mlkem_ntt_layer6_high` for each half of
    layer 6, up to 31,274. `mlkem_invntt_layers` does the same for the inverse
    from `MLK_SUMS_R_MAX`, under the reductions `MLK_INVNTT_REDUCED`
    names, and proves the last pass writes [-472, 3799]. Both run with
    `--conversion-check`, so no conversion to int16 changes a value. A
    layer writes each coefficient from two of the layer before it, so
    the claims compose. The noise writes within `MLK_ETA` and
    Decompress_du within [0, 3327] (`mlkem_poly`), and the KEM layer's
    stubs assert each transform's domain at each call.

  Two links of that chain are the source's text, and no formula holds
  them. The NTT ends with `mlk_poly_reduce`: an assertion after the
  whole transform gave no verdict in 900 s. The sampler runs the group
  on each group of each chunk, from a count of 0, and then
  `mlk_sample_clear_short`: a formula over 56 groups gave no verdict in
  10 minutes, and one over the whole sampler passed its 7 GB cap.

  The KEM layer's stubs state those bounds at one free coefficient
  index, which `main` draws once. A stub bounds its output there and
  leaves the other coefficients free, a superset of what the real
  function writes. Each assertion at the index holds for each value it
  takes, and so for every coefficient.

  Sampling, reductions and coding prove in the fast tier. The NTT, the
  two halves of its inverse, the butterflies of each, and the row sums,
  whose chained-product proofs are the SAT-hard part, each prove in
  their own slow-tier formula. The butterflies prove once for each
  twiddle factor of a layer: a formula over all 896 butterflies of the
  NTT gave no verdict in 14 minutes. The NTT's 127 take four formulas,
  since one formula's time grows faster than its butterflies: layer 4's
  16 took 247 s, layer 5's 32 took 605 s, and all 127 gave no verdict
  in 28 minutes. The row sums take two: `mlkem_basemul_first` proves the first
  term of a row, which writes the sums, and `mlkem_basemul` each later
  term, which adds to them. One formula over both held both loops of
  the function and gave no verdict in 25 minutes.

  `mlkem_1024` and `mlkem_poly_1024` prove the first two claims at
  ML-KEM-1024, under `-DCH_MLKEM_1024`: K = 4, and compression at
  du = 11 and dv = 5 (decision 150). Three more prove them under
  `-DCH_MLKEM_TWO_RANKS`, an object that takes the rank at run time
  (decision 177). The KEM layer proves in `mlkem_two_ranks_768` and
  `mlkem_two_ranks_1024`, one rank each. `mlkem_poly_two_ranks` proves
  the polynomial layer from a free rank value, which reaches K = 3 and
  K = 4 in one formula. The one-rank KEM harnesses pass a free rank
  value, which `mlk_rank` maps to the object's rank. The stubs of the
  compression also check that the rank they receive is one the object
  holds. The NTT, its inverse, the row sums, their two reductions and
  the sampler's group read no parameter of the set, so their seven
  harnesses cover both sets: the row sums' harnesses take a term index
  below 4, ML-KEM-1024's rank.
- **Bound:** the full domain: every input is a fixed-size array, and the
  sampling read stops at its 1536-byte cap.

#### p256_ecdh

- **Harness:** `p256_ecdh` (fast)
- **Proves:** the three public entries, over the scalar and point layers
  stubbed to their contracts (`p256_scalar_stubs.h`,
  `p256_point_stubs.h`):
  - memory safety over any 65 peer bytes and any 32 scalar bytes;
  - each entry answers 0 or 1;
  - a refusal leaves no private key, no public key and no shared secret
    behind, for every verdict the stubbed arithmetic can give;
  - keygen and the key exchange answer 1 only for a scalar that the range
    check found below n and not zero. The zero half refuses nothing a
    caller can see, because 0·P is the point at infinity, which the point
    check refuses too. So no test sees it, and this assertion holds it
    (`inv03-p256-ecdh-scalar-zero`).

  The wipe of `P256_ECDH_BELOW_LEN` bytes below the two entries that take
  a secret scalar writes inside `wipe_frame`'s array, over the stub's
  loop (decision 289). The ladder and the point decode are
  [p256_point](#p256_point)'s.
- **Bound:** any 65-byte point, any 32-byte scalar, full-range points,
  scalar bits 0..255.

#### p521_field

- **Harnesses:** `p521_field` (fast), `p521_mul` (fast)
- **Proves:** secp521r1's field arithmetic (docs/decisions.md 261), which
  a host server object holds, as [p256_field](#p256_field) proves P-256's:
  - the word add and subtract, the conditional subtraction of p, the
    select, `p521_fe_cswap` and the three predicates each match a
    reference that writes the same choice as a branch;
  - `p521_fe_add` and `p521_fe_sub` take elements below p to an element
    below p;
  - the fold of a product: for every 34 words at or below (p − 1)², the
    answer is an element, and it is the sum of the bits below bit 521 and
    the bits above it, less p at most once. 2^521 is 1 modulo p, so that
    is the product modulo p;
  - the byte marshalling round-trips over any 66 bytes;
  - every routine is memory-safe and UB-free over full-range words in
    each aliasing shape a point routine uses.
  - `p521_mul`: in each row of the schoolbook product the uint64 sum of a
    product and two words cannot wrap, and its carry fits one word.

  `p521_fe_inv`'s 524 squarings and 13 products are not unrolled; it
  reads no memory at an index a value decides.
- **Bound:** full-range words, any 66 bytes, products up to (p − 1)².
- **Not proved:** the schoolbook product's value, for the reason
  `p256_field` gives. It rests on `test/p521_test.c`'s vectors and on
  `bin/diff_p521`.

#### p521_point

- **Harnesses:** `p521_point` (fast), `p521_point_ladder` (fast)
- **Proves:**
  - `p521_point`: `p521_point_add` in all four aliasing shapes, the reader
    over any 133 bytes, and the affine writer with and without Y, over the
    field stubbed to its contract; each answer is 0 or all ones.
  - `p521_point_ladder`: one round of `p521_point_mul`, on the shipped
    `ladder_round`, for any scalar, any three points and any bit index in
    [0, 520], with every mask 0 or all ones at every `p521_fe_cswap`.
- **Bound:** full-range coordinates, any 133 bytes.
- **Not proved:** the 521-round loop whole, which calls nothing but that
  round, and the formula's group law, which the vectors, Wycheproof and
  `bin/diff_p521` hold.

#### p521_ecdh

- **Harness:** `p521_ecdh` (fast)
- **Proves:** the three entries, over the point layer stubbed to its
  contract (`p521_point_stubs.h`):
  - memory safety over any 133 peer bytes and any 66 scalar bytes;
  - each entry answers 0 or 1, and a refusal leaves no private key, no
    public key and no shared secret behind;
  - keygen and the key exchange answer 1 only for a scalar in [1, n − 1],
    against a reference that compares the words with branches. For keygen
    that scalar is the draw's low 521 bits, and the private key it writes
    holds those bits and no others.
- **Bound:** any 133-byte point, any 66-byte scalar.

#### hybrid_secret

- **Harness:** `hybrid_secret` (fast)
- **Build:** `KEX=pq`. It and [key_share](#key_share) are the only
  harnesses that build `-DCH_KEX_PQ`.
- **Proves:**
  - the `KEX=pq` shared-secret derivation is safe for any stored seed,
    any server ciphertext and any server share;
  - a refused key exchange wipes all 64 bytes rather than leaving half a
    secret on the stack (INV-3);
  - both exits leave the 64-byte ML-KEM seed zero.

  ML-KEM and x25519 are stubbed to their contracts, which their own
  harnesses prove.
- **Bound:** the full domain.
- **Not proved:** the rest of the hybrid driver. The differential, the
  sequence enumeration and the e2e tests cover it.

#### kem_secret_cnsa2

- **Harness:** `kem_secret_cnsa2` (fast)
- **Build:** `PROFILE=cnsa2`. It and the three ML-DSA-87 variants of
  the certificate harnesses, `x509der_mldsa`, `x509parse_mldsa` and
  `x509ca_mldsa`, are the harnesses that build `-DCH_PROFILE_CNSA2`.
- **Proves:**
  - the profile's shared-secret derivation, `kem_secret` at
    ML-KEM-1024, is safe for any stored seed and any 1568-byte
    ciphertext;
  - it returns `CH_OK`, because the profile runs no x25519 and so has no
    refusal (decision 151);
  - both exits leave the 64-byte ML-KEM seed zero.

  ML-KEM is stubbed to its contract at K = 4, which
  [mlkem_1024](#mlkem_1024) proves.
- **Bound:** the full domain.
- **Not proved:** the rest of the profile's driver. `bin/cnsa2_test`,
  `bin/cnsa2_quic_test` and the e2e tests against OpenSSL cover it. No
  harness builds `handshake_auth.c` under `CH_PIN_MLDSA`, so the
  ML-DSA-87 CertificateVerify arm rests on
  `bin/cnsa2_test_mldsa`, `bin/cnsa2_test_ca_mldsa`,
  `bin/cnsa2_tcp_nonblocking_mldsa`, `bin/cnsa2_quic_test_ca_mldsa`, the
  e2e tests against OpenSSL 3.5's ML-DSA-87 server and INV-61's mutants
  (decision 157). `bin/x509strict_mldsa` holds the certificate profile
  under ML-DSA-87, boundary by boundary. `Spec.X509` models that
  profile, and `bin/diff_x509_mldsa` holds the C to it and
  `hsa_signed_content` to `Spec.HandshakeParser.verifyContent`.

### Signatures

#### p256

- **Harnesses:** `p256` (fast), `p256_mul` (fast)
- **Proves:** the DER parser and word marshalling stay safe on hostile
  signatures; a carry lemma covers the Montgomery multiply.
- **Bound:** signatures ≤ 80 B.
- **Build:** a device object's arm of `p256.c`. A host object's arm reads
  the signature with the same DER parser and hands r and s to
  `p256_wide_verify.c` ([p256_wide_verify](#p256_wide_verify)).

#### p256_field

- **Harness:** `p256_field` (fast)
- **Proves:** the constant-time field arithmetic, which is written as
  masks and is proved as masks:
  - the word add and subtract, the conditional subtraction of p, the
    select, `p256_fe_cmov`, `p256_fe_cswap` and the three predicates each
    match a reference that writes the same choice as a branch, so an
    inverted mask fails here;
  - `p256_fe_add`, `p256_fe_sub` and `p256_fe_neg` take elements below p
    to an element below p;
  - the byte marshalling round-trips;
  - every routine is memory-safe and UB-free over full-range words in
    each aliasing shape a point routine uses.

  `p256_fe_inv`'s 256 rounds are not unrolled. Each round body is the
  Montgomery multiply, and the exponent bit index is proved in bounds
  for every round.
- **Bound:** full-range words, any 32 bytes, exponent bits 0..255.
- **Not proved:** the Montgomery product's value. Equality of two
  multipliers is the SAT instance that does not converge
  (`docs/proofs.md`), so the value rests on `test/p256_field_test.c`'s
  vectors, which run over both forms of `ct_widemul`, and its carry
  chain on the `p256_mul` lemma.

#### p256_scalar

- **Harness:** `p256_scalar` (fast)
- **Proves:** the signer's arithmetic mod the group order, concretely:
  - every masked choice equals a reference that writes the same choice
    as a branch;
  - both predicates equal `==`;
  - the byte round trip;
  - the two contracts `p256_sign.c` rests on: `p256_scalar_reduce` lands
    any 256-bit value below n, and `p256_scalar_add` leaves a scalar;
  - the three wipes `p256_scalar.h` states: `p256_scalar_add` hands
    `ct_wipe` its sum and the conditional subtraction's difference, and
    `p256_scalar_reduce` and `p256_scalar_reduced_mask` one difference
    each. The harness defines `ct_wipe`, the stub's loop with a count of
    the bytes it was handed, and asserts the count after each call.

  The Montgomery product is memory-safe. `p256_scalar_inverse`'s 256
  rounds are not unrolled; only its exponent index expressions are
  proven in bounds.
- **Bound:** full-range words, every aliasing shape `p256_sign.c` uses,
  exponent bits 0..255.
- **Not proved:** the Montgomery product's value; there is no assertion
  on it. Equality of two multipliers is the hard SAT instance, so its
  value rests on `test/p256_sign_test.c`'s vectors against Python's
  integers.

#### p256_point

- **Harnesses:** `p256_point` (fast), `p256_point_ladder` (fast)
- **Proves:**
  - `p256_point`: `p256_point_add` and `p256_point_affine`, over the
    field stubbed to its contract, in all four aliasing shapes,
    including both inputs the same object, which is the doubling the
    ladder performs.
  - `p256_point_ladder`: one round of `p256_point_mul`, on the shipped
    `ladder_round`, for any scalar, any three points and any bit index
    in [0, 255]. So the index and the shift are proven in bounds, and
    every mask the round builds is 0 or all ones at every
    `p256_fe_cswap`.
- **Bound:** full-range coordinates.
- **Not proved:** the 256-round loop whole. It calls nothing but that
  round; unrolled whole, it returned no verdict in 42 minutes.

#### rsa_sign64_wipe

- **Harness:** `rsa_sign64_wipe` (fast)
- **Proves:** `rsa_sign64_wipe_below` is memory-safe and UB-free, runs
  `wipe_frame` through its volatile pointer, and wipes exactly its array
  of `RSA_SIGN64_BELOW_LEN` bytes, 16,384 at the 512-byte bound
  (docs/decisions.md 181). The `rsa_sign64_power` and `rsa_sign64_crt`
  harnesses state that each of `rsa_sign64.c`'s wrappers calls it once
  after its body.
- **Not proved:** that the array lies where the body's frames lay, which
  is no property of C. `bin/rsa_sign_equiv_test` requires the stack below
  each wrapped call equal under two secrets on each compiler it runs
  under.

#### p256_wide

- **Harnesses:** `p256_wide_row` (fast), `p256_wide_row_sum` (fast), `p256_wide_sqr` (fast), `p256_wide_field` (fast), `p256_wide_field_mul` (fast), `p256_wide_scalar` (fast), `p256_wide_inverse_steps` (fast), `p256_wide_inverse_steps_sum` (fast), `p256_wide_inverse_range` (slow), `p256_wide_inverse` (fast), `p256_wide_inverse_round` (fast), `p256_wide_point` (fast), `p256_wide_digit` (fast), `p256_wide_mul` (fast), `p256_wide_wipe` (fast)
- **Build:** a host object's wide P-256 files (`p256_wide_field.c`,
  `p256_wide_scalar.c`, `p256_wide_inverse.c`, `p256_wide_point.c`,
  `p256_wide_mul.c`, `p256_wide_table.c` and `p256_wide_wipe.c`,
  decisions 94 and 115), under `-DCH_CPU_RUNTIME`, with
  `--unsigned-overflow-check` on every line but `p256_wide_inverse_steps`,
  `p256_wide_inverse_steps_sum`, `p256_wide_inverse_range` and
  `p256_wide_inverse_round`: the inverse's
  masks and packed factors wrap on purpose, and the first three lines
  fix every value they compute by an equality instead.
- **Proves:**
  - `p256_wide_row`: on the real 64x64->128 multiply, one row of a
    product, x times four words plus four words, wraps nothing for any
    operands, so the word it returns holds everything above the four.
    So does `p256_wide_mul_word`, x times four words with nothing added,
    the inverse's products (decision 232), whose value `bin/p256_equiv_test`
    holds to a reference on edge and random full words. The add with carry and the
    subtract with borrow each match a 128-bit reference, and each carry
    out is 0 or 1.
  - `p256_wide_row_sum`: `p256_wide_row` once more, on another form of
    those two steps. `p256_wide_word.h` holds three forms and picks one
    by the compiler: the overflow builtins under clang, a 128-bit sum
    under gcc for a machine other than x86-64, and two intrinsics under
    gcc for x86-64. cbmc runs the preprocessor of the machine it is on,
    so each harness names its form. `p256_wide_row` and the three
    harnesses below read the builtins, and this one reads the sums. One
    reference holds both forms, so the two return the same word and the
    same carry for every operand, and a verdict over one form is a
    verdict over the other.
  - `p256_wide_sqr`: on the real 64x64->128 multiply, the square of
    four words, ten products whose cross terms are summed once, doubled
    and added to the four squares, wraps nothing for any words, so its
    eight words hold the whole square (decision 105). It reads the
    builtins, which `p256_wide_row` holds to the sums' reference.
  - `p256_wide_field`: every routine with no product, on its real body,
    the addition and the subtraction `p256_wide_field.h` defines inline
    among them (decision 114). The conditional subtraction of p, `p256_wide_fe_add`,
    `p256_wide_fe_sub`, `p256_wide_fe_cmov` and the three predicates
    each match a reference that writes the same choice as a branch, so
    an inverted mask fails here. Add, subtract
    and negate take elements below p to an element below p, and the
    negative of an element that is not zero is p less it, against a
    reference that subtracts the words as they are. The byte
    marshalling and the copies to and from `p256_field.h`'s words
    round-trip. The Montgomery reduction, which for this prime is shifts
    and adds, wraps nothing for any eight words, and takes a value below
    p * 2^256, which every product of two elements is, to a value below
    p.
  - `p256_wide_field_mul`: `p256_wide_fe_mul`, `p256_wide_fe_sqr`, the
    two domain conversions and `p256_wide_fe_inv` are safe and wrap
    nothing in every aliasing shape a point formula uses. Each row of a
    product is a contract there, any four words and any word above them,
    which `p256_wide_row` proves of the real row, and so is the square of
    four words, any eight words, which `p256_wide_sqr` proves.
    `p256_wide_fe_inv` runs over a contract of `p256_wide_inverse`, which
    reads its input and writes any four words.
  - `p256_wide_scalar`: the same for the arithmetic modulo the group
    order, whose reduction rounds are products. The conditional
    subtraction of n matches a reference that branches, a round's carry
    out is 0 or 1, and `mont_mul` and `p256_wide_scalar_mul` are safe in
    every aliasing shape `p256_sign.c` uses. `p256_wide_scalar_inverse`
    and `p256_wide_scalar_inverse_public` run whole over contracts of
    `p256_wide_inverse` and `p256_wide_inverse_public`.
  - `p256_wide_inverse_steps`: the binary GCD's pieces, on their real
    bodies, over every input. The approximations of any a and b are a
    reference's, which finds the bit length of a | b one bit at a time
    and reads the 33 bits from there one at a time. One step on any
    approximations, any odd second one and any factors packed two to a
    word leaves what a reference step that branches and keeps each
    factor in its own signed variable leaves, and the mask of the next
    approximation's low bit. And the unpacking returns every factor
    between -(2^31 - 1) and 2^31 from the packed words. The step's
    subtraction is `p256_wide_sub_mask`'s builtins' form, which clang
    compiles.
  - `p256_wide_inverse_steps_sum`: `p256_wide_inverse_steps` once more,
    on the form of the step's subtraction that gcc compiles outside
    x86-64: a 128-bit difference whose top word is the swap mask
    (decision 243). The same reference holds both forms. gcc's form for
    x86-64 is an intrinsic, which cbmc cannot read, and
    `bin/p256_equiv_test` holds it.
  - `p256_wide_inverse_range`: the reference's 31 steps, from the
    factors 1, 0, 0 and 1, end with every factor in that range, for any
    approximations with the second odd. So `step_factors` returns the
    reference's factors for every input. One formula holds all 31 steps,
    because only the whole run keeps a factor off -2^31.
  - `p256_wide_inverse`: the combinations of a round are safe and wrap
    nothing: the exact one for any operands and factors, and the one
    modulo m for any modulus and operands when the factors' sizes add
    to at most 2^31, over a row contract whose word above the four is at
    most the multiplier, which `p256_wide_mul_word` takes too. That bound
    follows from the row's value, four words plus the multiplier times
    four words, which is a product's value and rests on the tests below.
  - `p256_wide_inverse_round`: one round whole, for any state and modulus,
    over `proof/p256_wide_stubs.h`'s rows and word products: every access
    and every shift, the approximations' shift by the count of zeros above
    the top bit of a | b among them.
    `p256_wide_inverse` runs that round 17 times on one state and wipes it
    once, and `p256_wide_inverse_public` runs it at most 17 times and
    stops at a zero a. 17 rounds in one formula left cbmc's symbolic
    execution without a formula after 18 minutes.
  - `p256_wide_point`: `p256_wide_point_add` in all four aliasing
    shapes, `p256_wide_point_add_affine`,
    `p256_wide_point_add_affine_incomplete` and
    `p256_wide_point_double_jacobian` in both of theirs,
    `p256_wide_point_add_jacobian_incomplete` in its three, the two
    conversions between homogeneous and Jacobian points,
    `p256_wide_point_from_bytes` over any 65 bytes and
    `p256_wide_point_affine` with and without a y output, over the field
    stubbed to its contract: the stub header renames the header's inline
    addition and subtraction to their stubs, as `proof/p256_wide_stubs.h`
    renames the product row. Both answers are 0 or `UINT32_MAX`.
  - `p256_wide_digit`: the digits and the scan of the table, on their
    real bodies. For every 256-bit k, at both widths, the 64 four-bit
    signed odd digits and the 43 six-bit ones `window_digit` returns
    add up to k | 1, each digit's index is inside
    a row, its sign is a mask, and the top window's digit is positive.
    `table_select` and `multiple_select` return the row's entry at the
    index, word for word, for any row contents and every index, and
    `equal_mask` is all ones exactly for equal values.
  - `p256_wide_mul`: the whole of `p256_wide_base_mul` and of
    `p256_wide_mul`, every window of the shipped loops, over the point
    formulas stubbed to their contracts and the shipped table. The
    scalar's bits, the table's rows, the eight multiples of the point
    and each step of a scan are in bounds at every trip, and every mask
    handed to `p256_wide_fe_cmov` is 0 or all ones.
  - `p256_wide_wipe`: `p256_wide_wipe_below` calls `wipe_frame` through
    its volatile pointer, and the wipe covers the array of
    `P256_WIDE_BELOW_LEN` bytes and no byte outside it.
- **Bound:** full-range words, any 65-byte point, any scalar, scalar
  bits 0..255, windows 0..63, row entries 0..7, the inverse's 17 rounds
  of 31 steps.
- **Not proved:**
  - a product's value, and so that the scalar's `mont_mul` leaves a
    value below n, that a round's combinations compute the sums
    `spec/lean/Spec/P256WideInverse.lean` models and that the four point
    formulas compute the group law. That the rounds invert is the Lean
    proof's, over its model of the steps and the sums.
  - the form of the two carry steps that gcc compiles for x86-64,
    `_addcarry_u64` and `_subborrow_u64`. cbmc reads no intrinsic, and
    `bin/p256_equiv_test` holds that form under gcc and under
    qemu-x86_64.
  - that a scan of the table reads every entry whatever the index
    holds. A formula over values cannot state it: the code reads
    `row[j]` for every j of a loop whose count is a literal, and
    `lint-wide-multiply` holds the file's conditional branches at their
    ceiling.
  - that the array `p256_wide_wipe_below` wipes lies where the frames of
    the call before it lay. That is the compiler's layout and not a
    property of C.
  - the host half of `widemul.h`'s dispatchers. No harness compiles
    `p256_sign.c` or `p256_ecdh.c` with the host object's define:
    [p256_sign](#p256_sign) and [p256_ecdh](#p256_ecdh) prove them over
    the device half, which calls the 32-bit files.

  [The wide P-256 files](#the-wide-p-256-files) says what holds each of
  these.

#### p256_wide_verify

- **Harness:** `p256_wide_verify` (fast)
- **Build:** a host object's ECDSA P-256 verifier, `p256_wide_verify.c`
  (decisions 96 and 104), under `-DCH_CPU_RUNTIME`.
- **Proves:** `p256_wide_verify_rs` over any key, hash, r and s, with
  the entries of the wide files it calls stubbed to their contracts, and
  `p256_scalar.c`'s marshalling, reduction and range predicates on their
  real bodies:
  - it answers 0 or 1;
  - it answers 0 for an r or an s outside 1..n-1, and calls no entry of
    the wide files for one;
  - it answers 0 for a key the decoder refuses and for a sum at
    infinity, converts no key the decoder refused, asks for no x of a
    sum at infinity, and answers 1 only after the decoder took the key,
    the sum was finite and its x was r modulo n;
  - the encoding it hands the decoder starts with 0x04;
  - every scalar it hands `p256_wide_scalar_inverse_public`,
    `p256_wide_scalar_mul` and `p256_wide_jacobian_double_mul` is below
    n, and the r it compares is in 1..n-1.

  Asserting that the verdict is never 1 fails, so an accepting verdict
  is reached.
- **Bound:** any 64-byte key, any 32-byte hash, any 32-byte r and s.
- **Not proved:** that the equation holds for a signature and for no
  other pair: the stubs write unconstrained words.
  `bin/p256_verify_equiv_test` holds the verdict to `p256.c`'s 32-bit
  arm and the host Wycheproof test to Wycheproof's; see
  [The wide P-256 files](#the-wide-p-256-files).

#### p256_wide_verify_point, p256_wide_verify_digits

- **Harnesses:** `p256_wide_verify_point` (fast), `p256_wide_verify_digits` (fast)
- **Build:** the verifier's points, `p256_wide_verify_point.c`
  (decision 104), under `-DCH_CPU_RUNTIME`, over the contracts of
  `proof/p256_wide_field_stubs.h`, whose predicates answer an
  unconstrained mask, so every branch on a coordinate is taken both
  ways. Both link `p256_wide_table.c`.
- **Proves:** memory safety and absence of UB, with the unsigned
  overflow check on:
  - `p256_wide_verify_point`: the doubling, the general and the mixed
    addition on any points, into another point and in place; the table
    of a point's eight odd multiples; the key's conversion; the
    infinity test and the comparison of x with r on any point and any r;
  - `p256_wide_verify_digits`: the signed digits of any 256-bit scalar
    on their real body, each digit zero or odd in [-15, 15], the count
    at most 257 and the digits past it zero; and the addition of any
    digit's multiple of G and of the key, so both table reads are in
    bounds.
- **Bound:** any scalar, any coordinates, any r.
- **Not proved:** the loop of `p256_wide_jacobian_double_mul`, whose
  body is the doubling and the two additions proven above and whose
  reads of the digit arrays stay below the count the digits proof
  bounds; that a result is the sum of two points; and that the digits
  spell the scalar. `bin/p256_verify_equiv_test` and the host Wycheproof
  test hold the verdicts.

#### p256_sign

- **Harness:** `p256_sign` (fast)
- **Proves:** the RFC 6979 generator and the DER writer, with the
  arithmetic stubbed:
  - the generator spends the same number of HMACs and of keys whatever
    the candidate nonces were, which is the constant-time claim about
    the retry. SHA-256 is the contract stub, and the harness counts two
    finals per HMAC and two starts per K, one for each midstate
    (decision 147);
  - the DER writer stays inside `P256_SIG_MAX`, writes a minimal
    INTEGER, and refuses a short capacity rather than truncating, with no
    byte written past it;
  - `p256_sign_key_ok`, the key test a server also runs on its
    configuration, reads the key and answers 1 or 0;
  - the tail of RFC 6979's steps d and f, byte for byte: priv ‖ z
    without noise, and the hedged form's noise ‖ 63 zeros ‖ priv ‖ 32
    zeros ‖ z with it, so that the key starts a SHA-256 block. The HMAC
    and key counts above hold for both forms (decision 153);
  - `p256_sign` and `p256_sign_hedged` write the signature and its
    length only after both checks answered all ones, k·G on the curve
    and s·k = z + r·d (decision 153), and on every refusal leave both as
    they were. The checks are stubs with free verdicts, so this covers a
    signature a fault changed. `p256_point` and `p256_wide_point` prove
    the real on-curve checks' memory safety and masks.
- **Bound:** any key, any message hash, any noise that is not all zero,
  any capacity ≤ `P256_SIG_MAX`.
- **Not proved:** whether a signature is genuine. `test/p256_sign_test.c`
  checks that against RFC 6979 A.2.5 and Python, for both nonces, and
  the Wycheproof lane hands every signature to the independent verifier
  in `p256.c`. `bin/diff_p256_wide` holds r and s of both nonces to
  `spec/lean/Spec/P256Nonce.lean`. That the checks refuse a fault rests
  on `bin/p256_sign_fault_test`, which changes one word of k·G or of s
  through test-only hooks and requires a refusal.

#### p384

- **Harnesses:** `p384` (fast), `p384_mul` (fast)
- **Proves:** what p256's two prove, at twelve words:
  - every piece of `p384_ecdsa_verify` that handles attacker bytes: the
    strict-DER parser, the marshalling, the field and group arithmetic
    in every aliasing shape the code uses, and the on-curve check, over
    fully nondet words and points;
  - the bit-walk index for every scalar bit;
  - the CIOS carry lemma behind `p384_mont_mul`, for any uint32
    operands.
- **Bound:** signatures ≤ 112 B (a valid one is ≤ 104), full-range words
  and points, scalar bits 0..383.
- **Not proved:** the two 384-iteration loop drivers, `point_mul` and
  `p384_mod_inverse`, are not unrolled; their bodies are the proven
  pieces.

#### p384_wide

- **Harnesses:** `p384_wide_field` (fast), `p384_wide_point` (fast), `p384_wide_digits` (fast), `p384_wide_verify` (fast)
- **Build:** a host object's ECDSA P-384 verifier on six 64-bit words,
  `p384_wide_field.c`, `p384_wide_point.c` and `p384_wide_verify.c`
  (decision 97, INV-44), under `-DCH_CPU_RUNTIME`. `p384_wide_field`
  adds `--unsigned-overflow-check`.
- **Proves:** three layers, each over a contract of the one below it:
  - `p384_wide_field`: every routine of the field but the Fermat loop,
    in every shape of its arguments a caller uses, for any words, any
    modulus record and any m0inv, with the 64x64->128 multiply replaced
    by the contract `rsa_mont64_mul128` proves of it. No access is out
    of bounds and no sum wraps.
  - `p384_wide_point`: the doubling, the addition, the table of a
    point's eight odd multiples, the key's decoding and the comparison
    of x with r, over contracts of the field's product, sum and
    difference. Every operand the points hand the field is below p, and
    a key the decoder takes is three coordinates below p.
  - `p384_wide_digits`: the signed digits of any 384-bit scalar, on
    their real body. The count fits the array, every digit is zero or
    odd in [-15, 15], the digits past the count are zero, and adding
    any such digit reads the table inside its eight entries.
  - `p384_wide_verify`: the whole of `p384_wide_verify_rs` over any
    key, hash, r and s, with the points' four entries and the field's
    product and inverse stubbed to their contracts. It answers 0 or 1;
    it answers 0 for an r or an s outside 1..n-1, and calls no entry of
    the points and no product for one; it answers 0 for a key the
    decoder refuses and for a sum at infinity, and 1 only after the
    decoder took the key and the comparison said so; and every scalar
    it hands the field is below n, the one it inverts not zero.

  Asserting in `p384_wide_verify` that the verdict is never 1 fails, so
  an accepting verdict is reached.
- **Bound:** any 96-byte key, any 48-byte hash, any 48-byte r and s; any
  words, any points, any scalar.
- **Not proved:** `p384_wide_mod_inverse`'s 384 rounds and
  `p384_wide_double_mul`'s 385 are not unrolled. Their bodies are the
  proven pieces, and the bit walk of the first and the two digit arrays
  of the second are proven in bounds for every round. No harness says
  that a product is the Montgomery product, that a result is below the
  modulus, that the digits spell the scalar, or that the equation holds
  for a signature and for no other pair: the stubs write unconstrained
  words. `bin/p384_equiv_test` holds each routine of the field to
  `p384_field.c`'s result and the verdict to `p384.c`'s 32-bit arm, and
  the host Wycheproof test holds the verdict to Wycheproof's; see
  [The host object's P-384](#the-host-objects-p-384).

#### mldsa

- **Harnesses:** `mldsa` (fast), `mldsa_poly` (fast), `mldsa_ntt` (fast), `mldsa_row` (fast), `mldsa_coefficient` (fast)
- **Proves:**
  - `mldsa87_verify` and `mldsa87_challenge` are safe for every key and
    signature of every length up to one byte past its own, every message
    up to 2^20 bytes and every context up to 256 bytes, with the
    polynomial layer stubbed to its contracts. Each input is a heap
    object of exactly its length, so a read past a length fails. A
    verdict of 1 needs both lengths right and a context of at most 255
    bytes. Each row's hint run lies inside the signature and holds at
    most omega positions. Each row's 32-bit sum, a device object's,
    takes an entry of A under q and a coefficient of NTT(z) within
    `MLD_NTT_MAX` at each coefficient, and at most eight products from
    its first: the product of -NTT(c) and NTT(t1[i] * 2^d), and A's
    seven (decision 349 as amended);
  - every function in `mldsa_poly.c` but a row's sums and the inverse NTT
    is free of overflow over coefficients from all of int32_t, with the
    coefficient functions in `mldsa_poly.h` replaced by their contracts
    (`proof/mldsa_stubs.h`). The inverse NTT is free of overflow over each
    coefficient in its bound, [-2^23, 2^23), which `MLD_INVERSE_MAX` sets
    (decision 353): its sums double each layer, and the eighth layer's sum
    and difference, which take the products by `MLD_INVNTT_FACTOR` and
    `MLD_ZETA_LAST_SCALED` (decision 351), stay inside int32_t.
    `mld_poly_reduce` writes each coefficient in that bound (`mldsa_poly`),
    and the `mldsa` harness asserts the bound at the verifier's inverse.
    `mld_poly_negate` is free of overflow over all of int32_t, and its
    outputs lie under q because `mld_reduce32`'s lie within 6,291,200
    (`mldsa_coefficient`);
    Every twiddle the transforms pass is at most (q - 1) / 2, and both
    samplers stop at their bounds over
    every SHAKE stream. The forward NTT writes each coefficient within
    `MLD_NTT_MAX` for every input (`mldsa_ntt`), and one step of the
    sampler of A keeps each coefficient below the count in [0, q)
    (`mldsa_poly`);
  - a row's sums under the bounds of decision 349: `mldsa_row` proves
    `mld_poly_row` for each count from 1 to `MLD_ROW_PRODUCTS`, 8, and
    each flag, over every sum a row can hold before the call, and
    `mldsa_poly` proves the 32-bit sum of `mld_poly_pointwise_acc` under
    8q;
  - `mldsa_coefficient` proves each coefficient function meets its
    contract on every input: `mld_reduce32` stays within 6,291,200 and
    congruent mod q, both products stay under q, and UseHint gives a
    value in 0..15. Under the bounds of decision 349 it proves
    `mld_mul_bounded` under q, `mld_row_product` in [-2^50, 2^50) and
    `mld_row_reduce` under q for a row's sum of seven.

  The composition gives up only the values. `bin/mldsa_test` holds them
  to FIPS 204 written out in the test, Decompose and UseHint at every
  input, and Wycheproof and the differential hold the whole
  verification (decision 154).
- **Bound:** the full domain of the polynomial layer: every coefficient
  in int32_t, every byte string and every SHAKE stream. The layer's
  bound is the lengths above.

#### mldsa_sign

- **Harnesses:** `mldsa_signer` (fast), `mldsa_signer_keygen` (fast), `mldsa_sign_keygen_row` (fast), `mldsa_sign_keygen_row0` (fast), `mldsa_sign_hint_row0` (fast), `mldsa_sign_round` (fast), `mldsa_sign_commit` (fast), `mldsa_sign_response` (fast), `mldsa_sign_hint_row` (fast), `mldsa_sign_encode` (fast), `mldsa_sign_poly` (fast), `mldsa_sign_ntt` (fast), `mldsa_sign_pack` (fast), `mldsa_sign_pack_widths` (fast), `mldsa_sign_samplers` (fast), `mldsa_sign_samplers_padded` (fast), `mldsa_sign_ball` (fast), `mldsa_sign_ball_stream` (fast), `mldsa_sign_coefficient` (fast), `mldsa_sign_coefficient_ct` (fast), `mldsa_sign_row` (fast), `mldsa_sign_expanded` (fast), `mldsa_sign_expanded_commit` (fast)
- **Proves:**
  - `mldsa87_keygen` and `mldsa87_sign` are safe for every seed, every
    key and public key of every length up to one byte past its own,
    every message up to 2^20 bytes, every context up to 256 bytes and
    every nonzero rnd, with one round, the samplers, the encodings, the
    transforms and `mldsa87_verify` stubbed to their contracts. A
    signature of 1 needs both lengths right, a context of at most 255
    bytes, a round that passed and a verdict of 1 from `mldsa87_verify`
    over the signature returned. A refusal leaves sig zero, and key
    generation's refusal leaves sk and pk zero. The loop runs at most
    814 rounds, each at the next kappa (`mldsa_signer`,
    `mldsa_signer_keygen`). The wipes of a round's state and of key
    generation's are havocked in these two formulas, and the wipes of
    sk, pk and sig are the byte loop: a byte loop over a struct of typed
    arrays passed 7.9 GB;
  - a row of key generation, at the first row and the last: every value
    Power2Round splits is in [0, q), and s2's, t0's and t1's bytes land
    inside sk and pk (`mldsa_sign_keygen_row`, `mldsa_sign_keygen_row0`).
    The harness assumes each coefficient of NTT(s1) within
    `MLD_NTT_MAX`, which `mldsa_sign_ntt` proves of the transform's
    output, and the row's sums assert that bound (decision 349);
  - one round, `mlds_sign_round`, over every answer its steps can give:
    it writes sig only when it returns 1, it encodes only a round with at
    most omega hints, it clears every hint bit before the first row, and
    NTT(y) stays in the range the response requires from the commitment
    to the response (`mldsa_sign_round`);
  - each step of the round, once at its real bounds, with the polynomial
    and encoding layers and the coefficient functions stubbed to their
    contracts (`proof/mldsa_sign_step_stubs.h`): every value a step
    decomposes is in [0, q), every value it checks against a norm bound
    is under 2^30, and every sum fits int32_t. The commitment reads each
    entry of A inside the matrix and the key's 15 polynomials of s1 and
    s2 inside sk, and it leaves NTT(y) in the state with each coefficient
    within `MLD_NTT_MAX` (`mldsa_sign_commit`, decisions 313 and 349).
    Each call of a row's sums takes entries of A in [0, q) and a vector
    within `MLD_NTT_MAX`, at each entry and coefficient, and a row
    sums exactly seven products before its last call. A row of
    hints, at the first row and the last, sets bits of its own row alone
    and adds at most 256 to the count (`mldsa_sign_hint_row`,
    `mldsa_sign_hint_row0`). The response takes that NTT(y) over every
    value in the range and squeezes no stream (`mldsa_sign_response`), and
    the encoding writes sig's 4,627 bytes and nothing past them for
    every state (`mldsa_sign_encode`);
  - a host object's path (`-DCH_CPU_RUNTIME`, decision 191), for every
    cpu value, with the lanes of `mldsa_vector.c`, the four-way and the
    three-state samplers of A and the multi-state squeeze of the secret
    streams stubbed to the contracts of the loops they replace:
    `mlds_expand` reads s1, s2 and t0 inside sk, asks for each entry of
    A inside the matrix, writes inside the expanded state and returns 0
    or 1. The response and the last row of hints, with the key's NTTs
    read from that state, keep the checks above
    (`mldsa_sign_expanded`). The commitment on the stored rows of A
    decomposes values in [0, q) alone and leaves NTT(y) in range
    (`mldsa_sign_expanded_commit`, `mldsa_sign_expanded`). Its harness
    assumes each stored entry of A in [0, q): `mlds_expand` writes each
    entry with a sampler, and `mldsa_poly` proves the sampler's step
    keeps that range (decision 349).
    The commitment squeezes the streams of y in groups, and writes
    each stream inside its buffer (decision 309). CI proves
    the groups of four that an x86-64 object squeezes. An arm64 run
    under clang proves the groups of two;
  - every function in `mldsa_sign_poly.c` but its row's sums is free of
    overflow over coefficients from all of int32_t, but the inverse NTT
    and `mlds_poly_invntt_freeze`, over their bound, [-2^23, 2^23)
    (decision 353), with the coefficient
    functions in `mldsa_sign_poly.h` replaced by their contracts
    (`proof/mldsa_sign_stubs.h`). A row's sums write that bound, and the
    stubs of the signer's steps assert it at each inverse NTT, the lanes'
    in the expanded harnesses included. The products end centered and the
    frozen rows in [0, q) (`mldsa_sign_poly`, `mldsa_sign_ntt`), and the
    forward NTT writes each coefficient within `MLD_NTT_MAX`
    (`mldsa_sign_ntt`). `mldsa_sign_row` proves `mlds_poly_row` as
    `mldsa_row` proves the verifier's, the call of one entry included;
  - the encodings of `mldsa_sign_pack.c` at each width the signer packs,
    3, 4, 10, 13 and 20 bits, write 32 bytes for each bit and nothing
    past them, over every int32_t coefficient, and the range check of s1
    and s2 answers 1 only for coefficients in [-2, 2]
    (`mldsa_sign_pack`), and the same holds of the form a host object
    compiles, one copy for each width on two 64-bit words
    (`mldsa_sign_pack_widths`, decisions 317 and 318);
  - RejBoundedPoly's steps against `Spec/MlDsaEta.lean`'s model: each
    entry `eta_entry` writes holds the code of the value and the count of
    15s before it, `eta_choose` on 16-bit entries and `eta_choose_narrow`
    on 8-bit entries make the model's choice whenever the two entries are
    not both chosen, `eta_narrow` keeps the code and the bits of the move
    that the last five passes read, and the ten passes, in order, stay in
    their arrays (`mldsa_sign_samplers`, `mldsa_sign_samplers_padded`).
    SampleInBall's steps against `Spec/MlDsaBall.lean`'s model: from
    every i and every entry that a step can see, `ball_step` moves the
    entries as the model's step does, and `ball_readout` gives each
    coefficient the sum of the signs of the placed entries at its
    position (`mldsa_sign_ball`). `Spec.MlDsaBall.ballFromStream_eq`
    proves in Lean that the steps and the readout give SampleInBall's
    loop on every stream, and `entries_injective` that no two placed
    entries hold one position (decision 307). A host object runs the
    steps and the readout's loop over the coefficients on the 16-byte
    lanes of `mldsa_ball_lanes.h`, NEON or SSE2, which no harness
    compiles; `bin/mldsa_signer_test_host` holds them to FIPS 204's
    branching loop (decision 315).
    `Spec.MlDsaEta.etaFromStream_eq` proves in Lean that ten passes over
    the entries give RejBoundedPoly's loop on every stream,
    `pass_never_both` that no pass finds both entries chosen
    (decision 176), and `lastPasses_eq` that the passes for bits 8 and 9
    over their ranges give the first 256 positions of two whole passes
    (decision 308);
  - each coefficient function meets its contract on every input, on the
    native multiply and on ct.h's 16x16 decomposition: the reductions,
    the two products, the freeze and the centering, Decompose and
    Power2Round with FIPS 204's equations, and the masks
    (`mldsa_sign_coefficient`, `mldsa_sign_coefficient_ct`). Both prove
    `mlds_mul_plus` under q for every three operands, and
    `mlds_row_reduce` under q for a row's sum of seven. The native one
    also proves `mlds_row_product` equal to the product, under 2^50. The
    formula that held the 16x16 decomposition to the product did not
    finish in 19 minutes, so the decomposition rests there on
    `ctwidemul`, which holds it to the product.

  The composition gives up the values, which the known answers hold:
  Wycheproof's 165 signing cases, the test-only signer and the
  differential (decision 159).
- **Bound:** every length up to one byte past each input's own, every
  coefficient in int32_t and every byte string. SampleInBall's loop is
  proved whole for memory safety over every stream of 272 bytes
  (`mldsa_sign_ball_stream`), and its values a step at a time, from
  every state, against the model.
  RejBoundedPoly's loop
  is proved whole in Lean over the model, and cbmc holds the C's entries
  to the model.

#### rsa

- **Harnesses:** `rsa` (fast), `rsa_mul` (fast), `rsa_webpki` (fast), `rsa_mul_webpki` (fast), `rsa_host` (fast)
- **Proves:** the PSS decode and word marshalling stay safe with the
  RSAVP1 result replaced by arbitrary bytes. `rsa_webpki` and
  `rsa_mul_webpki` are the same two harnesses at the `CH_TRUST_WEBPKI`
  bound, `CH_RSA_MODULUS_MAX` of 512.
  - `rsa_host` builds `rsa.c` as a host object compiles it, over
    `proof/sha256_path_stubs.h`, whose SHA-256 records the path of each
    call and answers any digest. `rsa_pss_verify_cpu` runs each hash
    call of the decode, MGF1's and H', on `sha256_hw.c`'s code where its
    cpu value holds `CH_CPU_CONSTANT_TIME_SHA256`, and on `sha256.c`'s
    where it does not, for any 32-bit value. `rsa_pss_verify` runs each
    on `sha256.c`'s code. A call that answers 1 ran the hashes
    (`docs/decisions.md` 334). It runs one call, at the first of the
    three alignments. The public operation is a stub under both names.
- **Bound:** 384 B modulus, and 512 B under `CH_TRUST_WEBPKI`. Every byte
  is hostile except the top one, which each call pins to one of the
  three alignment shapes the decode takes; a symbolic top bit was
  measured at 7 GB of CNF.

#### rsa_mont_host

- **Harnesses:** `rsa_mont_host` (fast), `rsa_mont_host_webpki` (slow), `rsa_mont_host_blocks` (fast), `rsa_mont_host_blocks_webpki` (slow), `rsa_mont_division_sums` (fast)
- **Build:** `rsa_mont.c`'s host arm, `rsa_vp1` as a host object
  compiles it, under `-DCH_CPU_RUNTIME` (decisions 103 and 208).
- **Proves:** `rsa_vp1` whole, over any odd modulus bytes and any
  signature bytes at the largest length, reads and writes inside its
  arrays and divides by no zero. A modulus whose top bit is set takes
  `public_by_division`: `rsa_mont64_modulus_load`, the base's words and
  its one subtraction, and the k steps of the division that multiplies
  the base by R, each with its quotient estimate, its subtraction and
  the passes that add the modulus back. Any other modulus takes
  `rsa_mont64_modulus_init` under the bit length its bytes give. The
  products are the contract `rsa_mont64_mul128` proves.
  `rsa_mont64_modulus_init`, `rsa_mont64_public`,
  `rsa_mont64_mont_square` and `rsa_mont64_mont_mul` are contracts that
  assert what the real entries need, which the
  [rsa_mont64](#rsa_mont64) harnesses discharge. The `_webpki` line is
  the same harness at the `CH_TRUST_WEBPKI` bound.
  - `rsa_mont_host_blocks` and its `_webpki` line: the same harness
    with `RSA_MONT64_BLOCKS` set to 1, as a clang build for arm64 sets
    it. At the largest length each step runs in blocks of four words,
    `times_word_mod_blocks`, over the words of R - m, and adds the
    modulus back with `add_modulus_blocks`. The block itself,
    `rsa_mont64_block_add`, is a contract there: it writes any four
    words and returns any word.
  - `rsa_mont_division_sums`, with `--unsigned-overflow-check` on: no
    sum wraps in `rsa_mont64_block_add` over any four words, any
    multiplier, any four words it multiplies and any carry word, nor in
    `add_modulus_blocks` at 8 words, whose carry out is 0 or 1.
- **Bound:** 384 bytes and 48 words, and 512 bytes and 64 words under
  `CH_TRUST_WEBPKI`; any odd modulus bytes.
- **Lean:** `spec/lean/Spec/RsaDivision.lean` models the division from
  the C. `quotient_le_estimate` and `estimate_le_quotient_add_two`
  prove Knuth's Theorem B for the estimate. `timesWord_eq` proves that
  a step writes rem 2^64 mod m, `timesWordBlocks_eq` that the step in
  blocks writes the same value, and `timesR_eq` that k steps write the
  base times R mod m. `publicOp_eq` proves that the division, sixteen
  Montgomery squares and a Montgomery product by the base write
  sig^65537 mod m, over `RsaMont64Adx.montMul`. The model holds a
  step's difference as an integer, where the C holds it in two's
  complement over k + 1 words. `bin/diff_rsa_division`, in `make diff`,
  holds both steps and `rsa_vp1` to the model.
- **Not proved:** by CBMC, that the words the division writes are the
  base times R mod n; the Lean module and the tests of
  [The host object's RSA arithmetic](#the-host-objects-rsa-arithmetic)
  hold that.
  The host lines run without `--unsigned-overflow-check`, because a step
  wraps the word above the modulus's words to zero on purpose when it
  adds the modulus back. No line drives `rsa_vp1_cpu`, the dispatch to
  `rsa_ifma.c`; see
  [The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation).
  `power_of_two_mod`, which computes the power of two that call takes,
  has lines of its own under [rsa_ifma](#rsa_ifma), and
  `base_times_power_of_two_mod`, which computes the power `rsa_avx2.c`
  takes, under [rsa_avx2](#rsa_avx2).

#### rsa_mont64

- **Harnesses:** `rsa_mont64_mul128` (fast), `rsa_mont64_step` (fast), `rsa_mont64_step_sum` (fast), `rsa_mont64_sums` (fast), `rsa_mont64_ops` (fast), `rsa_mont64_ops_webpki` (fast), `rsa_mont64_mul` (fast), `rsa_mont64_mul_webpki` (fast), `rsa_mont64_init` (fast), `rsa_mont64_init_webpki` (fast), `rsa_mont64_public` (fast), `rsa_mont64_public_webpki` (slow), `rsa_mont64_bytes` (fast)
- **Build:** a host object's Montgomery arithmetic on 64-bit words
  (`rsa_mont64.c`, INV-41), under `-DCH_CPU_RUNTIME`.
  `rsa_mont64_mul128`, `rsa_mont64_step_sum`, `rsa_mont64_sums` and the
  two `rsa_mont64_ops` lines add `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_mont64_mul128`: on the real 64x64->128 multiply, the product of
    any two words is at or below (2^64 - 1)^2. Every other line but the
    two `rsa_mont64_ops` ones replaces the multiply with that bound as a
    contract (`proof/rsa_mont64_stubs.h`).
  - `rsa_mont64_step` and `rsa_mont64_step_sum`: `rsa_mont64.h`'s
    `rsa_mont64_mul_add_add`, the step of the multiplication's and the
    square's inner loops, returns the two words of x * y + a + b for
    every x, y, a and b, and for every product the multiply's contract
    admits, which it records as it returns it. The first runs the
    compare form clang reads, whose two adds wrap on purpose (decision
    117), without the wrap check, and the second the sum form gcc reads,
    with it. Every line over `proof/rsa_mont64_stubs.h` replaces the step
    with that 128-bit sum, which wraps nothing.
  - `rsa_mont64_sums`: `rsa_mont64_mont_mul` at four words, over any
    operands, any modulus and any `m0inv`, in the four aliasing shapes
    its callers use, wraps no unsigned value: no sum of a product, a
    word and a carry, no top step and no word of the last subtraction.
    Nor does `rsa_mont64_mont_square`, in its two shapes, whose running
    sum's top word stays at most 3 under any products the contract gives
    (decision 106), nor `rsa_mont64_mul_add`, the plain product and sum,
    at four words.
    Four words run every statement of the function in every position it
    takes, and each sum reads only values that are unconstrained there,
    so the word count is no part of the argument.
  - `rsa_mont64_ops`: the byte marshalling over any length from 1 byte
    to the bound, the comparison, the masked subtraction, the reduction
    by one subtraction in both of its aliasing shapes, the doubling and
    the power of two the modulus setup starts from stay inside their
    arrays and wrap nothing, at the largest word count. `mask_of_bit` is
    all ones or all zeros, and `at_or_above` answers one bit. So do
    `rsa_mont64_add` and `rsa_mont64_sub`, with the output apart from
    both operands, on the first and on the second, `rsa_mont64_add` with
    the output and both operands one array, the doubling of
    [rsa_ifma_sign](#rsa_ifma_sign)'s `state_setup`, and
    `rsa_mont64_reduce_once`.
  - `rsa_mont64_bytes`: `rsa_mont64_from_bytes` and
    `rsa_mont64_to_bytes`, which move a word at a time (decision 209),
    write what a loop of one byte at a time writes, for every length
    from 0 to 24 bytes and every byte, in three words: byte i from the
    end is in word i / 8, moved up 8 (i mod 8) bits, the words past the
    number are zero, and the second call gives the bytes back.
  - `rsa_mont64_mul`: the multiplication reads and writes inside its
    arrays at the largest word count, in the four aliasing shapes, the
    square in its two, and `rsa_mont64_mul_add` at half that count, a
    prime's, into twice as many words.
  - `rsa_mont64_init`: `rsa_mont64_modulus_init` whole, over any modulus
    bytes at the largest length with the top bit's bit length: the
    marshalling, `neg_inverse`, its 2k + 1 doublings and its five
    squares.
  - `rsa_mont64_public`: `rsa_mont64_public` whole, over any base bytes
    and any modulus words at the largest length, its two
    multiplications, its sixteen squares and two wipes among them. The base is unconstrained,
    so a base at or above the modulus is covered.

  The `_webpki` lines are the same harnesses at the `CH_TRUST_WEBPKI`
  bound.
- **Bound:** 384 bytes and 48 words, and 512 bytes and 64 words under
  `CH_TRUST_WEBPKI`; full-range words; four words for `rsa_mont64_sums`.
- **Not driven:** the multiplication at the build's word count with the
  wrap check on, which returned no verdict in five minutes at 8.5 GB;
  and a modulus setup for a bit length below the top bit, which runs up
  to 64 more doublings a word. Each of those is `double_mod`, which
  `rsa_mont64_ops` proves for any words, and `bin/rsa_equiv_test` runs
  moduli of bit lengths from 1 up.
- **Not proved:** any value. That a product is the Montgomery product
  and below the modulus, that the setup writes R^2 mod m and the inverse
  of the low word, and that the public operation writes the 65537th
  power rest on [tests](#the-host-objects-rsa-arithmetic). The file's
  timing claim is `make lint-wide-multiply`'s, which counts the
  conditional branches it compiles to.

#### rsa_mont64_exp

- **Harnesses:** `rsa_mont64_exp` (fast), `rsa_mont64_exp_schedule` (fast)
- **Build:** a host object with `CH_DNSSEC`
  ([issue 189](https://github.com/c4milo/chapulin/issues/189)).
- **Proves:** `rsa_mont64_public_exp` (`rsa_mont64_exp.c`), over any
  modulus word count, any length its contract admits and any odd
  exponent of 3 to 64 bits, reads and writes inside its arrays and hands
  each Montgomery call k words. `rsa_mont64_exp_schedule` proves the
  exponent's schedule: one squaring for each bit below the top bit, and
  one product for each set bit.
- **Bound:** 384 bytes and 48 words. The schedule holds for exponents
  below 2^32, at one word: over every 64-bit exponent the count gave no
  verdict in 20 minutes.
- **Lean:** `spec/lean/Spec/RsaExp.lean`'s `publicExp_eq` proves the
  schedule computes x^e for every odd e of at least 3, over `ZMod m` with
  a Montgomery product a·b·R⁻¹: the loop holds x^(e >>> i)·R after the
  bits above i, and the last product by x leaves the domain.
  `bin/diff_rsa_exp`, in `make diff`, holds the C to that model in 4,801
  comparisons: 25 modulus lengths from 1 to 512 bytes, four kinds of
  modulus, the bases 0, 1, m - 1 and a random one, and twelve exponents
  each, from 3 to 2^64 - 1.
- **Not proved:** that the C is that model on every input, and any value
  of the words.
  `rsa_mont64.c`'s calls are contract stubs, which the
  [rsa_mont64](#rsa_mont64) harnesses prove.
  `bin/rsa_exp_test` holds the bytes against Python's `pow` at moduli
  from 64 to 512 bytes and exponents from 3 to 2^64 - 1, and against
  `rsa_mont64_public` at 65537.

#### rsa_pkcs1_exponent

- **Harnesses:** `rsa_pkcs1_exponent` (fast), `rsa_pkcs1_exponent_2048` (fast)
- **Build:** a host object with `CH_DNSSEC`
  ([issue 189](https://github.com/c4milo/chapulin/issues/189)).
- **Proves:** `rsa_pkcs1_verify_exponent` (`rsa_pkcs1.c`), the DNSSEC
  RSA check, is memory safe and free of UB over any modulus length up to
  the bound, any exponent, digest length, signature length and bytes. It
  answers 1 only past every check `rsa_pkcs1.h` states: a 32-byte or
  64-byte digest, a modulus of at least `CH_DNSSEC_RSA_MODULUS_MIN` bytes
  that holds the encoding, begins with a nonzero byte and is odd, an odd
  exponent of at least 3, and a signature of the modulus's length below
  it. It runs one public operation on the signature, under any cpu value
  ([issue 237](https://github.com/c4milo/chapulin/issues/237),
  `docs/decisions.md` 327). For the exponent 65537 and a modulus of 256
  bytes or more in steps of 8, that is `rsa_vp1_cpu` with the caller's
  value. For every other input it is `rsa_mont64_public_exp` with the
  key's exponent.
- **Bound:** a modulus of up to 129 bytes, with `CH_RSA_MODULUS_MAX` set
  to 136. At 384 bytes with the length free, kissat ran out of memory.
  [rsa_pkcs1](#rsa_pkcs1) runs the encoder and the compare at 384. No
  length up to 129 bytes reaches `rsa_vp1_cpu`, so
  `rsa_pkcs1_exponent_2048` runs the same harness at 256 and 257 bytes
  alone, with `CH_RSA_MODULUS_MAX` set to 264.
- **Not proved:** the power. The two `rsa_mont64` calls and `rsa_vp1_cpu`
  are contract stubs. [rsa_mont64](#rsa_mont64) and
  [rsa_mont64_exp](#rsa_mont64_exp) prove the first two.
  [rsa_mont_host](#rsa_mont_host) proves `rsa_vp1`, which `rsa_vp1_cpu`
  runs where no kernel takes the modulus. No length between 258 bytes and
  the build's bound runs here. `bin/dnssec_test` and `bin/jws_test` run
  the check against OpenSSL's signatures.

#### dnssec

- **Harness:** `dnssec` (fast)
- **Build:** a host object with `CH_DNSSEC`.
- **Proves:** `ch_dnssec_verify` (`dnssec.c`) is memory safe and free of UB
  over any cpu value, any algorithm byte and any key field, digest and
  signature up to the bound. Also:
  - a cpu value that `cpu_value_ok` refuses gives `CH_EINVAL`, and runs
    no verifier. The RSA and P-256 verifiers each get the caller's cpu
    value (decision 330);
  - it answers `CH_OK`, `CH_EAUTH` or `CH_EINVAL`, and `CH_OK` only for
    algorithms 8, 10, 13, 14 and 15 with their hash's digest length;
  - it reads RFC 3110 section 2's key field in both length forms: the
    exponent it hands on is the bytes the length names, and the modulus
    is the rest of the field;
  - the RSA check sees only an odd exponent of at least 3 and a modulus
    of 64 to `CH_RSA_MODULUS_MAX` bytes that is odd and begins with a
    nonzero byte, the P-256 check sees only a 64-byte key and
    signature, the P-384 check only a 96-byte key and signature and a
    48-byte digest, and the Ed25519 check only a 32-byte key, a 64-byte
    hash and a 64-byte signature.
- **Bound:** a key field of up to 96 bytes, a digest of up to 64 and a
  signature of up to 96.
- **Not proved:** the verifiers, which are contract stubs here; the
  harnesses above and the `p256` harnesses prove them, and
  `bin/dnssec_test` runs the whole check against OpenSSL's keys and
  signatures, under the portable value and under the host's hash bits.

#### dnssec_hash

- **Harness:** `dnssec_hash` (fast)
- **Build:** a host object with `CH_DNSSEC`.
- **Proves:** `ch_dnssec_hash_init`, `ch_dnssec_digest_init`,
  `ch_dnssec_hash_update` and `ch_dnssec_hash_final` (`dnssec.c`) are
  memory safe and free of UB over any cpu value, any algorithm byte or
  digest type, any earlier contents of the caller's storage, and any
  key, signature and input up to the bound. Also:
  - `ch_dnssec_hash_init` answers `CH_OK` exactly for a cpu value that
    `cpu_value_ok` takes with algorithm 8, 10, 13 or 14, or with
    algorithm 15, a 32-byte key and a 64-byte signature.
    `ch_dnssec_digest_init` answers `CH_OK` exactly for such a value
    with digest type 1, 2 or 4. Each answers `CH_EINVAL` for anything
    else;
  - a refused init runs no update and no final, and leaves a state whose
    cpu value the assertion of the update and of the final refuses;
  - a hash runs each update and its final on the path that the cpu value
    of its init names, algorithm 15's two updates at init among them,
    and calls no function of another hash. SHA-1 has one path (decision
    330);
  - the final writes the digest of the hash, returns its length, and
    leaves the caller's whole state zero.
- **Bound:** a key of up to 33 bytes, a signature of up to 65 and an
  input of up to 4.
- **Not proved:** the hashes, which are contract stubs here. The `sha1`,
  `sha256` and `sha512` harnesses prove the portable calls,
  `bin/sha2_equiv_test` holds the copies on the instructions to them,
  and `bin/dnssec_test` holds each hash to FIPS 180-4's examples under
  the portable value and under the host's hash bits.

#### jws

- **Harness:** `jws` (fast)
- **Build:** a host object with `CH_JWS`.
- **Proves:** `ch_jws_verify` (`jws.c`) is memory safe and free of UB
  over any cpu value, any algorithm byte and any key, signing input and
  signature up to the bound. Also:
  - a cpu value that `cpu_value_ok` refuses gives `CH_EINVAL`, and runs
    no verifier and no hash;
  - the RSA and P-256 verifiers each get the caller's cpu value. A
    value without the SHA-256 bit runs the portable SHA-256, and the
    bit runs each SHA-256 call on the instructions. The bit that
    `sha512.h` reads does the same for each call of EdDSA's SHA-512
    (decisions 327 and 330);
  - it answers `CH_OK`, `CH_EAUTH` or `CH_EINVAL`. It answers `CH_OK`
    only for `CH_JWS_RS256`, `CH_JWS_ES256` and `CH_JWS_EDDSA`, and only
    when the one verifier it called accepted;
  - it calls one verifier at most, the algorithm's own, so a key of one
    algorithm never runs under another;
  - it reads RFC 3110 section 2's key form in both length forms, as
    `dnssec.c` does, through the same reader (`rsa_key_field.h`);
  - the RSA check sees only an odd exponent of at least 3, a 32-byte
    digest, and a modulus of 256 to 512 bytes that is odd and begins
    with a nonzero byte;
  - the P-256 check sees only a 64-byte key and signature, and the
    Ed25519 check only a 32-byte key and a 64-byte signature;
  - under a cpu value the call takes, a key of the wrong length gives
    `CH_EINVAL`, and under a key of the right length a signature of the
    wrong length gives `CH_EAUTH`.
- **Bound:** a key of up to 267 bytes, which holds the shortest modulus
  the RSA check takes, a signing input of up to 8 bytes and a signature
  of up to 66.
- **Not proved:** the verifiers and the two hashes, which are contract
  stubs here; their own harnesses prove them, and `bin/jws_test` runs
  the whole check against tokens OpenSSL signed.

#### jws_sign

- **Harness:** `jws_sign` (fast)
- **Build:** a host object with `CH_JWS` and a server role.
- **Proves:** `ch_jws_sign` (`jws_sign.c`) is memory safe and free of UB
  over any cpu value, algorithm byte, key length, buffer and input up to
  the bound. Also:
  - it answers `CH_OK`, `CH_ECAP` or `CH_EINVAL`, and a cpu value the
    object refuses runs no signer;
  - it runs one signer at most, the algorithm's own, with a key of that
    algorithm's length and with noise where the algorithm reads it;
  - EdDSA runs only under `CH_CPU_CONSTANT_TIME_MULTIPLY`;
  - each signer gets the caller's cpu value. A value without the SHA-256
    bit hashes the input of RS256 and ES256 with the portable SHA-256,
    and the bit runs each of those calls on the instructions (decision
    330);
  - `CH_OK` comes only after a signer accepted, with a signature that
    fits the buffer, and a refusal reports no length and writes no byte
    past the buffer.
- **Bound:** an RSA modulus of up to 72 bytes, a buffer of up to 80 and an
  input of up to 4. The dispatcher reads lengths and no byte of a key, so
  a longer modulus takes the same path. At 512 bytes cbmc gave no verdict
  in 7 minutes.
- **Not proved:** the signatures, which contract stubs answer here.
  `bin/jws_sign_test` holds RS256 to RFC 7515 A.2's signature and EdDSA
  to RFC 8032's five, and verifies each ES256 signature. It runs each
  signer alone and beside the host's hash bits, so EdDSA's three SHA-512
  hashes run on `sha512.c` and on `sha512_hw.c`. `bin/hash_runtime_test`
  counts the calls that `ed25519_sign` makes into each path under 257
  cpu values.
  `bin/wycheproof_jws_sign_test` holds RS256 to 31 of Wycheproof's
  signatures at 2048, 3072 and 4096 bits.

#### x25519_wide_ed25519_sign

- **Harness:** `x25519_wide_ed25519_sign` (fast)
- **Build:** a host object with `CH_JWS`.
- **Proves:** of Ed25519 signing's arithmetic modulo L in
  `x25519_wide_ed25519_sign.h`, which runs on secret scalars, that each
  function is UB-free and gives its value from any input in its domain:
  `scalar_settle` subtracts L exactly when its input below 2 L is at or
  above L, `scalar_add` gives the sum of two values below L modulo L, and
  `scalar_double` gives 2 o + bit modulo L. One step of `scalar_muladd`'s
  loop keeps the sum below L, so by induction its 256 steps end below L.
- **Bound:** every value below L, one step at a time.
- **Lean:** `spec/lean/Spec/Ed25519Sign.lean` models `scalar_settle()`,
  `scalar_double()`, `scalar_add()`, `scalar_reduce()` and
  `scalar_muladd()` from the C, with the four words of a scalar as one
  number. `reduce_eq` proves that `scalar_reduce()` writes h mod L for
  every 512-bit h. `mulAdd_eq` proves that `scalar_muladd()` writes
  (r + k a) mod L, RFC 8032 section 5.1.6's S, for r and k below L and
  every 256-bit a. `bin/diff_ed25519`, in `make diff`, holds the C to
  both models in 432 comparisons: `scalar_reduce()` on the hashes 0,
  2^512 - 1, L - 1, L, L + 1 and 200 random ones, and `scalar_muladd()`
  on each r and k of 0, 1 and L - 1 with each a of 0, 1 and 2^256 - 1,
  and on 200 random rows.
- **Not proved:** that the C is the model on every input, which
  `bin/diff_ed25519` samples. `bin/jws_sign_test` holds the whole
  signature to RFC 8032 section 7.1's five, byte for byte. No branch on
  a secret is proved here: the model's `if` states the value a masked
  select writes, and the taint lane runs the signer (INV-60).

#### base64_codec

- **Harness:** `base64_codec` (fast)
- **Build:** a host object with `CH_JWS` and `CH_SCRAM`.
- **Proves:** `base64url_encode` and `base64url_decode`
  (`base64_codec.c`), which `ch_base64url_encode` and
  `ch_base64url_decode` forward to, are memory safe and free of UB. It
  proves the same of `base64_encode` and `base64_decode`, scram.h's
  padded base64, whose loops are the same code: each is the other's
  inverse, accepted text is canonical with its `=`, a text whose length
  is no multiple of 4 is refused, and `padded_text_fits` is the compare
  `text_cap >= CH_BASE64_LEN(in_len)` at every length. For base64url
  also:
  - the encoder answers `CH_OK` exactly when the buffer holds
    `CH_BASE64URL_LEN(in_len)` characters, and a refused call writes
    nothing;
  - the text it writes decodes to the same bytes;
  - the decoder refuses a text whose length has the remainder 1 by 4,
    and answers `CH_ECAP` exactly when the buffer is below the decoded
    length, with nothing written;
  - text it accepts is canonical: the encoder writes the same
    characters from the decoded bytes, so no two texts decode to one
    value;
  - after `CH_EINVAL` the buffer holds zeros where the bytes would be;
  - `text_fits`, the encoder's test of the buffer with no division, is
    the compare `text_cap >= CH_BASE64URL_LEN(in_len)` for every
    `in_len` of up to `CH_BASE64URL_IN_LEN_MAX` and every `text_cap`,
    and the encoder refuses a longer `in_len` before it reads a byte.
- **Bound:** 0 to 7 bytes and 0 to 10 characters, which cover a last
  group of each length. No loop step reads the count of groups before
  it.
- **Not proved:** that no branch reads a byte or a character. The
  `base64` harness proves the four character functions against RFC
  4648's two tables, and `lint-wide-multiply` holds `base64.c`'s count
  of conditional branches at zero.

#### scram

- **Harness:** `scram` (fast)
- **Build:** a host object with `CH_SCRAM`.
- **Proves:** `scram.c`'s calls are memory safe and free of UB, with a
  NULL pointer for each input of no bytes. Also:
  - `ch_ct_compare` answers `CH_OK` exactly when the bytes are equal,
    and `CH_EAUTH` otherwise;
  - `ch_pbkdf2_hmac_sha256` answers `CH_EINVAL` for a cpu value
    `cpu_value_ok` refuses, and then calls nothing. For every other
    value it passes the value, its arguments and its answer on unchanged
    (decision 330);
  - `ch_base64_encode` and `ch_base64_decode` pass their arguments and
    their answer on unchanged.
- **Bound:** a compare of up to 9 bytes, and any cpu value.
- **Not proved:** the values, which stubs answer here. The `pbkdf2`,
  `base64_codec` and `base64` proofs hold the code below the three
  calls, and `bin/scram_test` holds its values.
- **Measured:** 51 properties, 1 s, 0.02 GB peak, on 2026-12-14 (cbmc
  6.11.0, arm64 macOS, `/usr/bin/time -l`).

#### hash

- **Harness:** `hash` (fast)
- **Build:** a host object with `CH_HASH` (decisions 246 and 278).
- **Proves:** `hash.c`'s 28 calls are memory safe and free of UB over
  any CPU value, with a NULL pointer for each input of no bytes. Also:
  - each init and each call over a whole input answers `CH_EINVAL`
    exactly for a value `cpu_value_ok` refuses;
  - a stream runs each update, absorb, squeeze and final on the path the
    value its init took names, and a final or `ch_shake_wipe` leaves the
    caller's whole state zero;
  - `ch_hmac`, `ch_hkdf_extract` and `ch_hkdf_expand` answer `CH_OK`
    exactly when the value, the algorithm and each length are ones
    `hash.h` takes, run the path of the hash they name, and hand
    `hkdf.c` only arguments its `CH_ASSERT`s take.
- **Bound:** inputs of up to 4 bytes, outputs of up to 65, and an output
  or an info past every bound `hash.h` sets.
- **Not proved:** the digests, which stubs answer here. `bin/hash_test`
  holds them to RFC 6234's, RFC 4231's and RFC 5869's vectors and to
  hashlib's SHA-512/256, SHA-3 and SHAKE, and `bin/hash_dispatch_test`
  counts which path each call takes.
- **Measured:** 342 properties, 12 s, 0.38 GB peak, on 2026-12-04 (cbmc
  6.11.0 on its own solver, x86-64 Linux, the peak resident size of
  `proof/run.sh`'s children). The 305 properties of 2026-11-25 took
  12 s and 0.28 GB under kissat 4.0.4.

#### xchacha20

- **Harness:** `xchacha20` (fast)
- **Build:** a host object with `CH_XCHACHA20` (decision 362).
- **Proves:** `xchacha20.c`'s four calls are memory safe and free of UB
  over any CPU value, with a NULL pointer for each input of no bytes.
  Also:
  - both answer `CH_EINVAL` exactly for a value `cpu_value_ok` refuses or
    a length above `CH_XCHACHA20_LEN_MAX`, and then run nothing;
  - the AEAD runs under the caller's CPU value, the subkey
    draft-irtf-cfrg-xchacha-03 section 2.2 defines, for any state after
    ChaCha20's rounds, and section 2.3's nonce;
  - under a short nonce the AEAD runs under the caller's key and nonce, and
    no block runs;
  - an open answers `CH_EAUTH` exactly when the AEAD refuses the tag, and
    leaves zeros in the plaintext.
- **Bound:** a message and an aad of up to 4 bytes, and every length the
  calls refuse.
- **Not proved:** the rounds and the AEAD, which stubs answer here. The
  `chacha20` and `aead` harnesses prove them, and `bin/xchacha20_test` and
  the Wycheproof XChaCha20-Poly1305 test hold the whole to vectors.
- **Measured:** 504 properties, 2 s, 0.09 GB peak, on 2026-12-26 (cbmc
  6.11.0, kissat 4.0.4, x86-64 Linux).

#### xwing

- **Harness:** `xwing` (fast)
- **Build:** a host object with `CH_XWING` (decision 370).
- **Proves:** `xwing.c`'s three calls are memory safe and free of UB over
  any CPU value, key, ciphertext and random bytes. Also:
  - each answers `CH_EINVAL` for a value `cpu_value_ok` refuses, and then
    runs nothing;
  - ML-KEM and X25519 get the parts of the 96 expanded bytes and of the
    64 random bytes that draft-connolly-cfrg-xwing-kem-10 sections 5.2
    and 5.4 name;
  - SHA3-256 gets the two secrets, X25519's ciphertext and public key and
    the label, in the order of section 5.3;
  - an encapsulation key or a ciphertext that a part refuses is
    `CH_EINVAL`, and leaves zeros in each output.
- **Bound:** none, every buffer has one length.
- **Not proved:** the hashes, ML-KEM and X25519, which stubs answer here.
  Their own harnesses prove them, and `bin/xwing_test` and
  `bin/diff_stored_data` hold the whole to vectors and to the spec.
- **Measured:** 416 properties, 121 s, 1.93 GB peak, on 2026-12-31 (cbmc
  6.11.0, kissat 4.0.4, arm64 macOS, beside other work).

#### aes256_gcm

- **Harness:** `aes256_gcm` (fast)
- **Build:** a host object with `CH_AES256_GCM` (decision 371).
- **Proves:** `aes256_gcm.c`'s two calls are memory safe and free of UB
  over any CPU value, with a NULL pointer for each input of no bytes.
  Also:
  - both answer `CH_EINVAL` exactly for a value `cpu_value_ok` refuses,
    one without `CH_CPU_CONSTANT_TIME_AES` or a length above
    `CH_AES256_GCM_LEN_MAX`, and then run nothing;
  - the counter blocks are inc32 of any first block, its wrap included;
  - an open answers `CH_EAUTH` exactly when the tag differs, and leaves
    zeros in the plaintext.
- **Bound:** a message of up to 33 bytes, an aad of up to 3, and every
  length the calls refuse.
- **Not proved:** the AES block and GHASH, which stubs answer here.
  `bin/aes256_gcm_test` and `bin/diff_stored_data` hold the whole to
  vectors and to the spec.
- **Measured:** 506 properties, 72 s, 0.65 GB peak, on 2026-12-31 (cbmc
  6.11.0, kissat 4.0.4, arm64 macOS, beside other work).

#### p256_key_pem

- **Harness:** `p256_key_pem` (fast)
- **Build:** a host object with `CH_CERTIFICATE_REQUEST` (decision 363).
- **Proves:** `p256_key_pem.c`'s two calls are memory safe and free of UB
  over any CPU value, random bytes and scalar. Also:
  - `ch_p256_key_generate` tries the candidates in order under the
    caller's CPU value, stops at the first in range, and leaves zeros when
    none is;
  - `ch_p256_key_to_pem` fills the whole file: the BEGIN line, lines of 64
    base64 characters with a line feed after each, and the END line. It
    leaves zeros when it refuses.
- **Not proved:** the arithmetic, which a stub answers here with either
  verdict, and that the characters spell the key. The `p256_ecdh` harness
  proves the first, and `bin/certificate_request_test` holds the file to
  OpenSSL's bytes.
- **Measured:** 665 properties, 17 s, on 2026-12-25 (cbmc 6.11.0, kissat
  4.0.4, x86-64 Linux).

#### certificate_request

- **Harness:** `certificate_request` (fast)
- **Build:** a host object with `CH_CERTIFICATE_REQUEST` (decision 363).
- **Proves:** `ch_certificate_request_write` is memory safe and free of UB
  over any CPU value, key, noise and buffer, with a NULL name and a NULL
  array of names. Also:
  - it takes a name exactly when the header's rule does, which the harness
    states a second way;
  - it answers `CH_EINVAL` exactly for the inputs the header names and for
    a signer that gives no signature, and `CH_ECAP` never for a buffer of `CH_CERTIFICATE_REQUEST_LEN_MAX`;
  - it signs once at most, under the caller's CPU value, and never with a
    noise of zeros;
  - `CH_CERTIFICATE_REQUEST_LEN_MAX` holds the request of 1 to 100 names of
    any lengths up to 253 bytes, and each length field fits two bytes.
- **Bound:** up to two names of up to 5 bytes. The last claim has no such
  bound.
- **Not proved:** the bytes, because the writer's calls are stubs that
  move the length alone, and a label of more than 63 bytes.
  `bin/certificate_request_test` holds both. The signer and the key pair
  are stubs too, and the `p256_sign` and `p256_ecdh` harnesses prove them.
- **Measured:** 724 properties, 25 s, on 2026-12-26 (cbmc 6.11.0, kissat
  4.0.4, x86-64 Linux).

#### certificate_sign

- **Harness:** `certificate_sign` (fast)
- **Build:** a host object with `CH_CERTIFICATE_REQUEST` (decision 364).
- **Proves:** `ch_certificate_sign` is memory safe and free of UB over any
  CPU value, key, noise, serial, dates, purpose and `der_cap`, each pointer
  NULL or not, but `der` and `der_len`. Also:
  - it reads the authority's certificate only for an order whose own rules
    hold, and signs once at most, only when both readers took theirs and
    the certificate ends no later than its authority;
  - it answers one of its three codes, `CH_ECAP` never for a `der_cap` of
    `CH_CERTIFICATE_LEN_MAX`, and `*der_len` is 0 on each refusal;
  - `CH_CERTIFICATE_LEN_MAX` holds the certificate for a name of any length
    up to 253 bytes under an authority of any length up to
    `CH_CERTIFICATE_AUTHORITY_LEN_MAX`, and each length field fits two
    bytes.
- **Bound:** a name of up to 5 bytes, an issuer of up to 6 and a key
  identifier of up to 4. The last claim has no such bound.
- **Not proved:** the bytes, because the writer's calls are stubs that
  move the length alone. `bin/certificate_sign_test` holds them to
  OpenSSL's. The two readers, the dates, the signer and the key pair are
  stubs too.
- **Measured:** 952 properties, 33 s, on 2026-12-28 (cbmc 6.11.0, kissat
  4.0.4, x86-64 Linux).

#### ca_certificate_sign

- **Harness:** `ca_certificate_sign` (fast)
- **Build:** a host object with `CH_CERTIFICATE_REQUEST` (decision 369).
- **Proves:** `ch_ca_certificate_sign` is memory safe and free of UB over
  any CPU value, key, noise, serial, dates and `der_cap`, each pointer NULL
  or not, but `der` and `der_len`. Also:
  - with no request and no authority it reads neither, and only the signer
    can refuse an order whose own rules hold;
  - with both it reads the authority's certificate once for each purpose,
    and signs only when each reader took its part, the pathLenConstraint is
    not 0 and the certificate ends no later than its authority;
  - with one of the two alone it signs nothing;
  - it signs once at most and answers one of its three codes, `CH_ECAP`
    never for a `der_cap` of `CH_CA_CERTIFICATE_LEN_MAX`, and `*der_len` is
    0 on each refusal;
  - `CH_CA_CERTIFICATE_LEN_MAX` holds the certificate for a name of any
    length up to `CH_CA_NAME_LEN_MAX`, a root's and an intermediate's under
    an authority of any length up to `CH_CERTIFICATE_AUTHORITY_LEN_MAX`.
- **Bound:** a name of up to 5 bytes, an issuer of up to 18 and a key
  identifier of up to 4. The last claim has no such bound.
- **Not proved:** the bytes, and that two equal names are refused, because
  the writer's calls are stubs that move the length alone.
  `bin/ca_certificate_sign_test` holds both. The stubs are those of
  `certificate_sign`.
- **Measured:** 955 properties, 18 s, on 2026-12-28 (cbmc 6.11.0, kissat
  4.0.4, x86-64 Linux).

#### certificate_sign_read

- **Harness:** `certificate_sign_read` (fast)
- **Build:** a host object with `CH_CERTIFICATE_REQUEST` (decision 364).
- **Proves:** the two readers of `certificate_sign_read.c` are memory safe
  and free of UB over any bytes of a request. Also:
  - `certificate_read_request` gives a point only when the verifier took a
    signature under that point, the point starts with 0x04 and lies in the
    request, and the hashed bytes start behind the outer header and hold
    the point;
  - `certificate_read_authority` takes a certificate only when the walk's
    parser took it as an issuer of certificates for the caller's purpose
    and `webpki_values_ok` holds, with the caller's P-256 key, a subject and a
    subjectKeyIdentifier that are not empty, and gives its end and its
    pathLenConstraint.
- **Bound:** a request of up to 264 bytes, whose outer header takes each of
  its three lengths, and two extensions.
- **Not proved:** the parser of the authority's certificate and the
  readers of its fields, which are stubs here. The `webpki_cert` and
  `x509_fields` harnesses prove them. SHA-256 and the verifier are stubs
  too.
- **Measured:** 1,152 properties, 19 s, on 2026-12-28 (cbmc 6.11.0, kissat
  4.0.4, x86-64 Linux).

#### webpki_write_time

- **Harness:** `webpki_write_time` (fast)
- **Build:** `CH_CERTIFICATE_REQUEST` (decision 364).
- **Proves:** `webpki_time_len` and `webpki_write_time` are memory safe
  and free of UB over any packed value and any buffer. The second writes as
  many bytes as the first says: a UTCTime of 15 bytes before
  20500101000000, and a GeneralizedTime of 17 from there on. Each character
  is a digit and the last one is `Z`.
- **Not proved:** that the digits spell the date. `bin/certificate_sign_test`
  holds two certificates' dates to OpenSSL's.
- **Measured:** 1,144 properties, 2 s, on 2026-12-26 (cbmc 6.11.0, kissat
  4.0.4, x86-64 Linux).

#### pbkdf2

- **Harness:** `pbkdf2` (fast)
- **Build:** a host object with `CH_SCRAM`.
- **Proves:** `pbkdf2_hmac_sha256` (`pbkdf2.c`) is memory safe and free
  of UB. It answers `CH_EINVAL` exactly for an iteration count of 0, an
  output of 0 bytes or an output above `CH_PBKDF2_OUT_LEN_MAX`, at every
  value of the three, and then writes nothing. Otherwise it writes no
  byte past the output. A call that answers `CH_OK` runs each SHA-256
  update and final on the path its cpu value names, for any cpu value,
  and a refusal runs no hash (decision 330).
- **Bound:** a password of up to 66 bytes, which runs both arms of the
  key's start, a salt of up to 3, an output of up to 34, which is two
  blocks, and up to 3 iterations.
- **Measured:** 174 properties, 18 s, 0.24 GB peak, on 2026-12-14 (cbmc
  6.11.0, arm64 macOS, `/usr/bin/time -l`).
- **Not proved:** the key's value: SHA-256 is a contract stub here.
  `bin/scram_test` holds the value to RFC 7914's vectors, to RFC 7677's
  exchange and to the longest output, and `bin/wycheproof_scram_test`
  to Wycheproof's 60 cases.

#### x509_fields

- **Harness:** `x509_fields` (fast)
- **Build:** `CH_X509_FIELDS`, which an `X509_FIELDS=on` object defines
  (decision 259).
- **Proves:** six of the seven calls of `x509_fields.c` are memory safe
  and free of UB over any bytes, with `x509_der.c`, `buf.c` and `ct.c`
  real, and keep what `x509_fields.h` states. The harness calls them
  through `x509_fields_calls.c`, as [x509_character](#x509_character),
  [x509_values](#x509_values) and [x509_keys](#x509_keys) do, so the
  wrappers there are proved with the bodies
  ([x509_integer](#x509_integer) is the seventh, and
  [x509_character](#x509_character) is `x509_fields_text.c`'s call).
  `proof/x509_fields_content_stub.c` stands for `x509_fields_content.c`
  here and in the three entries after this one: each content rule reads
  the bytes it is given and gives any answer its contract allows, which
  [x509_content](#x509_content) proves of the rules themselves:
  - `ch_x509_fields_read` answers `CH_OK` or `CH_EPROTO`. A refusal
    leaves the caller's fields as they were. On `CH_OK` every range lies
    inside the caller's bytes, the version is 1, 2 or 3, each Time is 13
    or 15 bytes that end in 'Z', the serial and the signature algorithm
    are 1 byte or more, extensions come with version 3 alone, and the
    outer SEQUENCE fills the bytes;
  - `ch_x509_sequence_open` answers `CH_OK` or `CH_EPROTO`, a refusal
    writes nothing, and the content ends where the TLV ends;
  - each of the four list readers answers 1, 0 or `CH_EPROTO`, and 0
    exactly for a list of no byte. On `CH_EPROTO` the list is as it was
    and the item is not written. On 1 the rest is the end of the list as
    it was and is two bytes shorter or more, and the item's ranges lie in
    the bytes the call took. `proof/x509_fields_lists_stub.c` holds the
    callers in [x509_extension_names](#x509_extension_names) to these
    rules;
  - `x509_fields_read_uncompared`, the read that `webpki_values.c` makes
    (docs/decisions.md 265), keeps the rules of `ch_x509_fields_read`.
    It does not compare the two signature algorithm fields, because the
    parse of a chain entry compares them and the parse of an anchor's
    certificate does not (docs/decisions.md 263). The harness calls
    either read on any path.
- **Bound:** certificates ≤ 80 B and lists ≤ 24 B. The least
  certificate the call accepts is 58 bytes. Version 3 with one extension
  is 74, and parameters of two bytes in both algorithm fields make 78. A
  real certificate is longer in its Names, its key, its extensions and
  its signature, which the call reads as whole TLVs by their lengths.
- **Not proved:** which bytes each field holds in a real certificate.
- **Tested instead:** `bin/x509_fields_test` compares each field of 10
  certificates that OpenSSL minted with what the Python package
  `cryptography` read: P-256, RSA with NULL parameters, RSASSA-PSS,
  Ed25519, a GeneralizedTime, an empty subject, a serial of 21 bytes, two
  authorityKeyIdentifiers that name an issuer and a serial, and a
  version 1 certificate. It cuts each one at every byte. Twelve of
  INV-85's mutants each fail it there.

#### x509_integer

- **Harness:** `x509_integer` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `ch_x509_integer_read` is memory safe and free of UB over
  any content and any buffer for it, with `x509_fields.c`, `x509_der.c`,
  `buf.c` and `ct.c` real and the content rules stubbed, and keeps what
  `x509_fields.h` states:
  - it answers `CH_OK`, `CH_EPROTO` or `CH_ECAP`: `CH_EPROTO` for
    content of no byte, and `CH_ECAP` only for a buffer shorter than the
    content;
  - a call that does not answer `CH_OK` writes no byte of the buffer, no
    length and no sign;
  - on `CH_OK` the absolute value is 1 byte to the content's length, it
    has no leading byte of 0 unless it is one byte, the sign is 0 or 1,
    and no byte of the buffer at or past the content's length is written;
  - for content of 8 bytes or fewer, the sign and the absolute value
    are those of the two's complement value the content holds, which
    the harness computes in one 64-bit word.
- **Bound:** content ≤ 24 B, more than the 21 of the longest serial
  number RFC 5280 admits. The value is proved for content ≤ 8 B. The
  call's two loops step once for each byte of content and read no bound
  but the content's length.
- **Not proved:** the value of content longer than 8 bytes, and the
  bound of 65,535 bytes.
- **Tested instead:** `bin/x509_fields_test` holds the call to C's own
  arithmetic on every content of one byte and of two, to cases of up to
  21 bytes whose negation carries through bytes of 0, and at 65,535
  bytes and one byte more. Seven of INV-85's mutants each fail it there.

#### x509_character

- **Harness:** `x509_character` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `ch_x509_character_next` is memory safe and free of UB
  over any tag and any bytes, with `x509_fields_text.c` and `buf.c`
  real, and keeps what `x509_fields.h` states:
  - it answers 1, 0 or `CH_EPROTO`: `CH_EPROTO` for every tag of no
    string type it reads, and 0 exactly for a string of such a type with
    no byte;
  - a call that does not answer 1 leaves the string and the caller's
    character as they were;
  - on 1 the rest is the end of the string as it was, the character is
    a code point of Unicode and no surrogate, and the call took the
    type's width of a string of a fixed width, whose bytes are the
    character's value;
  - the bytes it took of a UTF8String are the one encoding RFC 3629
    section 3 gives the character, which the harness writes itself. So
    the call takes no form longer than the shortest;
  - a second arm proves that it takes that encoding of every character,
    with nothing left.
- **Bound:** strings ≤ 6 B, two bytes more than the longest character.
  The call reads one character, and no loop of it reads a bound but the
  character's width.
- **Not proved:** a string of many characters, which is one call after
  another on what the call before left.
- **Tested instead:** `bin/x509_fields_test` runs the call over the
  UTF-8 of every character, over every string of three bytes against an
  encoder of its own, and over each type and each refusal. Seven of
  INV-85's mutants each fail it there.

#### x509_content

- **Harness:** `x509_content` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** the three calls of `x509_fields_content.c` are memory
  safe and free of UB over any tag and any content, with
  `x509_fields_content.c` real, and each answer is the one X.690's rule
  gives, in a form of the rule that the harness writes itself:
  - `x509_object_identifier_ok` takes one byte or more, whose last byte
    ends a subidentifier, where no subidentifier starts with 0x80
    (X.690 section 8.19.2);
  - `x509_bit_string_ok` takes a count of unused bits from 0 to 7, 0
    where no byte follows, and unused bits of 0 (X.690 sections 8.6.2
    and 11.2.1);
  - `x509_value_ok` takes every tag of another class than universal,
    holds a universal tag to the form X.690 gives its type, holds
    BOOLEAN, INTEGER, ENUMERATED, BIT STRING, NULL, OBJECT IDENTIFIER,
    RELATIVE-OID, UTCTime and GeneralizedTime to their rules, refuses tag
    number 0, and takes any content of the other types;
  - each call reads the content's bytes and no other byte: the content
    is an allocation of its length.

  The three string types whose characters take more than one byte are
  [x509_content_strings](#x509_content_strings)'s. This harness assumes
  no such tag, and its `ch_x509_character_next` asserts that no call
  reaches it.
- **Bound:** content ≤ 16 B, more than the 15 of the shortest
  GeneralizedTime, so each rule meets both sides of its edge. Each loop
  steps once for each byte and reads no bound but the length.
- **Not proved:** the rules over longer content, whose loops add steps
  of the same kind.
- **Tested instead:** `bin/x509_fields_test` holds each rule at its edges
  through `ch_x509_attribute_next`, an algorithm's parameters, the unique
  identifiers, `ch_x509_object_next` and a registeredID
  (`test/x509_fields_content.h`).

#### x509_content_strings

- **Harness:** `x509_content_strings` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `x509_value_ok` holds the three string types whose
  characters take more than one byte to their encodings, memory safe and
  free of UB, with `x509_fields_content.c`, `x509_fields_text.c` and
  `buf.c` real:
  - a UTF8String is a run of RFC 3629 section 4's UTF8-char, which the
    harness writes as byte ranges;
  - a BMPString is a run of 2-byte units and a UniversalString a run of
    4-byte units, each a code point of Unicode and no surrogate;
  - the call reads the content's bytes and no other byte: the content is
    the last bytes of an array, so a read past its length leaves the
    array.
- **Bound:** strings ≤ 8 B: two characters of the longest form of UTF-8,
  so each rule meets a character after another. The loop calls
  `ch_x509_character_next` once for each character, which
  [x509_character](#x509_character) proves over any bytes. An allocation
  of a length that cbmc does not know took 6.5 GB at 6 bytes, so the
  content sits in an array.
- **Not proved:** strings longer than 8 bytes.
- **Tested instead:** `bin/x509_fields_test` holds the three types at
  their refusals: a character cut short, a longer form than the shortest,
  a surrogate, and a value past 0x10ffff.

#### x509_values

- **Harness:** `x509_values` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** the three calls of `x509_fields_values.c` are memory safe
  and free of UB over any bytes, with `x509_fields_values.c`,
  `x509_der.c`, `buf.c` and `ct.c` real and the content rules stubbed,
  and keep what `x509_fields.h` states:
  - `ch_x509_object_next` answers 1, 0 or `CH_EPROTO`, 0 exactly for a
    list of no byte. A refusal leaves the list and the identifier as
    they were. On 1 the rest is the list's end and shorter, and the
    identifier is one byte or more of the bytes the call took;
  - `ch_x509_basic_constraints_read` answers `CH_OK` or `CH_EPROTO`,
    and a refusal writes nothing. On `CH_OK` cA is 0 or 1, and a
    pathLenConstraint lies in the value, is not negative and is in its
    shortest form;
  - `ch_x509_key_usage_read` answers `CH_OK` or `CH_EPROTO`, and a
    refusal writes nothing. On `CH_OK` the mask holds the nine named
    bits alone, and the value is the one DER encoding of the mask, which
    the harness writes itself;
  - a second arm proves that it reads every mask from that encoding.
- **Bound:** values ≤ 10 B. The longest KeyUsage is 5 B, and a list of
  10 B holds five identifiers.
- **Not proved:** a list of many identifiers, which is one call after
  another on what the call before left.
- **Tested instead:** `bin/x509_fields_test` runs the KeyUsage reader
  over every string of up to two bytes of bits against an encoder of its
  own, and each reader over each refusal. INV-85's 16
  `inv85-x509-fields-values-*` mutants each fail it there.

#### x509_keys

- **Harness:** `x509_keys` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `ch_x509_public_key_read` (`x509_fields.c`) and the
  readers of the two key identifiers (`x509_fields_values.c`) are memory
  safe and free of UB over any bytes, with `x509_fields.c`,
  `x509_fields_values.c`, `x509_der.c`, `buf.c` and `ct.c` real and the
  content rules stubbed, and keep what `x509_fields.h` states:
  - `ch_x509_public_key_read` answers `CH_OK` or `CH_EPROTO`, and a
    refusal writes nothing. On `CH_OK` the algorithm is one byte or more,
    and the algorithm, the parameters and the key lie in the range in
    that order, the key at its end;
  - `ch_x509_subject_key_identifier_read` answers `CH_OK` or
    `CH_EPROTO`, and a refusal writes nothing. On `CH_OK` the identifier
    is the value's last bytes, after a tag and a length;
  - `ch_x509_authority_key_identifier_read` answers `CH_OK` or
    `CH_EPROTO`, and a refusal writes nothing. On `CH_OK`
    `has_key_identifier` is 0 or 1, an absent keyIdentifier has no byte,
    the three fields lie in the value in the order of their tags, and a
    serial is in its shortest form, which the harness checks itself.
- **Bound:** values ≤ 12 B. The least SubjectPublicKeyInfo is 10 B, and
  an AuthorityKeyIdentifier of 12 B holds all three fields.
- **Not proved:** which bytes each part holds in a real certificate.
- **Tested instead:** `bin/x509_fields_test` compares each minted
  certificate's key and key identifiers with `cryptography`'s reading,
  which takes the key's parts from its own encodings of the key. It runs
  each reader over each refusal. INV-85's 10 `inv85-x509-fields-keys-*`
  mutants each fail it there.

#### x509_extension_check

- **Harnesses:** `x509_extension_readers` (fast), `x509_extension_table` (fast), `x509_extension_unknown` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `ch_x509_extension_value_check` and the rest of
  `x509_extension_check.c` (docs/decisions.md 264) are memory safe and
  free of UB, with `x509_fields.c`, `x509_fields_values.c`, `x509_der.c`,
  `buf.c` and `ct.c` real, the content rules stubbed, and the checks of
  the other four `x509_extension_*.c` files stubbed by
  `proof/x509_extension_checks_stub.c`, which reads the value and returns
  any answer:
  - `x509_extension_readers`: the seven readers the five files share
    keep the contract that `proof/x509_extension_readers_stub.c` holds
    their callers to, over a reader of any 12 bytes at any offset and
    with any error. A call that takes a TLV had a reader with no error
    and leaves it with none. It moves the reader past two bytes or more,
    its first byte is the tag, and its content is the last bytes it took.
    `x509_extension_any` takes a tag number under 31,
    `x509_extension_oid` an identifier of one byte or more, and
    `x509_extension_unsigned` one byte or more whose top bit is clear. A
    refusal moves the reader toward its end. A reader's bytes and length
    do not change;
  - `x509_extension_table`: for each of the 21 extnIDs, over any value
    of up to 12 bytes, the call answers `CH_OK` or `CH_EPROTO`, and
    `CH_EPROTO` for a value of no byte;
  - `x509_extension_unknown`: over any extnID of up to 9 bytes and any
    value of up to 2, the call answers `CH_EINVAL` exactly for a NULL
    extension and a NULL pointer under a length that is not 0, and
    `CH_OK` for every extnID that is none of the 21. The harness states
    the 21 again, so a table that loses one or gains one fails it.
- **Bound:** values ≤ 12 B. An AuthorityKeyIdentifier of 12 B holds all
  three fields, and a SubjectDirectoryAttributes of 12 B holds an
  attribute of one value.
- **Not proved:** that each extnID selects the check of its type, and
  which values each check takes.
- **Tested instead:** `bin/x509_fields_test` holds 160 values to the
  verdict of their RFC, each through its extnID. INV-90's 51
  `inv90-extension-*` mutants each fail it there.

#### x509_public_key_check

- **Harnesses:** `x509_public_key_check` (fast), `x509_rsa_public_key_read` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields), with
  `CH_ROLE_SERVER` and `CH_ROLE_BOTH`, so the P-521 arm is in the
  formula.
- **Proves:** `ch_x509_public_key_check` (docs/decisions.md 266) is
  memory safe and free of UB over any algorithm of up to 9 bytes, any
  parameters of up to 10 and any key of up to 2,593, with `x509_der.c`,
  `buf.c` and `ct.c` real. The content rules and the three curves' checks
  are stubbed by `proof/x509_fields_content_stub.c` and
  `proof/x509_public_key_check_stub.c`, which hold the call to reading a
  whole point inside the key and return any answer that their contracts
  allow. The call answers `CH_EINVAL` exactly for a NULL key and a NULL
  pointer under a length that is not 0. It answers `CH_OK` only for one
  of its four identifiers, with that identifier's parameters and key
  length: rsaEncryption's NULL and a SEQUENCE, a point of 65, 97 or 133
  bytes whose first byte is 0x04, 32 bytes for id-Ed25519 and 2,592 for
  id-ml-dsa-87, each with no parameters. The harness states the four
  again, so a table that gains one fails it.
  `x509_rsa_public_key_read` proves `ch_x509_rsa_public_key_read`
  (docs/decisions.md 276) over the same files, but with the real content
  rules of `x509_fields_content.c` in place of their stub, so that the
  reader and the check give one answer for one key. The reader answers
  `CH_EINVAL` exactly for a NULL pointer and for a range of a NULL
  pointer under a length that is not 0. It answers `CH_OK` exactly where
  `ch_x509_public_key_check` answers `CH_OK` for rsaEncryption. Then the
  modulus and the exponent each hold one byte or more with the sign bit
  clear, inside the key, the modulus before the exponent, and the
  exponent ends where the key ends. Any other answer writes nothing.
- **Bound:** algorithm ≤ 9 B, the longest identifier the call names;
  parameters ≤ 10 B, the longest namedCurve; key ≤ 2,593 B, an ML-DSA-87
  key and one byte. The reader's harness: parameters ≤ 2 B, NULL's
  length, and key ≤ 13 B, a SEQUENCE of two INTEGERs of 3 bytes each
  and one byte.
- **Not proved:** which RSAPublicKeys the call takes, and the curves'
  checks themselves, which [p256_ecdh](#p256_ecdh),
  [p521_ecdh](#p521_ecdh) and [p384_wide](#p384_wide) state.
- **Tested instead:** `bin/x509_fields_test` and
  `bin/x509_fields_test_client` hold each minted key, each curve's
  generator and each change of an RSAPublicKey to the verdict of its RFC.
  INV-92's 16 `inv92-public-key-*` mutants each fail it there, and
  `inv92-public-key-rsa-empty-integer-read` fails this proof. The same
  binary holds the RSA reader to the check's answer for each key it
  builds, reads the modulus of 2,048 bits and the exponent 65537 of each
  minted RSA key, and requires a refusal to write nothing. The four
  `inv92-rsa-key-read-*` mutants each fail it.

#### x509_time_read

- **Harness:** `x509_time_read` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `ch_x509_time_read` (docs/decisions.md 279) is memory safe
  and free of UB over any content of up to 16 bytes and a NULL in each
  pointer, with `webpki_time.c`, `x509_der.c` and `buf.c` real. The call
  answers `CH_EINVAL` exactly for a NULL pointer and for a range of a
  NULL pointer under a length that is not 0, and `CH_OK` or `CH_EPROTO`
  otherwise. On `CH_OK` the content holds 13 or 15 bytes, which are the
  digits of the six fields and a 'Z': a UTCTime's year by RFC 5280
  §4.1.2.5's century rule, and a GeneralizedTime's by its four digits.
  Each field is in its range, and the day inside its month in its year.
  The harness states the Gregorian rule again with no division. Any
  other answer writes nothing.
- **Bound:** content ≤ 16 B, a GeneralizedTime and one byte.
- **Not proved:** that every Time in range is taken. The harness holds
  what the call takes to the content's digits, and leaves the other
  side to the tests.
- **Tested instead:** `bin/x509_fields_test` reads every month and day
  of 113 years, each clock field at its bound, every byte in place of
  each digit and of the 'Z', and every length. INV-85's four
  `inv85-x509-fields-time-*` mutants each fail it.

#### x509_object_arcs_read

- **Harnesses:** `x509_object_arcs_read` (fast), `x509_object_arcs_values` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `ch_x509_object_arcs_read` (docs/decisions.md 281) is
  memory safe and free of UB over any content of up to 11 bytes, any
  `arc_max` and a NULL in each pointer, with `x509_fields_content.c` and
  `buf.c` real. The call answers `CH_EINVAL` exactly for a NULL pointer
  and for a range of a NULL pointer under a length that is not 0,
  `CH_EPROTO` exactly for content that X.690 §8.19.2 refuses, and
  `CH_ECAP` exactly for the rest where `arc_max` is `oid->len` or less or
  a subidentifier passes 64 bits. The harness tells such a subidentifier
  by its count of digits and its first digit alone. On `CH_OK` the call
  writes one arc more than the content has subidentifiers and no more,
  and the array holds `oid->len + 1` arcs whatever `arc_max` says. Any
  other answer writes nothing. The values harness includes the first
  with `ARCS_CHECK_VALUES`, and proves over any 8 bytes that the first
  two arcs split the first subidentifier as X.690 §8.19.4 states and
  that each later arc is its subidentifier.
- **Bound:** content ≤ 11 B, a subidentifier of ten bytes and one byte
  more; ≤ 8 B for the values. One formula of both claims at 11 bytes
  took 136 s, past the fast tier's two minutes.
- **Not proved:** the values of arcs past 56 bits.
- **Tested instead:** `bin/x509_fields_test` reads the arcs at each edge
  of a subidentifier's bytes up to 64 bits, the first subidentifier at
  2^64 - 1, and three subidentifiers past 64 bits. INV-85's six
  `inv85-x509-fields-arcs-*` mutants each fail it.

#### x509_extension_names

- **Harnesses:** `x509_extension_alternative_names` (fast), `x509_extension_general_name` (fast), `x509_extension_access` (fast), `x509_extension_name_constraints` (fast), `x509_extension_distribution_points` (fast), `x509_extension_reasons` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** the checks of `x509_extension_names.c` are memory safe and
  free of UB over any value of up to 12 bytes, and each answers 1 or 0:
  subjectAltName and issuerAltName, one GeneralName of any context tag
  under each length rule, the two information accesses, nameConstraints,
  the two lists of CRL distribution points, and one ReasonFlags read
  alone. Each but the GeneralName refuses a value of no byte. The file is
  real, and `x509_extension_reasons` includes it to reach the static
  function.
  `proof/x509_extension_readers_stub.c` stands for the readers of
  `x509_extension_check.c`, which [x509_extension_check](#x509_extension_check)
  proves, `proof/x509_fields_lists_stub.c` for the four readers of
  `x509_fields.c`, which [x509_fields](#x509_fields) proves, and
  `proof/x509_extension_or_address_stub.c` for an ORAddress, which
  [x509_extension_or_address](#x509_extension_or_address) proves. Each
  stub returns any answer its contract allows.
- **Bound:** values ≤ 12 B. A list in a value of 12 B holds five items at
  most, each of two bytes or more. One harness for each check lets cbmc
  unwind each list to the most items it holds in that check alone.
- **Not proved:** the rule of a DistributionPoint that a relative name
  stands beside one directoryName at most, which takes 20 B and reads no
  byte.
- **Tested instead:** `bin/x509_fields_test` holds each check to the
  values of `test/x509_fields_extension_names.h`, and its mutants fail it
  there.

#### x509_extension_policies

- **Harnesses:** `x509_extension_policies` (fast), `x509_extension_policy_mappings` (fast), `x509_extension_user_notice` (fast), `x509_extension_qualifier` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** the checks of `x509_extension_policies.c` are memory safe
  and free of UB over any value of up to 12 bytes, and each answers 1 or
  0 and refuses a value of no byte: certificatePolicies, policyMappings,
  and one user notice and one policy qualifier read alone. The harnesses
  include the file to reach the last two. The stubs are those of
  [x509_extension_names](#x509_extension_names).
- **Bound:** values ≤ 12 B. A user notice of one number takes 11 B.
- **Not proved:** a qualifier inside a policy of more than 12 bytes,
  which is the same calls on a shorter reader.
- **Tested instead:** `bin/x509_fields_test` holds each check to the
  values of `test/x509_fields_extension_values.h`.

#### x509_extension_resources

- **Harnesses:** `x509_extension_address_blocks` (fast), `x509_extension_as_identifiers` (fast), `x509_extension_proxy` (fast), `x509_extension_address_choice` (fast), `x509_extension_as_choice` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** the checks of `x509_extension_resources.c` are memory safe
  and free of UB over any value of up to 12 bytes, and each answers 1 or
  0 and refuses a value of no byte: RFC 3779's two extensions, RFC
  3820's proxyCertInfo, and one IPAddressChoice and one
  ASIdentifierChoice read alone. The harnesses include the file to reach
  the last two. The stubs are those of
  [x509_extension_names](#x509_extension_names).
- **Bound:** values ≤ 12 B. An address range of two addresses takes 10 B
  in an IPAddressChoice.
- **Not proved:** RFC 3779's rules of order and overlap, which the call
  does not judge (docs/decisions.md 264).
- **Tested instead:** `bin/x509_fields_test` holds each check to the
  values of `test/x509_fields_extension_values.h`.

#### x509_extension_or_address

- **Harness:** `x509_extension_or_address` (fast)
- **Build:** `CH_X509_FIELDS`, as [x509_fields](#x509_fields).
- **Proves:** `x509_extension_or_address` is memory safe and free of UB
  over any content of up to 16 bytes, answers 1 or 0, and refuses a
  content of no byte, over the readers' stub.
- **Bound:** contents ≤ 16 B. One extension attribute takes 13 B.
- **Not proved:** a list at its bound of 256 attributes, which is the
  same call on what the call before left.
- **Tested instead:** `bin/x509_fields_test` holds the check to the
  ORAddress values of `test/x509_fields_extension_names.h`.

#### x509_end_point

- **Harness:** `x509_end_point` (fast)
- **Build:** a host object with `CH_SCRAM`.
- **Proves:** `ch_tls_server_end_point` (`x509_end_point.c`) is memory
  safe and free of UB over any bytes, with `x509_der.c`'s real readers.
  Also:
  - a refusal runs no hash and writes nothing, and every cpu value
    `cpu_value_ok` refuses is a refusal;
  - an acceptance runs one hash, over the whole certificate and no
    other bytes, and reports that hash's digest length, 32, 48 or 64;
  - that hash runs on the path the cpu value names, for any cpu value
    (decision 330);
  - it accepts only a SEQUENCE whose length fills the bytes and whose
    first field is a SEQUENCE.
- **Bound:** 56 bytes, which hold the least certificate the call reads
  with RSASSA-PSS parameters of three fields.
- **Not proved:** which hash each signature algorithm takes, and the
  digest. `bin/scram_test` holds both to `hashlib` over 15 certificates
  OpenSSL minted, one for each algorithm, and holds each rule for an
  algorithm's parameters on the least certificate.
- **Measured:** 906 properties, 57 s, 0.55 GB peak, on 2026-12-14 (cbmc
  6.11.0, arm64 macOS, `/usr/bin/time -l`).

#### sha1

- **Harness:** `sha1` (fast)
- **Build:** a host object with `CH_DNSSEC`.
- **Proves:** `sha1.c` is memory safe and free of UB: init, one update
  of up to a block, and the final padding, which writes into the block
  directly.
- **Bound:** one update of up to 64 bytes. With two updates of up to two
  blocks, and the padding fed one byte at a time, cbmc gave no verdict
  in 15 minutes.
- **Not proved:** the value. `bin/dnssec_test` holds it to FIPS 180-4's
  one-block and two-block examples, and the Zig API's test to
  `std.crypto`'s SHA-1.

#### x25519_wide_ed25519 and x25519_wide_ed25519_mod_l

- **Harnesses:** `x25519_wide_ed25519` (fast), `x25519_wide_ed25519_mod_l` (fast)
- **Build:** a host object with `CH_DNSSEC`.
- **Proves:** of the Ed25519 verifier in `x25519_wide_ed25519.h`, which
  `x25519_wide.c` includes: `to_entry()` from a point with canonical
  words writes an entry with canonical words, and wraps nothing, so the
  verifier's loop of doublings and additions stays inside INV-34's
  bounds by [x25519_wide_edwards](#x25519_wide)'s inductive step; and one
  step of `reduce_mod_l()` keeps the remainder below L, so h mod L is
  below L by induction from 0.
- **Lean:** `spec/lean/Spec/Ed25519ModL.lean` models `reduce_step()`
  and `reduce_mod_l()` from the C. `step_eq` proves that a step from a
  remainder below L is (2 o + bit) mod L, and `reduceModL_eq` proves
  that the reduction is h mod L for every 512-bit h.
  `spec/lean/Spec/Ed25519Decode.lean` models `decode_point()` from the C
  over `ZMod p`. `powP58_eq` proves that `pow_p58()` computes
  z^((p - 5) / 8), and `decode_onCurve`, `decode_y` and `decode_sign`
  prove that a point it returns is on the curve, has the key's 255 low
  bits as its y, below p, and has the key's bit 255 as the low bit of its
  x. So it is the point RFC 8032 section 5.1.3 names. `decode_complete`
  proves the converse: it accepts every such key.
  `spec/lean/Spec/Prime25519.lean` proves that 2^255 - 19 is prime, by a
  Pratt certificate of 12 nodes whose powers Lean's kernel evaluates, so
  `ZMod p` is a field. `d_not_square` proves by Euler's criterion that d
  is not a square there.
  `spec/lean/Spec/Ed25519Verify.lean` models the check's loop from the
  C, over points and in extended coordinates. `verify_point` proves that
  from the identity over 253 bits, for S and h below 2^253, the C's affine
  x and y are those of a point whose image under `toMont` is S B - h A.
  That holds in every field in which 2 is not zero, d is not a square
  and -1 is, and `edwards25519` is `ZMod p` with those facts.
  `order_test` proves that the same loop with S = 0 and h = L ends at the
  identity exactly when L times A's image is zero, so the model's test of
  a key's order, `outsidePrimeOrder`, refuses the keys outside the
  subgroup of order L and no other key (decision 227).
  `verifyR_spec` puts the parts together over it: an R that the model's
  check accepts comes with an S below L, a key that decodes to a point A
  whose image L takes to zero, and a point P whose image is S B - h A and
  whose encoding is R, and R is not 1, the identity's encoding.
  `bin/diff_ed25519`, in `make diff`, holds the C to the models in 2,201
  of its 2,633 comparisons; the other 432 are the signer's
  ([x25519_wide_ed25519_sign](#x25519_wide_ed25519_sign)). They are:
  each bit from fixed and random remainders up to L - 1; the
  hashes 0, 2^512 - 1, L - 1, L, L + 1 and random ones; with each sign
  bit, the y values 0, 1, p - 1, p, 2^255 - 1 and B's, and random keys;
  and the whole check over 62 of those keys and an S of 0, L - 1, L and a
  random one, and with a hash of 0 and an S of 0. Seven of eight random points are outside the subgroup of
  prime order, so for each random key of the 62 that encodes a point P
  the check takes the key of 8 P too, which is in it. Where the spec's
  `verifyR` names an R, the C accepts it and refuses it with its low bit
  or its sign bit flipped. Where the spec refuses, the C refuses too, the
  R of the loop's point included: that R meets the equation under a key
  outside the subgroup, so the row fails a C with no test of the key's
  order. With a hash of 0 and an S of 0 that R is the identity's
  encoding, so the row fails a C that accepts it.
- **Not proved:** that the C is the model on every input, which
  `bin/diff_ed25519` samples, and `decode_point()` by a harness line of
  its own. Its power chain
  is `mul()` and `sqr()` alone, whose bounds the `x25519_wide` harnesses
  prove, and in one formula with the rest it gave no verdict in 25
  minutes. The mod-L step runs without `--unsigned-overflow-check`,
  because its borrow chain wraps on purpose. No point value is proved:
  `bin/dnssec_test` runs OpenSSL's Ed25519 signatures, a forgery under a
  small-order key, seven signatures that meet the equation under keys
  outside the subgroup of prime order
  (`test/gen_ed25519_mixed_order_vectors.py`), a signature whose R is the
  identity from the same script, a key whose y is p and an S above L,
  and the Zig API's test verifies `std.crypto`'s signatures.

#### rsa_mont64_blocks

- **Harnesses:** `rsa_mont64_blocks_sums` (fast), `rsa_mont64_blocks` (fast), `rsa_mont64_blocks_webpki` (slow), `rsa_mont64_blocks_reduce` (fast)
- **Build:** the multiplication and the square in blocks of four words
  that a clang build for arm64 runs (`rsa_mont64_blocks.c`, INV-41,
  decision 118), under `-DCH_CPU_RUNTIME`, with `RSA_MONT64_BLOCKS` at 1
  whatever compiler preprocesses the harness, over the product contract
  of `proof/rsa_mont64_stubs.h`. `rsa_mont64_blocks_sums` and
  `rsa_mont64_blocks_reduce` add `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_mont64_blocks_sums`: at four words and at eight, over any
    operands, any modulus and any `m0inv`, no sum in the blocks wraps:
    each sum of a block's two carry chains, the word a block returns, the
    top step of a multiplication's round and the top step of each row of
    the square (decision 192). It
    runs the multiplication through `rsa_mont64_mont_mul` and
    `rsa_mont64_mont_square`, which runs a square of up to
    `RSA_MONT64_SQUARE_AS_MUL_WORDS_MAX` words as the multiplication of
    a by itself, and the square through `rsa_mont64_blocks_square`
    itself.
  - `rsa_mont64_blocks`: through `rsa_mont64_mont_mul` and
    `rsa_mont64_mont_square`, the blocks read and write inside their
    arrays at the largest word count, the multiplication in the four
    aliasing shapes its callers use and the square in its two, and so
    does the square at 16 words, `RSA_MONT64_SQUARE_AS_MUL_WORDS_MAX`,
    the largest count it runs as the multiplication, in the same two, and
    at 20 words, the smallest count it runs as the blocks' square. Each
    call ends in `rsa_mont64_blocks_reduce`, so the line holds that
    function's memory accesses too.
  - `rsa_mont64_blocks_reduce`: the blocks' last subtraction (decision
    209) writes the words `reduce_once` writes, for every value, every
    word above it and every modulus, at four words and at eight. The
    formula holds no multiply: it is three adders and a comparison of
    words. Four words run one block, and eight run two, where the second
    takes the first's carry down its second chain.

  The `_webpki` line is the same harness at the `CH_TRUST_WEBPKI`
  bound.
- **Bound:** 48 words, and 64 under `CH_TRUST_WEBPKI`; full-range words;
  four and eight words for `rsa_mont64_blocks_sums`.
- **Not proved:** any value of a product. That the blocks write the words
  `rsa_mont64.c`'s loops write rests on
  [tests](#the-host-objects-rsa-arithmetic). That the square writes the
  words the multiplication of a by itself writes is not a CBMC property:
  it is the equality of two multipliers, which docs/proofs.md says no
  formula here solves at 64-bit words.
  `spec/lean/Spec/RsaMont64Square.lean` proves it on a model of the C's
  rows, and `bin/diff_rsa_mont64_square` holds the C's words to that
  model at every multiple of 4 words from 4 to 64. The file's timing claim is
  `make lint-wide-multiply`'s, which counts the conditional branches it
  compiles to, and `bin/rsa_sign_equiv_test`'s search of the stack,
  which runs the blocks only where a clang build for arm64 runs them.

#### rsa_mont64_addcarry

- **Harnesses:** `rsa_mont64_addcarry_sums` (fast), `rsa_mont64_addcarry` (fast), `rsa_mont64_addcarry_webpki` (fast)
- **Build:** the multiplication and the square in rows whose carries go
  down `_addcarry_u64` chains, which a gcc build for x86-64 runs
  (`rsa_mont64_addcarry.c`, INV-41, decision 122), under
  `-DCH_CPU_RUNTIME`, with `RSA_MONT64_ADDCARRY` at 1 whatever compiler
  preprocesses the harness and the add with carry in its 128-bit sum
  form, `RSA_MONT64_CARRY_SUM`, which CBMC reads, over the product
  contract of `proof/rsa_mont64_stubs.h`. `rsa_mont64_addcarry_sums`
  adds `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_mont64_addcarry_sums`: at four words and at eight, over any
    operands, any modulus and any `m0inv`, no sum in the rows wraps: each
    sum of a product and a word of the running sum, each add of a
    block's chain, the word a block returns, a row's tail, the steps
    that add a row's carry word above it, the doubling and the squares
    of the square, and each step of its reduction. It runs both
    routines through `rsa_mont64_mont_mul` and `rsa_mont64_mont_square`.
  - `rsa_mont64_addcarry`: through the same two entries, the rows read
    and write inside their arrays at the largest word count, the
    multiplication in the four aliasing shapes its callers use and the
    square in its two.

  The `_webpki` line is the same harness at the `CH_TRUST_WEBPKI`
  bound.
- **Bound:** 48 words, and 64 under `CH_TRUST_WEBPKI`; full-range words;
  four and eight words for `rsa_mont64_addcarry_sums`.
- **Not proved:** any value, and the `_addcarry_u64` form, which CBMC
  cannot read. That the rows on that form write the words
  `rsa_mont64.c`'s loops write rests on
  [tests](#the-host-objects-rsa-arithmetic). The file's timing claim is
  `make lint-wide-multiply`'s, which counts the conditional branches
  clang compiles it to with the rows named, and
  `bin/rsa_sign_equiv_test`'s search of the stack under gcc for x86-64,
  which `test/docker-aes-runtime-qemu.sh rsa-addcarry` runs on any
  machine.

#### rsa_mont64_adx

- **Harnesses:** `rsa_mont64_adx_sums` (fast), `rsa_mont64_adx` (fast), `rsa_mont64_adx_webpki` (fast)
- **Build:** the signer's multiplication and square on MULX, ADCX and
  ADOX (`rsa_mont64_adx.c`, INV-68, decision 183), under
  `-DCH_CPU_RUNTIME` and `-DCH_RSA_MONT64_ADX_MODEL`, over
  `test/rsa_mont64_adx_model.h`, the five assembly operations in
  portable C, which write the words the assembly writes, and over the
  product contract of `proof/rsa_mont64_stubs.h`.
  `rsa_mont64_adx_sums` adds `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_mont64_adx_sums`: at four words and at eight, over any operands,
    any modulus and any `m0inv`, no sum wraps: each word of a row, the
    top word a row stores or adds its carry into, the doubling and the
    squares of the square, the low word of each reduction's multiple,
    and each word of the final subtraction.
  - `rsa_mont64_adx`: the multiplication and the square read and write
    inside their arrays at the largest word count, each into a third
    array and in place.

  The `_webpki` line is the same harness at the `CH_TRUST_WEBPKI`
  bound.
- **Bound:** 48 words, and 64 under `CH_TRUST_WEBPKI`; full-range words;
  four and eight words for `rsa_mont64_adx_sums`.
- **Not proved:** any value, and the assembly, which CBMC cannot read.
  `spec/lean/Spec/RsaMont64Adx.lean` proves on its model of the C that
  the multiplication and the square write a b R^-1 mod m below m, and
  `bin/diff_rsa_mont64_adx` holds the C model's words to it.
  `bin/rsa_mont64_adx_test` holds the model to `rsa_mont64.c` word for
  word on every host, and the assembly to the model on an x86-64 CPU with
  BMI2 and ADX, which `test/docker-aes-runtime-qemu.sh rsa-adx` runs on
  any machine. The file's timing claim is `make lint-wide-multiply`'s
  count of its conditional branches and `bin/rsa_sign_equiv_test`'s
  search of the stack on the same CPUs.

#### rsa_ifma

- **Harnesses:** `rsa_ifma_lanes` (fast), `rsa_ifma_sums` (fast), `rsa_ifma_public_5` (fast), `rsa_ifma_public` (fast), `rsa_ifma_public_webpki` (slow), `rsa_ifma_product` (fast), `rsa_ifma_product_webpki` (fast), `rsa_mont_power` (fast), `rsa_mont_power_webpki` (fast), `rsa_mont_power_value` (fast)
- **Build:** the public operation on AVX-512 IFMA (`rsa_ifma.c`), under
  `-DCH_CPU_RUNTIME` and `-DCH_RSA_IFMA_MODEL`, over
  `test/rsa_ifma_model_lanes.h`, the model of each instruction in
  portable C that `bin/rsa_ifma_model_test` runs; and `rsa_mont.c`'s
  `power_of_two_mod`, which computes the 2^(104n) mod m that call takes.
  The lane multiplications, the scalar multiply and, in the memory
  lines, every lane operation are contracts (`proof/rsa_ifma_stubs.h`).
  `rsa_ifma_sums` adds `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_ifma_lanes`: on the model's real operations and the real
    multiply, a lane multiplication adds a value below 2^52 to each lane,
    the high one a value at or below 2^52 - 2, the product of two digits
    is at or below (2^52 - 1)^2, and a load and a store touch nothing
    outside eight words. Those are the contracts the other lines run.
  - `rsa_ifma_sums`: no sum in the product or in `normalize_digits`
    wraps, at 1 and 2 registers, for every digit count they hold, in the
    two aliasing shapes `rsa_ifma_public` calls: no lane add, no 128-bit
    scalar sum and no add to `digit_zero`. `normalize_digits` wraps
    nothing for any lanes at all.
  - `rsa_ifma_public_5`, `rsa_ifma_public` and `rsa_ifma_public_webpki`:
    `rsa_ifma_public` whole reads and writes inside its arrays at 32, 48
    and 64 words, 5, 8 and 10 registers, the smallest and the largest
    count of each build: the marshalling, the conversions to and from
    digits, its eighteen products and the last subtraction.
  - `rsa_ifma_product` and `rsa_ifma_product_webpki`: the copies of the
    product for 6 and 7 registers, at 38 and 45 words, and under
    `CH_TRUST_WEBPKI` for 8 and 9, at 51 and 58, read and write inside
    their arrays in both aliasing shapes.
  - `rsa_mont_power` and `rsa_mont_power_webpki`: `power_of_two_mod`
    reads and writes inside its arrays and divides by no zero, at 32
    words and at the build's largest count, with the exponents
    `rsa_vp1_cpu` passes, for any modulus words whose top bit is set and
    whose bottom bit is 1.
  - `rsa_mont_power_value`: at two words, `power_of_two_mod` writes
    2^exponent mod m for every odd m whose top bit is set and every
    exponent from 64 to 131, on the real multiply and division, against
    a reference that doubles one bit at a time.
- **Bound:** 1 and 2 registers for `rsa_ifma_sums`; the word counts
  above for the memory lines; two words and exponents 64 to 131 for
  `rsa_mont_power_value`.
- **Not proved:** any value of the product or of `rsa_ifma_public`.
  `spec/lean/Spec/RsaIfma.lean` proves them of a model of the C, which
  `bin/diff_rsa_ifma` compares with the C on samples, and
  `bin/rsa_ifma_model_test` holds the C to `rsa_mont64.c`
  ([The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation)).
  That no lane wraps at 5 to 10 registers rests on the bound a lane's
  rounds give it, below 2^61, which Lean proves on its model of the
  rounds; one product at 10 registers wrote 58 million clauses and was
  not run. `power_of_two_mod`'s value above exponent 131, where a step's
  quotient estimate has more than four bits, returned no verdict:
  exponents 64 to 135 and 160 alone in 600 s each, 64 to 191 in
  1,200 s. Its value at the exponents `rsa_vp1_cpu` passes rests on
  tests and on the Lean theorem, which takes each step's division as
  given. The instructions in `rsa_ifma_lanes.h`, which CBMC cannot read,
  are held to the model only by `bin/rsa_ifma_equiv_test`, on a CPU with
  AVX-512 IFMA or under SDE.

#### rsa_ifma_sign

- **Harnesses:** `rsa_ifma_sign_pair` (fast), `rsa_ifma_sign_pair_webpki` (fast), `rsa_ifma_sign_select` (fast), `rsa_ifma_sign_select_webpki` (fast), `rsa_ifma_sign_setup` (fast), `rsa_ifma_sign_setup_webpki` (fast), `rsa_ifma_sign_power` (fast), `rsa_ifma_sign_power_webpki` (slow), `rsa_ifma_sign_wipe` (fast), `rsa_ifma_sign_wipe_webpki` (fast)
- **Build:** RSA signing's two exponentiations on AVX-512 IFMA
  (`rsa_ifma_sign.c`, INV-41), under `-DCH_CPU_RUNTIME` and
  `-DCH_RSA_IFMA_MODEL`, over `test/rsa_ifma_model_lanes.h`, as the
  [rsa_ifma](#rsa_ifma) lines compile `rsa_ifma.c`. The pair, setup and
  power lines run every lane operation as a contract
  (`proof/rsa_ifma_stubs.h`), and the setup and power lines the three
  `rsa_mont64.c` entries the file calls as contracts
  (`proof/rsa_ifma_sign_stubs.h`), which the [rsa_mont64](#rsa_mont64)
  harnesses discharge. The select line runs the model's own lane
  operations, which multiply nothing there. The
  `_webpki` lines are the same harnesses at the `CH_TRUST_WEBPKI` bound,
  whose largest primes take five registers.
- **Proves:**
  - `rsa_ifma_sign_pair`: `product_pair` and the copies of the two
    products side by side read and write inside their arrays at 3 and 4
    registers, and at 5 under `CH_TRUST_WEBPKI`, each at the largest
    prime word count it holds, over any digits and any m0inv below 2^52,
    in each aliasing shape the exponentiation calls them in.
  - `rsa_ifma_sign_select`: `table_select` writes the table's entry at
    the exponent's digit to every lane of the build's registers and
    leaves the lanes past them as they were, for any table, any exponent
    byte and either digit of it: the high half of the byte for an even
    index and the low half for an odd one.
  - `rsa_ifma_sign_setup`: `state_setup` and `state_finish` read and
    write inside their arrays at every prime word count from 16 to 24,
    and to 32 under `CH_TRUST_WEBPKI`; and at each of those counts
    `words_to_digits` and then `digits_to_words` write any k words back,
    with a zero word above them.
  - `rsa_ifma_sign_power`: `rsa_ifma_sign_power_pair` whole reads and
    writes inside its arrays at the smallest and the largest prime word
    count of each build, with each output on its base, as `rsa_sign64.c`
    calls it.
  - `rsa_ifma_sign_wipe`: `rsa_ifma_sign_wipe_below` runs `wipe_frame`
    through its volatile pointer, and that wipe writes zero to every byte
    of its array of `RSA_IFMA_SIGN_BELOW_LEN` bytes and to no byte
    outside it.
- **Bound:** the prime word counts above; exponents of one byte, two
  steps, for `rsa_ifma_sign_power`, whose steps run the same statements
  at every index. `rsa_ifma_sign_power_webpki` peaks near 7 GB, so it
  runs in the slow tier, and its verdict comes from the last nightly.
- **Not proved:** any value of the C. `spec/lean/Spec/RsaIfma.lean`
  proves the exponentiation's value of a model of the C, which
  `bin/diff_rsa_ifma` compares with the C on samples
  ([The AVX-512 IFMA signer](#the-avx-512-ifma-signer)).
  `bin/rsa_ifma_sign_model_test` holds every exponentiation to
  `rsa_sign64.c`'s window over the lane model, and on a CPU with AVX-512
  IFMA `bin/rsa_ifma_sign_equiv_test` holds the instructions to it. That
  no sum of the round wraps rests on `rsa_ifma_sums`, which compiles the
  same round, `rsa_ifma_product.h`'s, through `rsa_ifma.c`, and on the
  bound Lean proves on its model of the rounds ([rsa_ifma](#rsa_ifma)).
  That the wipe's array lies where the frames of the calls before it
  lay is not a property of C: `bin/rsa_ifma_sign_residue_test` measures
  it. That a compiler emits no branch for `table_select`'s mask rests on
  a Semgrep rule and on the branch counts of `make lint-wide-multiply`
  (INV-16).

#### rsa_avx2

- **Harnesses:** `rsa_avx2_lanes` (fast), `rsa_avx2_sums_multiply_2` (fast), `rsa_avx2_sums_multiply_3` (fast), `rsa_avx2_sums_square_2` (fast), `rsa_avx2_sums_square_3` (fast), `rsa_avx2_sums_multiply_2_webpki` (fast), `rsa_avx2_sums_multiply_3_webpki` (fast), `rsa_avx2_sums_square_2_webpki` (fast), `rsa_avx2_sums_square_3_webpki` (fast), `rsa_avx2_number` (fast), `rsa_avx2_number_webpki` (fast), `rsa_avx2_chain_32` (fast), `rsa_avx2_chain` (fast), `rsa_avx2_chain_49_webpki` (fast), `rsa_avx2_chain_webpki` (fast), `rsa_mont_power_avx2` (fast), `rsa_mont_power_avx2_webpki` (fast)
- **Build:** the public operation on AVX2 (`rsa_avx2.c`, with
  `rsa_avx2_number.h`), under `-DCH_CPU_RUNTIME` and
  `-DCH_RSA_AVX2_MODEL`, over `test/rsa_avx2_model_lanes.h`, the model of
  each instruction in portable C that `bin/rsa_avx2_model_test` runs; and
  `rsa_mont.c`'s `base_times_power_of_two_mod`, which computes the base
  2^(Dn) mod m that call takes. The lane multiplication and, in the memory lines, every
  lane operation are contracts (`proof/rsa_avx2_stubs.h`).
  `rsa_avx2_lanes` and the `rsa_avx2_sums` lines add
  `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_avx2_lanes`: on the model's real operation, a lane
    multiplication gives each lane a value at or below (2^32 - 1)^2, and
    at or below (2^29 - 1)^2 where both lanes are below 2^29, and a load
    and a store touch nothing outside four words. Those are the
    contracts the other lines run.
  - the eight `rsa_avx2_sums` lines: no sum in the product wraps, at 2
    and 3 groups, for every digit count they hold, in the multiplication
    and the square and the aliasing shapes `rsa_avx2_public` calls: no
    lane add, no scalar sum or product of the triangle and no sum of the
    last pass. Each line runs one product. The `_webpki` lines run the
    copies for 27-bit digits, which only a `TRUST=webpki` build
    compiles.
  - `rsa_avx2_number` and `rsa_avx2_number_webpki`: `modulus_from_words`,
    `words_to_digits` and `digits_to_words` read and write inside their
    arrays at a word count that is any value from 32 to 48, or to 64
    under `CH_TRUST_WEBPKI`, over arrays of words of exactly the words
    each call reads or writes.
  - `rsa_avx2_chain_32`, `rsa_avx2_chain`, `rsa_avx2_chain_49_webpki` and
    `rsa_avx2_chain_webpki`: each step of `rsa_avx2_public`, made once,
    in its order and on arrays of the sizes it passes, reads and writes
    inside its arrays at 32, 48, 49 and 64 words, the smallest and the
    largest count of each copy of the product: the record of the
    modulus, the conversions to and from digits, the marshalling of the
    base and of the result, a multiplication, a square and the last
    subtraction.
  - `rsa_mont_power_avx2` and `rsa_mont_power_avx2_webpki`:
    `base_times_power_of_two_mod` reads and writes inside its arrays,
    divides by no zero and shifts by no amount outside a word, at 32 words
    and at the build's largest count, with the exponents `rsa_vp1_cpu`
    passes, for any base bytes, any m0inv and any modulus words whose top
    bit is set and whose bottom bit is 1: the base's one subtraction, the
    steps of the division and `divide_by_power_of_two`.
- **Bound:** 2 and 3 groups for the `rsa_avx2_sums` lines, every word
  count for the `rsa_avx2_number` lines, and 32, 48, 49 and 64 words for
  the `rsa_avx2_chain` lines.
- **Not proved:** `rsa_avx2_public` itself. No line calls it: at 32 words
  its eighteen products, before decision 233 took one away, returned no
  verdict in 1,200 s, all of it symbolic execution, because each product
  cost cbmc more than the one before. It makes the calls a chain line
  makes, with fifteen more squares on the same arrays. The
  products' memory at the group counts between the ones the chain lines
  run, 20 to 27 and 31 to 37, rests on an argument the harness states:
  the product runs the same statements at every count, and each index of
  a lane is at least a constant and at most a sum that grows with the
  group count. Nor any value of the product or of `rsa_avx2_public`.
  `spec/lean/Spec/RsaAvx2.lean` proves them of a model of the C, which
  `bin/diff_rsa_avx2` compares with the C on samples, and
  `bin/rsa_avx2_model_test` holds the C to `rsa_mont64.c`
  ([The AVX2 public operation](#the-avx2-public-operation)). That no lane
  wraps at 19 to 38 groups rests on the Lean theorem `multiply_fits`, on
  its model of the C. The instructions in `rsa_avx2_lanes.h`, which CBMC
  cannot read, are held to the model only by `bin/rsa_avx2_equiv_test`,
  on a CPU with AVX2 or under QEMU.

#### rsa_sign64

- **Harnesses:** `rsa_sign64_window` (fast), `rsa_sign64_window_webpki` (fast), `rsa_sign64_power` (fast), `rsa_sign64_power_webpki` (fast), `rsa_sign64_crt` (fast), `rsa_sign64_crt_webpki` (fast), `rsa_sign64_ifma` (fast), `rsa_sign64_ifma_webpki` (fast)
- **Build:** a host object's RSA signer on 64-bit words
  (`rsa_sign64.c`, INV-41 and INV-42), under `-DCH_CPU_RUNTIME`. The two
  `rsa_sign64_window` lines add `--unsigned-overflow-check`.
- **Proves:**
  - `rsa_sign64_window`: `exponent_digit` returns the high half of byte
    i / 2 for an even i and the low half for an odd one, for any
    exponent bytes and any i below twice the bound, so a digit is a
    table index. `table_select` writes exactly the entry at its index,
    for any table, any index below 16 and any words in its output
    before the call, at a prime's largest word count. `mask_of_bit` is
    all ones or all zeros.
  - `rsa_sign64_power`: `rsa_sign64_power` reads and writes inside its
    arrays at each of its two bounds: the longest exponent a signature
    walks, half the modulus's bytes and the 8 its blinding adds, over a
    modulus of one word, and a prime's
    largest word count under an exponent of two bytes, with the output
    apart from the base and on it.
  - `rsa_sign64_crt`: the six pieces a CRT signature joins read and
    write inside their arrays, each whole: `blinded_exponents`, which
    writes dp + r_p (p - 1) and dq + r_q (q - 1) (decision 187);
    `message_mod_prime`, which
    splits the message into its low words and the words above them;
    `crt_combine`, Garner's formula into twice a prime's words;
    `rsa_sign64_key_ok`, which multiplies the primes and compares the
    product with the modulus; `signature_verifies`, the check of a
    signature; and `write_if_verified`, which copies a candidate to the
    caller. All but the recombination run at the largest modulus and at 8
    bytes below it, where each prime is half a word past a whole number
    of words.
  - `rsa_sign64_crt` also states what three of them compare and copy,
    over any bytes and words the contracts below may write: the check
    raises the whole candidate modulo the key's modulus and returns 1
    exactly when every byte of the power is the byte of the encoded
    message; `write_if_verified` leaves every byte of the caller's
    buffer as it was unless that check passed, and then the buffer
    holds the candidate; and the key test returns 1 exactly when every
    word of the product is the word of the modulus (INV-42).
  - `rsa_sign64_ifma`: the AVX-512 IFMA arm, under a `ch_cfg.cpu` value
    that holds `CH_CPU_AVX512_IFMA` and the multiply bit and with
    `-DCH_RSA_IFMA_MODEL`, under which the arm compiles on any target.
    `both_powers` calls `rsa_ifma_sign_power_pair` once, on both halves
    in place, with the two blinded exponents, both primes' records and
    the exponents' length, and then wipes the stack below it once. The check calls
    `rsa_vp1_cpu` once, under the session's value, on the key's modulus
    and the whole candidate, and then wipes the stack below it once; and
    the check and the write keep `rsa_sign64_crt`'s statements. The
    kernels and the wipe are contracts in the harness that assert what
    each needs of its arguments, and the [rsa_ifma_sign](#rsa_ifma_sign)
    and [rsa_ifma](#rsa_ifma) harnesses prove the real ones. Over the
    model no vector register holds a value, so the arm's wipe of them is
    empty there; `bin/x86_kernels_test` counts it on x86-64.

  Every call into `rsa_mont64.c` is a contract
  (`proof/rsa_sign64_stubs.h`) that asserts what the real entry needs,
  and the [rsa_mont64](#rsa_mont64) harnesses discharge them. The
  `_webpki` lines are the same harnesses at the `CH_TRUST_WEBPKI` bound.
- **Bound:** 384 bytes, 48 words and primes of 24, and 512 bytes, 64
  words and primes of 32 under `CH_TRUST_WEBPKI`.
- **Not driven:** `rsa_sign64_power` at both bounds at once, which
  returned no verdict in fifteen minutes when the table held whole
  moduli; no index in the function is computed from both lengths.
  `rsa_sign64_sp1` whole, which is that exponentiation at both bounds,
  twice: its own statements are two modulus setups, the message's
  marshalling, the pieces above and seven wipes.
- **Lean:** `crt_blinded_pow_mod` in `spec/lean/Spec/RsaBlind.lean`
  proves that the blinded exponent gives the same power modulo a prime.
  The words `blinded_exponents` writes rest on `bin/rsa_sign_equiv_test`,
  which holds them to d + r (p - 1) computed a byte at a time and signs
  under five blinds to the same bytes.
  `rsa_sign64_pss` is `rsa_sign.c`'s text, which [rsa_sign](#rsa_sign)
  proves, and its encoding is [rsa_pss_encode](#rsa_pss_encode)'s.
- **Not proved:** any value, that `table_select` reads every entry
  whatever its index is, and that a compiler emits no branch for its
  mask. The values rest on [tests](#the-host-objects-rsa-arithmetic) and
  on the signer's own check of every signature (INV-42). The read of
  the whole table rests on a Semgrep rule, and the mask on that rule,
  on the branch counts of two builds and on a reading of the assembly
  of nine (INV-16).

#### rsa_sign

- **Harness:** `rsa_sign` (fast)
- **Proves:**
  - the signer's word marshalling and every word helper (the borrow, the
    masked subtract, the comparison and the conditional swap) stay safe
    over fully nondet words at 96 words;
  - `mask_of_bit` returns all ones or all zeros and nothing else, and
    `below` answers the one bit that mask admits;
  - `rsa_pss_sign_key_ok`, the key test `rsa_pss_sign` runs first and a
    server runs on its configuration, reads inside the modulus for any
    `n_len`, and every key it admits has the `n_len` the 96-word bound
    assumes;
  - the ladder's exponent word index stays inside the blinded exponent
    for every bit position the loop reads;
  - a carry lemma covers the CIOS accumulation for any uint32 operands.
- **Bound:** 384 B modulus (96 words), full-range words, exponent bit
  positions 0..32*(n_len/4 + 3)-1.
- **Not driven:** `mont_mul` whole, `mont_r2`, and `rsa_sp1` above them.
  A symbolic modexp does not leave symbolic execution, and `mont_r2`'s
  shift loop runs 6,144 times, so their arithmetic rests on the carry
  lemma, on the Wycheproof signing vectors and on
  `test/rsa_sign_test.c`.
- **Not proved:** the timing claim `rsa_sign.h` makes. `make
  lint-wide-multiply` holds that, by counting the wide multiplies and the
  conditional branches the file compiles to.

#### rsa_pss_encode

- **Harnesses:** `rsa_pss_encode` (fast), `rsa_pss_encode_host` (fast)
- **Proves:**
  - the PSS encoder writes inside the encoded message at the largest one
    it builds, over any salt its caller hands it but the all-zero one,
    which it asserts against, with SHA-256 stubbed to its contract;
  - `rsa_pss_encode_host` builds the file as a host object compiles it,
    over `proof/sha256_path_stubs.h`: the encoder runs each hash call,
    H's and MGF1's, on `sha256_hw.c`'s code where its cpu value holds
    `CH_CPU_CONSTANT_TIME_SHA256`, and on `sha256.c`'s where it does
    not, for any 32-bit value (`docs/decisions.md` 334). It drives no
    signer's entry, for the reason [rsa_sign](#rsa_sign) gives.
    `bin/hash_runtime_test` counts the hash calls of each signer's entry
    on each path.
- **Bound:** encoded message at `CH_RSA_MODULUS_MAX`.
- **Not proved:** that the encoding is RFC 8017's. The signing vectors in
  `test/rsa_sign_test.c` and the Wycheproof signing suite hold it.

#### rsa_sign_blind

- **Harness:** `rsa_sign_blind` (fast)
- **Proves:** the ladder's exponent blinding (decision 186).
  - `add_masked` and `shift_left_one` stay safe over nondet words and a
    nondet mask at `EXPONENT_WORDS_MAX`, 99 words.
  - `blinded_exponent` stays safe at 96 words, over any `d` and any
    blind.
  - At one word, `scale_minus_one` writes 65537 d - 1 for every d of 1 or
    more, and `blind_pass` writes 2 e + t under an all-ones mask and 2 e
    under a zero one, each checked against 64-bit or 128-bit sums.
- **Bound:** the helpers at 99 words and the composition at 96; the two
  steps' values at one word, the same code at every word count.
- **Not proved here:** that 64 passes write r t, and that the exponent
  gives m^d mod n. `spec/lean/Spec/RsaBlind.lean` proves both:
  `passes_eq` and `blinded_exponent_eq` over a model of the loop, and
  `blinded_pow_mod` for distinct primes and a d of the exponent 65537.
  `bin/rsa_sign_test` holds the C's exponent to d + r (65537 d - 1)
  through `rsa_sign.h`'s test entry, and signs each vector under five
  blinds to the vector's bytes. That the ladder reads the blinded exponent
  and not d rests on review: no output shows the difference.
- **Violations:** `bin/rsa_sign_test` catches
  `inv16-rsa-sign-blind-passes-dropped`, `make lint-wide-multiply`
  catches `inv16-rsa-sign-blind-mask-not-hidden`, and
  `bin/tcp_blocking_loop_session` catches `inv04-srv-rsa-blind-not-drawn`.

#### rsa_pkcs1

- **Harnesses:** `rsa_pkcs1` (fast), `rsa_pkcs1_webpki` (fast)
- **Proves:** the shipped `rsa_pkcs1_verify` end to end, over any
  modulus, digest, signature and claimed lengths, with RSAVP1 stubbed to
  the contract `rsa_mul` proves: the size check, the odd-modulus check,
  the DigestInfo choice, the range check, and the encode-and-compare,
  with the encoder at the shortest admitted modulus.
  `rsa_pkcs1_webpki` is the same harness at the `CH_TRUST_WEBPKI` bound.
- **Bound:** n_len at the 384-byte limit, and at the 512-byte limit of a
  `CH_TRUST_WEBPKI` build, each the binding case for its bound as for
  `rsa`; both admitted digest lengths.

### Record layer and transport I/O

#### io

- **Harness:** `io` (slow)
- **Proves:** `io_read_record` is memory-safe and UB-free against a
  transport that returns anything at all, and a record it accepts lies
  wholly inside the caller's buffer. It writes no alert but the two
  `io.h` names: record_overflow with `CH_EPROTO`, and record_overflow
  or internal_error with `CH_ECAP`, by `ch_tls.limit_sent`. The recv
  stub honors no contract: it returns an arbitrary int and writes only
  the bytes it claims, up to what it was asked for. `cfg.buf_len`,
  `cap` and `limit_sent` take every value the bound allows, with `cap`
  at most `cfg.buf_len`.
- **Bound:** buffers ≤ 16 B.

#### io_send

- **Harness:** `io_send` (fast)
- **Proves:** `io_send_all` is memory-safe and UB-free against a send
  that returns an arbitrary int. Each send call starts at the first byte
  not yet moved and is handed every byte left, and a `CH_OK` means the
  send moved all n bytes.
- **Bound:** records ≤ 16 B.

#### record

- **Harness:** `record` (slow)
- **Proves:**
  - seal works across its contract and returns, rather than traps, over
    the whole direction state: any key, IV and sequence number, the
    saturation refusal included, and any claimed buffer size, from a
    separate buffer and in place at `out + REC_HDR`, where
    `ch_write_parts` copies a record's plaintext and `rec_seal` moves
    nothing;
  - `rec_open` stays safe on fully hostile bytes, into a separate buffer
    and in place in both shapes the shipped callers use: the plaintext
    `REC_HDR` bytes below the ciphertext, where `ch_read` opens a record
    in `cfg.buf`, and over the ciphertext, with a cap of the body's
    length, where `ch_read_in_place` opens it in the caller's input
    (docs/decisions.md 247).
- **Bound:** records ≤ 160 B.

#### record_suite

- **Harness:** `record_suite` (fast)
- **Build:** `SUITE=aesgcm`.
- **Proves:** `rec_dir_init_suite` and `rec_dir_update`, over each of the
  three suites, derive at the suite's hash and key length and keep the
  suite across a KeyUpdate, and one seal and one open run the AEAD the
  suite names. The seal runs at any sequence number and refuses exactly
  two kinds: the last one there is, where the next increment would wrap,
  and under AES-GCM every one at or past `REC_AES_GCM_RECORDS_MAX`, the
  most records one AES-GCM key seals (docs/decisions.md 78). The open
  runs under each suite into a separate buffer and in place in both
  shapes the shipped callers use, the plaintext `REC_HDR` bytes below the
  ciphertext and over it (docs/decisions.md 247). HKDF, the ChaCha20 AEAD
  and the AES-GCM traffic entries are stubbed to their contracts.
- **Bound:** records ≤ 16 B, secrets one hash long.

#### record_whole_len

- **Harness:** `record_whole_len` (fast)
- **Build:** `TRANSPORT=tcp-nonblocking`.
- **Proves:** `ch_tcp_record_len` and `ch_tcp_whole_len` read no byte
  outside `p[0..n)`, in a heap object exactly `n` bytes long, and answer
  exactly what `tcp_nonblocking.h` states for every byte `p` holds.
  `ch_tcp_record_len` answers 0 while the header is not whole, `REC_HDR`
  for a length field above 2^14 + 256, and the record's length otherwise.
  `ch_tcp_whole_len` answers the same, and 0 while the body that the
  header names is not whole. So every answer of `ch_tcp_whole_len` is 0 or
  a length from `REC_HDR` to `n`. `buf.c` is real.
- **Bound:** `n` ≤ 2^20 B. The longest record the calls frame is 16,645
  B, and neither call has a loop.
- **Not proved here:** the rest of `tcp_nonblocking_frame.c`, which
  [srv_tcp_nonblocking](#srv_tcp_nonblocking) proves.

#### writable_len

- **Harness:** `writable_len` (fast)
- **Proves:**
  - `ch_writable_len` is safe and free of UB for any `peer_limit`, any
    `key_update_pending` and any `cap`;
  - the value it returns is the most plaintext `ch_write` sends in `cap`
    bytes, with an answer to the peer's KeyUpdate pending and with none: the
    real `ch_write` hands `cfg.send` at most `cap` bytes for that much
    plaintext, and more than `cap` bytes for one byte more. `ch_write` is
    `ch_write_parts` over one part, and [write_parts](#write_parts)
    proves the loop over parts;
  - on the way, that `ch_write` seals no data record while an answer is
    pending, sends a KeyUpdate only then, and leaves none pending after a write
    of a byte or more (INV-55).

  `rec_seal`, `hspost_send_key_update` and `io_send_all` are stubbed to
  their contracts: a sealed record is `REC_OVERHEAD` bytes longer than
  its plaintext, which [record](#record) proves, a KeyUpdate is one
  record of `CH_KEY_UPDATE_RECORD_LEN` bytes that leaves no answer pending,
  and the stub send counts what it is handed. `wb_init` and `wb_bytes`
  are `proof/wbuf_length_stub.c`: `buf.c`'s lengths and checks, with no
  byte copied. The bytes are no property here, and [write_parts](#write_parts)
  proves the copy.
- **Bound:** the second claim at `cap` ≤ 1,630 B, three whole records
  of `CH_TX_PT` bytes, a KeyUpdate record and one byte, and
  `peer_limit` ≥ 63, the least a connected session holds, at the default
  `CH_TX_PT` of 512. The claim is an equality over a division, and at 16
  bits of `cap` a model of it returned no verdict in 600 s. `bin/unit`
  checks the value against `ch_write` for every `cap` up to three
  records, a KeyUpdate record and one byte at three limits, with an
  answer pending and with none, and at `SIZE_MAX`.
- **Not proved:** `tls.c`: `ch_connect`, `ch_read`, `ch_close` and
  `ch_export`, and `tlsi_config_ok`. Tests cover them. The one-suite
  build compiles no AES-GCM ceiling, so this harness reads none;
  [writable_len_suite](#writable_len_suite) proves the build that does.
  That no unsigned sum or product in `records_fill` and
  `fill_across_key_update` wraps is Lean's `recordsFill_fits` and
  `fillAcrossKeyUpdate_fits`, which that entry states.

#### write_parts

- **Harness:** `write_parts` (fast)
- **Proves:** for any three parts of 0 to 9 bytes in all, an empty one
  with or without a pointer, any record limit from 1 to 4 and any
  `key_update_pending`, `ch_write_parts` returns `CH_OK`, and:
  - the plaintexts of the records it seals, joined, are the parts
    joined, byte for byte;
  - every record holds 1 to limit bytes, and every record but the last
    holds limit, so the records are the ones `ch_write` cuts for the
    joined bytes;
  - a pending KeyUpdate goes out before the first data record, a write of
    a byte or more leaves none pending, and a write of none leaves
    `key_update_pending` as it was.

  `wb_bytes` is `proof/wbuf_byte_stub.c`, `buf.c`'s contract with one
  store per byte, so each copy from a part into `ch_tls.tx` is a
  bounds-checked read and write. CBMC's model of `buf.c`'s `memcpy` at a
  symbolic length into `ch_tls` took the formula past 6 GB, and the
  [buf](#buf) harness proves that `memcpy`. `rec_seal` is a stub that keeps each
  record's plaintext, and `hspost_send_key_update` and `io_send_all`
  are their contracts, as in [writable_len](#writable_len).
- **Bound:** 9 bytes in three parts, at limits of 1 to 4. No claim
  depends on a record's size, and those limits give a record of one byte,
  a part that ends inside a record, a part longer than a record and a
  record that holds all three parts. [writable_len](#writable_len)
  proves the lengths at the real limits, and `bin/unit` compares the wire
  bytes with `ch_write`'s at a limit of 63.
- **Not proved:** a list of more than three parts. The loop over parts
  holds no state but the part it reads and the bytes of it already
  copied, so a fourth part takes the paths a third one takes.

#### writable_len_suite

- **Harnesses:** `writable_len_suite` (fast), `writable_len_suite_any` (fast)
- **Build:** `SUITE=aesgcm`.
- **Proves:**
  - `writable_len_suite_any`: `ch_writable_len` is safe and free of UB
    for any `peer_limit`, any suite code point, any write sequence
    number, any `key_update_pending` and any `cap`, the path that counts a
    KeyUpdate included;
  - `writable_len_suite`: the value it returns is the most plaintext
    `ch_write` sends in `cap` bytes, the KeyUpdate record `ch_write`
    sends at an AES-GCM write key's ceiling or for a pending answer
    included: the real `ch_write` hands `cfg.send` at most `cap` bytes
    for that much plaintext, and more than `cap` bytes for one byte more;
  - on the way, what `ch_write` does at the ceiling: under AES-GCM it
    seals no data record at the key's last sequence number,
    `REC_AES_GCM_RECORDS_MAX - 1`, and returns with that last sequence
    number still free; it sends a KeyUpdate there or for a pending answer
    and at no other time, so under ChaCha20-Poly1305 for a pending answer
    alone; it seals no data record while an answer is pending, and leaves
    none pending after a write of a byte or more.

  The two claims sit in two harnesses because each costs a division, and
  in one formula they returned no verdict in 14 minutes.
- **Not proved by CBMC:** that no unsigned sum or product on the
  KeyUpdate path wraps. C defines unsigned wrap, so the checks this page
  lists do not look for it, and with `--unsigned-overflow-check`,
  `writable_len_suite_any` returned no verdict in 10 minutes, on 64 bits
  and on 32. [`spec/lean/Spec/TlsWrite.lean`](../spec/lean/Spec/TlsWrite.lean)
  proves it in Lean instead, over a model of `ch_writable_len`,
  `records_fill` and `fill_across_key_update` with one `let` per C local:
  - `recordsFill_fits`: for every width `w` of 15 bits or more, every
    `cap` below `2^w` and every limit from 1 to 16384, each sum and
    product `records_fill` computes is below `2^w`;
  - `fillAcrossKeyUpdate_fits`: when `buffer` is below the count
    `records_fill` returns for `cap`, each product and sum
    `fill_across_key_update` computes is at most `cap`, the value it
    returns included, for every count of records per key;
  - `writableLen_le_cap`: the value it returns is at most `cap`, at
    every limit, every `buffer` and every count of records per key,
    `SIZE_MAX` for a ChaCha20-Poly1305 key among them.

  15 bits is the least width the proofs need, because `limit +
  REC_OVERHEAD` is 16406 at the largest limit, and C gives every `size_t`
  16 bits or more. An unsigned value below `2^w` is exact in a `size_t` of
  `w` bits, so at every such width each C operation gives the value the
  model's matching `let` gives. The theorems are about the model. Two
  things tie it to the C: it has one `let` per C local, in the C's order,
  for a reader to check against `tls_write.c`; and
  `test/diff_writable_len.h` compares it with `ch_writable_len` at 64
  bits, in `bin/diff` at the default `CH_TX_PT` and in
  `bin/diff_webpki_aes`, which `make diff-webpki` builds under
  `-DCH_SUITE_AES_GCM` at `CH_TX_PT=16384`.
  `inv38-writable-len-last-record-no-overhead` is an edit to
  `records_fill` that `bin/diff` refuses.

  `rec_seal`, `io_send_all` and `hspost_send_key_update` are stubbed to
  their contracts: a sealed record is `REC_OVERHEAD` bytes longer than
  its plaintext and moves the sequence number on by one, and a KeyUpdate
  is one record of `CH_KEY_UPDATE_RECORD_LEN` bytes followed by the next
  key at sequence number 0, with no answer pending.
- **Bound:** `writable_len_suite` at `peer_limit` ≥ 63, `cap` up to three
  whole records of the session's own limit, a KeyUpdate record and one
  byte (1,630 B at `CH_TX_PT`), each of the three suites, every write
  sequence number below `REC_AES_GCM_RECORDS_MAX`, an answer pending and
  none, and a KeyUpdate count below 2^48 − 1. So `ch_write` turns at
  most four times, and the KeyUpdate falls before the first record,
  between two, or after the last whole one. A cap of three records of
  `CH_TX_PT` instead, the bound [writable_len](#writable_len) takes, lets
  `ch_write` turn 20 times at a limit of 63, and with the KeyUpdate term
  that formula returned no verdict in 10 minutes;
  `test/key_limit_cases.h` sweeps every cap up to three records at a
  limit of 63 against the real `ch_write`. A write here crosses the
  ceiling once at most, so no value here stops at the one KeyUpdate
  `ch_writable_len` counts (tls.h); `test/key_limit_cases.h` checks that
  value at `SIZE_MAX`, and the write at the KeyUpdate count's cap.

#### ch_fail

- **Harness:** `ch_fail` (fast)
- **Proves:** `ch_fail` keeps the contract `tls.h` states, for every
  session state and every description byte. A description that is not
  one of RFC 9846 §6.2's 26 error alerts returns `CH_EINVAL`, and a
  session that is not connected returns `CH_EPROTO`. Neither calls
  `tlsi_fail`, and neither changes the state. Every other call runs
  `tlsi_fail` once, with the description, and returns what it returned.
  The harness holds `tls_write.c`'s table to a second copy of the list,
  written from the AlertDescription enum (rfc9846.txt:3796-3823).
- **Bound:** none. `is_error_alert` reads 26 entries, and 27 unwinds
  its loop.
- **Not proved:** `tlsi_fail` itself, a stub here, which returns any of
  `CH_OK`, `CH_EIO` and `CH_ECAP` and marks the session failed.
  `bin/handshake_sequence_test` and `bin/tcp_nonblocking_loop_test`
  hold the alert it sends and the record the peer reads
  (docs/decisions.md 164).

### Client handshake

#### handshake

- **Harnesses:** `handshake_psk` (slow), `handshake_pin` (slow), `handshake_ca` (no launch line)
- **Proves:** the driver stays safe on any record stream: HelloRetryRequest
  restart, the state machine, and the flight's own arithmetic, in PSK
  and pinned-key mode. A raw or ca client holds a slot of its own
  (`docs/decisions.md` entry 257), and here `hca_select` answers 0 for
  every request, as for one that names no scheme of the slot. So the
  driver sends the empty Certificate, and
  [hsf_present](#hsf_present) proves the flight of a client that
  presents a chain. With that flight in this formula, symbolic
  execution did not end in an hour. The other `handshake_client_auth.c`
  calls are contract stubs (`proof/handshake_hca_stubs.h`), which the
  harnesses of [handshake_client_auth](#handshake_client_auth) prove.
  Record reading and message reassembly are stubbed
  to the contract [handshake_record](#handshake_record) proves, and the
  check before a key change, `hsr_check_record_end`, to the contract
  `handshake_record.h` states, so the driver meets both of its answers.
  Compiling them in multiplies this formula by the product of their loop
  bounds, beyond what any runner solves.
- **Bound:** 96 B receive buffer.
- **Not proved:** the ca-mode driver. It has a harness but no launch
  line; [epoch](#epoch) proves that arm's own arithmetic.

#### hsf_present

- **Harnesses:** `hsf_present` (fast), `hsf_present_quic` (fast)
- **Proves:** the last flight of a client that presents a chain,
  `handshake_flight_last.c` (`docs/decisions.md` entry 257):
  - `hsf_present_records` cuts the flight into records of the lesser of
    `HSF_RECORD_PT` and the peer's limit. Every record but the last is
    full, the last one holds the end of the Finished, and only that one
    goes to the driver marked last. The records carry the whole flight
    in as few records as the limit allows, and each fits `t->tx`;
  - `hsf_present`, in `hsf_present_quic`, hands the QUIC driver's writer
    the Certificate's head, its entry's prefix, the certificate, the
    entry's suffix and the CertificateVerify, in that order (RFC 9846
    §4.5.1 and §4.5.2);
  - the transcript takes each message once, in order. The
    CertificateVerify signs the transcript through the Certificate, and
    the Finished covers the CertificateVerify (RFC 9846 §4.4.4);
  - a failure returns the driver's code and alert, or a local code with
    internal_error. No record follows a failure, and a failed flight
    hands out no Finished;
  - each record's plaintext is wiped after its seal, and the Finished
    and the records' state are wiped on every return.
- **Bound:** a peer limit of 63 to 65,535, the floor
  [eeparse](#handshake-message-parsers) proves (RFC 8449 §4). A certificate of 1
  to 520 bytes, so the flight passes `HSF_RECORD_PT` and spans up to ten
  records. A CertificateVerify of 1 to 16 bytes.
- **Not proved:** the `handshake_client_auth.c` calls, the key schedule,
  `hsr_transcript_hash` and `rec_seal` are contract stubs, which
  [handshake_client_auth](#handshake_client_auth), [keysched](#keysched-keysched384),
  [handshake_record](#handshake_record) and [record](#record) prove.
  `memcpy` and `ct_wipe` are contract stubs too: each asserts its
  ranges and writes nothing, since CBMC writes each one as a byte update
  of the whole `hsf_records`, whose function pointers then lose their
  values. No property reads a byte they write.
  `bin/handshake_client_auth_test` and the loop tests hold the bytes.

#### handshake_record

- **Harness:** `handshake_record` (slow)
- **Proves:**
  - the record reader stays safe on any stream a peer can send:
    compaction, CCS tolerance, the no-data limit, in-place decryption, and
    reassembly across records;
  - a message it yields lies wholly inside `cfg.buf`, with a length that
    agrees with its own 3-byte header;
  - `hsr_transcript_hash` leaves the running transcript byte for byte as
    it found it.

  `io_read_record` and `rec_open` are stubbed to the contracts
  [io](#io) and [record](#record) prove.
- **Bound:** 12 B receive buffer, `CH_NO_DATA_RECORDS_MAX` 1.

#### transcript384

- **Harness:** `transcript384` (fast)
- **Proves:** the transcript's two hashes under `CH_HASH_SHA384`:
  `hsr_transcript_hash`, `transcript_hash_after` and the
  HelloRetryRequest restart `hsr_restart_transcript`, with `hash_len`
  free over 32 and 48 and both hashes stubbed to their contracts. Each
  read and the synthetic message stay inside buffers of the hash they
  name.
- **Bound:** the full domain.

#### hello_build

- **Harnesses:** `hello_build` (fast), `hello_build_webpki` (fast), `hello_build_suite` (fast)
- **Proves:**
  - the ClientHello builder writes nothing outside the caller's buffer
    at any capacity, for every cookie and every PSK identity of at most
    `CH_TICKET_ID_MAX` bytes, and returns either zero or a length that
    fits;
  - at `CH_HELLO_MAX` the build always succeeds for those inputs, so the
    constant `handshake.c` asserts `CH_TX_STAGE` against is sufficient,
    not merely plausible. The proof assumes an identity of at most
    `CH_TICKET_ID_MAX` bytes, and every client entry's configuration
    check is what makes that true: `psk_id_len_ok` in `tls.c` and
    `quic_config.c`, and `ticket_shape_ok` under `TRUST=webpki`, refuse
    any other length (INV-14). So the drivers' branches for a first or
    retry hello that does not fit are unreachable for every accepted
    configuration (`docs/decisions.md` entry 84);
  - `hello_build_webpki` is the same harness under `-DCH_TRUST_WEBPKI`,
    with the server_name extension over any hostname, the ALPN extension
    over any offer, and the five signature schemes, which a resuming
    hello carries beside the ticket too. It covers both key shares, the
    one secp256r1 share of a retry hello, and, under `require_pq`, the
    hybrid one alone, against that build's `CH_HELLO_MAX` of 2,396.
    There the bound is tight: the assertion moved to `CH_HELLO_MAX - 1`
    fails.
  - `hello_build_suite` is the same harness under `-DCH_TRUST_WEBPKI
    -DCH_SUITE_AES_GCM`: cipher_suites in `suite.h`'s default order or
    as a caller's list of 1 to `SUITE_HELD_COUNT` code points of any
    value (`docs/decisions.md` entry 80), and a ticket whose binder is
    SHA-256's or SHA-384's, against that build's `CH_HELLO_MAX`, where
    the bound is tight too. A probe that asserts no hello over a
    three-suite list is built fails, and so does one for a SHA-384
    binder, so both arms are reached.
- **Bound:** capacity ≤ `CH_HELLO_MAX`, identity ≤ 320 B, cookie ≤
  128 B, hostname ≤ 253 B, 8 ALPN names ≤ 32 B each, 3 cipher suites.
- **Not proved:** that `pre_shared_key` is the last extension.
  `test/session_cfg_tests.h` and `test/webpki_session_cases.h` test it.
  The assertion over the hello's last bytes gave kissat a formula that
  returned no verdict in nine minutes at 5.7 GB.

#### key_share

- **Harnesses:** `key_share` (fast), `key_share_webpki` (fast)
- **Proves:**
  - the `KEX=pq` arm of the ServerHello key_share parser is safe on any
    extension bytes. On acceptance it records the hybrid group
    (`info.group == CH_GROUP_X25519MLKEM768`, the value `ch_tls.group`
    reports and `ch_cfg.require_pq` compares) and returns a whole
    readable ML-KEM ciphertext inside the bytes it consumed. That is the
    contract [hybrid_secret](#hybrid_secret) assumes, so this proof
    discharges that assumption.
  - `key_share_webpki` builds the same harness under
    `-DCH_TRUST_WEBPKI`. There the arm also accepts a ServerHello
    selecting x25519, whose share that build's hello carries beside the
    hybrid one, and one selecting secp256r1, whose share its retry hello
    carries. An x25519 share is exactly the group, the length and 32
    bytes, with no ciphertext pointer; a secp256r1 share is the group,
    the length and the 65-byte point, which the pointer spans inside the
    consumed bytes. There a HelloRetryRequest key_share may name
    secp256r1 and no other group; under `-DCH_KEX_PQ` every one is
    refused.
- **Bound:** extension ≤ 1,132 B, the full hybrid share.
- **Not proved:** that `ch_cfg.require_pq` refuses an x25519 selection.
  That is `hsf_accept_server_hello`'s check, which
  `bin/webpki_session_test` tests.

#### handshake_groups

- **Harness:** `handshake_groups` (fast)
- **Proves:** the `TRUST=webpki` client's three-group rules,
  `handshake_groups.c`, stay safe over any configuration and every
  verdict their primitives return, and do what `handshake_groups.h`
  states:
  - a retry naming no group is taken exactly when it carries a cookie;
  - a retry naming secp256r1 is refused under `require_pq`, and
    otherwise records the group, draws the P-256 key pair and wipes the
    first hello's x25519 and ML-KEM key pairs;
  - a ServerHello may select secp256r1 exactly when a retry named it;
  - the P-256 secret runs over the scalar and the server's point, and
    wipes the scalar on both exits;
  - a refused exchange leaves no byte of the secret (INV-3, INV-17).

  The P-256 exchange, x25519 and `ch_rand_bytes` are stubbed to their
  contracts, as in [srv_kex](#srv_kex).
- **Bound:** every configuration and verdict.

#### Handshake message parsers

- **Harnesses:** `handshake_parser` (fast), `handshake_parser_suite` (fast), `eeparse` (fast), `certparse` (fast), `certrequest` (fast), `certrequest_mldsa` (fast), `eeparse_webpki` (fast), `eeparse_alpn` (fast), `certparse_webpki` (fast)
- **Proves:**
  - the ServerHello, EncryptedExtensions, Certificate and
    CertificateVerify parsers stay safe on hostile bytes, and the
    certificate list and signature slices they hand back lie inside the
    message;
  - `certrequest` proves the CertificateRequest parser safe on any body
    of up to 64 bytes, which holds 16 extensions, that it names decode_error, illegal_parameter or
    missing_extension on every refusal, and that a request it accepts
    has an empty context. Its report names only the schemes this
    client's object signs with: in `certrequest_mldsa`, a
    `PROFILE=cnsa2` raw-mldsa client, that is mldsa87 alone;
  - the `_webpki` harnesses prove the `TRUST=webpki` arms, the empty
    server_name acknowledgement and the three CertificateVerify schemes,
    and `certparse_webpki` also proves that an accepted scheme is one of
    those three;
  - the three `eeparse` harnesses also prove the EncryptedExtensions
    alert contract. The parser keeps the caller's seeded alert or writes
    unsupported_extension. A `TRUST=webpki` arm may also write
    decode_error and illegal_parameter, the second for an ALPN name or a
    server certificate type outside the offer. The parser writes no
    other alert;
  - `eeparse` and `eeparse_webpki` also prove the record limit
    contract: the parser keeps the caller's `peer_limit`, or lowers it
    to the peer's record_size_limit less the inner type byte, which RFC
    8449 §4 floors at 64. So a driver that cuts records by the limit
    reads 63 or more;
  - `eeparse_webpki` also proves that an accepted server certificate
    type is the caller's seed or one the offer holds;
  - `eeparse_alpn` proves the ALPN arm where it lives, over one
    extension body rather than a whole message. Against an offer of up
    to 8 protocol names of up to 32 bytes, every byte and every length
    symbolic, an accepted body names a protocol the offer holds, a
    refused one leaves the caller's `CH_ALPN_NONE`, and the alert is the
    caller's seed or one of the arm's two. Driving that offer through
    the whole extension loop multiplies the two bounds and returned no
    verdict in 21 minutes, so the loop around the arm is
    `eeparse_webpki`'s, at its 256-byte message with an empty offer;
  - `handshake_parser_suite` is `handshake_parser` in the `SUITE=aesgcm
    TRUST=webpki` client, and also proves that an accepted ServerHello
    or retry carries ChaCha20, AES-128-GCM or AES-256-GCM, the three
    suites that client offers.
- **Bound:** messages ≤ 256 B; the ALPN arm, one extension body ≤ 40 B
  against 8 names ≤ 32 B each.
- **Not proved here:** the `KEX=pq` key_share arm. The 256-byte bound
  cannot hold a hybrid key_share, so [key_share](#key_share) drives that
  arm instead.

#### epoch

- **Harness:** `epoch` (fast)
- **Build:** a ca mode.
- **Proves:** the revocation epoch's two rules, which nothing else
  checks:
  - `epoch_check`'s verdict always matches the status it reports;
  - `hsa_epoch_commit` never lowers the stored epoch. A commit that
    moved backwards would let a replayed certificate undo a bump.
- **Bound:** any stored epoch and any leaf epoch ≤ `CH_EPOCH_MAX`, the
  range `ch_connect` and the certificate parser admit.
- **Not proved:** the ca arm's whole driver, which does not converge
  ([#37](https://github.com/c4milo/chapulin/issues/37)). The record
  reading it leaves out is [handshake](#handshake)'s.

#### certverify_webpki

- **Harness:** `certverify_webpki` (fast)
- **Proves:** the `TRUST=webpki` CertificateVerify arm of
  `handshake_auth.c`, over every signature scheme value and every leaf
  key family:
  - a signature is passed to a verifier only under the scheme the leaf
    key's family can produce;
  - the verifier that runs is that family's own;
  - the signed content takes SHA-384 for a P-384 leaf and SHA-256 for
    every other.

  The record reader, the two hashes and the three verifiers are stubs
  the harness defines, each asserting what the arm passes it.
  `handshake_record`, `sha256`, `sha512` and the three verifier
  harnesses prove them.
- **Bound:** CertificateVerify messages ≤ 12 B, leaf keys ≤
  `CH_WEBPKI_KEY_MAX`.
- **Not proved:** whether a signature is genuine.
  `test/webpki_auth_test.c` tests that over real chains and real
  signatures. Nor the bytes of the signed content, which the stubbed
  hashes never read: the differential compares their digest with the
  spec's (see [The differential oracle](#the-differential-oracle)).

#### certverify_client

- **Harness:** `certverify_client` (fast)
- **Build:** a server role beside `TRUST=webpki`.
- **Proves:** the three calls a server checks a client's
  CertificateVerify with (`handshake_auth.c`, docs/decisions.md 257),
  over every key family byte, both transcript hash lengths and any
  signature bytes:
  - `hsa_leaf_scheme` names the one scheme of the leaf key's family;
  - `hsa_hash_client_signed_content` takes SHA-384 for a P-384 leaf and
    SHA-256 for every other;
  - `hsa_verify_leaf_signature` runs the verifier of that family and no
    other.
- **Bound:** as [certverify_webpki](#certverify_webpki), whose stubs it
  runs over.
- **Not proved:** whether a signature is genuine, and the bytes of the
  signed content. `bin/srv_client_auth_test` signs a client's content
  with a real key, and a signature over the server's context string
  fails there.

#### handshake_post

- **Harness:** `handshake_post` (slow)
- **Proves:** the post-handshake parser stays safe on hostile decrypted
  bytes and consumes no more than its input, hands `on_ticket` no
  ticket whose `ticket_lifetime` is 0, rekeys on a KeyUpdate only
  when it is the last message of its input, the one RFC 9846 §5.1 lets
  precede a key change (INV-39), and writes no alert but two, each only
  on a failure: decode_error for a message that does not parse (§6) and
  illegal_parameter for a request_update neither 0 nor 1 (§4.7.3,
  INV-14). From any `key_update_run`, `key_update_pending` and
  `send_epochs` it also proves the run limit and the answer (INV-55):
  the parser seals and sends nothing; a rekey moves the read direction
  alone and adds one to a run below `CH_KEY_UPDATE_RUN_MAX`; the
  KeyUpdate after a full run returns `CH_KEY_UPDATE_LIMIT` with the
  caller's unexpected_message and rekeys nothing; the limit refuses only
  a KeyUpdate that the other refusals admit, one byte long with
  request_update 0 or 1, the last five bytes of the input; and an answer
  comes to be pending only after a rekey below the sender's epoch cap.
- **Bound:** messages ≤ 128 B.

#### handshake_client_auth

- **Harnesses:** `hca` (fast), `hca_chain` (fast), `hca_head` (slow), `hca_rsa` (fast), `hca_ecdsa` (fast), `hca_chain_rsa` (fast), `hca_chain_ecdsa` (fast), `hca_mldsa` (fast), `hca_chain_mldsa` (fast)
- **Proves:** the calls of `handshake_client_auth.c`, a client's own
  certificate (`docs/decisions.md` 257), read and write only inside their
  own buffers and commit no undefined behavior, over each identity slot
  the object holds, unconstrained, and either value of `on_record_out`.
  A `TRUST=webpki` object holds both slots. A raw or ca client holds the
  slot of its TRUST value's algorithm alone (`srv_cfg_types.h`), and the
  six harnesses of a raw client build `hca` and `hca_chain` under the
  defines of `TRUST=raw-rsa`, `TRUST=raw-ecdsa` and `PROFILE=cnsa2
  TRUST=raw-mldsa`. A ca client holds the same slot as the raw client of
  its algorithm, so they cover it too. `hca_head`
  reads no field a slot sets, so its proof covers every object.
  - `hca_chain` runs `hca_config_ok` over a chain of up to 255
    certificates, each of unconstrained length, so the sums in
    `chain_total` cannot wrap.
  - `hca_head` runs `hca_certificate_head` over the same domain, with a
    chain that is not NULL, as its contract requires. It answers 0 or 1,
    and a head that it writes states a length that its 3-byte field
    holds. After a written head, `hca_entry_prefix`'s CH_ASSERT holds for
    any entry, as `put_certificate` calls it. Each sum of the chain is in
    a formula of its own: a formula with both sums did not end in 300 s
    at 32 certificates.
    `hca_certificate_head` refuses a chain that does not fit by itself,
    and `bin/handshake_client_auth_test` holds the two calls to one
    answer at the boundary.
  - `hca` proves that `hca_select` names a scheme only when the request
    offered it and its slot is provisioned and held, the ECDSA slot
    first. It
    then runs `hca_write_certificate_verify` in every buffer up to
    `HCA_CERTIFICATE_VERIFY_MAX`. A message it writes fits the buffer and
    states the scheme and the signature's length, and a refusal leaves
    `*out_len` 0 and internal_error. Of the slot rule, the signers rely on
    the key lengths alone, so this formula assumes them, and `hca_chain`
    proves the rule.

  The signers, the ECDSA key test, the hash of the signed content and
  `ch_rand_bytes` are contract stubs, as in [srv_auth](#srv_auth). The
  RSA key test is inline in `rsa_sign.h` and runs as written. In
  `hca_mldsa` the stubs are `mldsa87_sign`, which requires the slot's
  two lengths, an empty context and a buffer of 4,627 bytes, and may
  refuse, and `hsa_client_signed_content`, which writes up to
  `HSA_SIGNED_CONTENT_MAX` bytes. A refusal there leaves `*out_len` 0 and
  internal_error too. `hca_mldsa` also links a contract of `ct_wipe` in
  place of `proof/ct_wipe_stub.c`: the bytes are writable, and the call
  leaves them unknown. A refused buffer is up to 4,635 bytes, and the loop
  over a buffer of unknown length did not fit 12 GB. So that proof does not
  show the zeros of a refused buffer, which `bin/cnsa2_test_mldsa` checks.
  The contract records the length of each wipe, and `hca_mldsa` proves
  the writer's wipes: rnd's 32 bytes before the draw and after the
  signature, the content's buffer, and the whole buffer of a refusal.
- **Bound:** the full domain at `TRANSPORT=tcp-nonblocking`. The QUIC
  arm reads `on_crypto_out` in the same way, and the blocking arm reads
  no field.
- **Not proved:** that a signature is correct, that `hca_config_ok` and
  `hca_certificate_head` give one answer for one slot, and the order of
  the flight.
  `handshake_flight_last.c` writes the flight, and
  `bin/handshake_client_auth_test` and the loop tests hold it (INV-89).
  Under `PROFILE=cnsa2`, `bin/cnsa2_test_mldsa`, `bin/cnsa2_test_ca_mldsa`
  and `bin/cnsa2_tcp_nonblocking_mldsa` verify the ML-DSA-87 signature
  and the content it covers.

### Server

Every harness in this group builds the server role (`-DCH_ROLE_SERVER`).

#### srv_accept

- **Harness:** `srv_accept` (fast)
- **Proves:** `ch_srv_accept` and `ch_srv_check` stay safe over an
  unconstrained `ch_cfg`: every pointer NULL or live, every length any
  `size_t`, an ALPN offer at `CH_ALPN_MAX` names of `CH_ALPN_NAME_MAX`
  bytes. `srv_handshake` drives the flight in one order:
  - a configuration it refuses runs no handler and leaves a dead
    session;
  - a handshake that fails after a handler ran wipes the record keys
    and leaves a dead session;
  - only a flight that got as far as `srv_complete` answers `CH_OK`.

  The flight runs only under a `cookie_key` that is set and not all
  zero, a `ticket_key` that is NULL, or neither all zero nor the bytes
  of `cookie_key` (`docs/decisions.md` entry 139), and a
  `ticket_key_previous` that is NULL, or beside a `ticket_key` and none
  of all zero, the bytes of `cookie_key` and the bytes of `ticket_key`
  (entry 220). It runs only under no group list, or a list of 1 to 4
  code points of groups the build holds (entry 260).
- **Bound:** ALPN offers ≤ 8 names of ≤ 32 B. A group list holds up to
  5 code points of any value. Each server key holds
  zeros and one byte of any value, its last. `keys_ok` reads the key
  bytes through `ct_memeq` alone, which [ct](#ct) proves equal to a plain
  comparison, so that byte gives each answer `keys_ok` can give. Keys of
  32 bytes of any value reached the same locations, and the proof took
  over 300 s on the runner.
- **Not proved:** any message this server writes. The fourteen
  `srv_flight.h` handlers, `srv_resume.h`'s ticket call, `srv_auth.h`'s
  three entry points, `handshake_record.h`'s check before a key change,
  `rec_seal` and `io_send_all` are contract stubs the harness defines.
  [srv_flight](#srv_flight) is where those handlers are real.

#### srv_accept_client_auth

- **Harness:** `srv_accept_client_auth` (fast)
- **Build:** a server role beside `TRUST=webpki`.
- **Proves:** what [srv_accept](#srv_accept) proves, in the object
  whose server asks its client for a certificate (docs/decisions.md
  257), over any client-certificate mode. Also, by stubs that count
  whose turn it is (INV-86):
  - the driver calls `srv_send_certificate_request` once, inside the
    server's flight and before the server's Certificate, in every
    handshake that asks;
  - it reads the client's Certificate first after the flight of a
    handshake that asked, and never in one that did not;
  - it reads a CertificateVerify after a Certificate that carried a
    list, and no other;
  - it reads the client's Finished only after those.
- **Bound:** as [srv_accept](#srv_accept).
- **Not proved:** as [srv_accept](#srv_accept). `srv_client_auth.h`'s
  calls are contract stubs too, and [srv_client_auth](#srv_client_auth)
  is where they are real. So are `hca_slots_empty` and `hca_config_ok`,
  the rules of a client's own certificate that a server configuration
  must leave unset, and
  [handshake_client_auth](#handshake_client_auth) is where they are
  real.

#### srv_kex

- **Harness:** `srv_kex` (fast)
- **Proves:** the server's key exchange, `srv_kex.c`, stays safe over
  any groups and shares a parsed ClientHello reports, any set of groups
  the caller leaves out, and every verdict its two primitives return,
  and computes what `srv_kex.h` states:
  - ML-KEM-1024 whenever the client listed it, X25519MLKEM768 when it
    listed the hybrid and not ML-KEM-1024, x25519 when it listed x25519
    and neither ML-KEM group, and secp256r1 only when it listed none of
    the others (`docs/decisions.md` 179), where a group the set leaves
    out counts as one the client did not list (`docs/decisions.md` 260);
  - bits of the groups left out, written by `srv_kex_begin`, that are
    0 for no list and the groups the build holds that a list
    `srv_config_ok` admits does not name;
  - an x25519 share that is `h->pub`;
  - a hybrid share that is the ciphertext and then `h->pub`,
    encapsulated at rank 3 to the key the hello carried;
  - an ML-KEM-1024 share that is the 1,568-byte ciphertext,
    encapsulated at rank 4 to the key the hello carried;
  - a secp256r1 share that is the point the key generation wrote, drawn
    only after the client's point passed its check;
  - a refused encapsulation key that keeps no ML-KEM secret, and a
    refused client point that draws no key;
  - input keying material that is the ML-KEM secret and then the x25519
    one, computed against the x25519 value that ends the client's share,
    which is RFC 10024's order, the ML-KEM-1024 secret alone with no
    x25519, or the P-256 secret of the scalar and the client's point;
  - on both exits, a wiped ML-KEM secret, P-256 scalar and x25519 key
    pair, with the whole 64-byte secret wiped on a refusal (INV-3,
    INV-17).
  - a key pair whose scalar `srv_kex_begin` draws into `h->priv` and
    whose public value `x25519_base` computes from it into `h->pub`.

  ML-KEM, x25519, the P-256 exchange and `ch_rand_bytes` are stubbed to
  their contracts, as in [hybrid_secret](#hybrid_secret).
- **Bound:** every group and share a hello can report, every set of
  groups left out, and every list of 1 to 4 code points of held groups.

#### srv_select_suite

- **Harness:** `srv_select_suite` (fast)
- **Proves:** `srv_first_offered_suite`, the walk a `SUITE=aesgcm`
  server runs over its suite order. Over every offer of the three suites
  and every order of up to three code points, the suite it names is
  offered, held, in the order, and the first such; and it names none
  when no suite in the order is offered.
- **Bound:** the full domain.

#### srv_select_runtime

- **Harness:** `srv_select_runtime` (fast)
- **Build:** `ROLE=server SUITE=aesgcm` as a host object
  (`-DCH_CPU_RUNTIME`).
- **Proves:** `suite_session_default`, the order a session offers or
  prefers when its caller names none, is ChaCha20 alone for every 32-bit
  `ch_cfg.cpu` without `CH_CPU_CONSTANT_TIME_AES`, and the build's default
  order for every value with it; and `srv_first_offered_suite` over it,
  from any offer of the three suites, names no suite `suite_runs_here`
  refuses for the session (`docs/decisions.md` entries 81 and 89).
- **Bound:** the full domain.

#### srv_parser_walk

- **Harness:** `srv_parser_walk` (slow)
- **Proves:** the ClientHello walk in `srv_parser.c` stays safe and free
  of UB over any message, every byte and the length symbolic, with each
  reader stubbed to its contract:
  - an accepted hello carried supported_versions and satisfies each rule
    `check_required` states;
  - a refused one names one of the five alerts `srv_parser.h` lists.

  What each reader writes is [srv_parser_ext](#srv_parser_ext)'s. The
  duplicate check and the frozen digest's walk run real inside it, and
  never over more extensions than `SRV_CLIENT_HELLO_EXT_MAX`, which the
  harness takes at 4 (`docs/decisions.md` 59). SHA-256 is a stub that
  keeps no context. The session's `ch_cfg.cpu` is unconstrained, and a
  harness compiles the portable path, which reads no value
  (`docs/decisions.md` 149).
- **Bound:** messages ≤ 64 B, five empty extensions after the head, one
  past the harness's bound.
- **Tested past the bound:** `fuzz/fuzz_srv_client_hello.c`, which the
  nightly runs, drives the whole parser, readers and real SHA-256
  included, over inputs of any length. On a hello the parser accepts it
  traps unless each range the parser returns lies inside the input, the
  binders list ends the body at `truncated_len`, and the ALPN name it
  selected is one of the offer's.

#### srv_parser_ext

- **Harnesses:** `srv_parser_ext` (fast), `srv_parser_ext_mldsa` (fast)
- **Defines:** `srv_parser_ext_mldsa` runs under `CH_SIGN_MLDSA`, where
  the signature_algorithms reader sets the mldsa87 bit too
  (docs/decisions.md 180).
- **Proves:** every reader of `srv_parser_ext.c` stays safe and free of
  UB over an unconstrained extension body, any extension type and any
  offset the walk can hand it, and each answers `CH_OK` or `CH_EPROTO`.
- **Bound:** bodies ≤ 24 B.

#### srv_alpn

- **Harness:** `srv_alpn` (fast)
- **Proves:** `srv_alpn_ask` and `srv_alpn_mismatch` (`srv_alpn.c`) stay
  safe and free of UB over any client list, whatever its bytes, and over
  every answer a caller's `choose_alpn` can give (docs/decisions.md 258,
  INV-83):
  - the session asks its caller once, or not at all where the caller set
    no `choose_alpn` or the hello carries no ALPN extension;
  - a choice it takes is a name of 1 to `CH_ALPN_NAME_MAX` bytes that
    stands in the client's list behind a length byte of its length, and
    the session's list is then that one protocol;
  - a refusal, a choice the client did not list and no choice each leave
    the session's list empty, with the alert `srv_alpn.h` names.
- **Bound:** lists ≤ 12 B. A list of 40 bytes, which holds a name of
  `CH_ALPN_NAME_MAX` bytes, did not converge in 10 minutes.
- **Not proved:** the pair at `CH_ALPN_NAME_MAX`. `bin/srv_flight_test`
  holds it: a listed name of 32 bytes is a choice, and one of 33 is not.

#### srv_client_auth

- **Harnesses:** `srv_client_auth` (fast), `srv_client_auth_no_webpki` (fast)
- **Build:** `srv_client_auth`: a server role beside `TRUST=webpki`,
  which holds both arms of decision 257. `srv_client_auth_no_webpki`: a
  server role with no trust mode, which holds the device arm alone.
- **Proves:** the handlers of a server that asks its client for a
  certificate (`srv_client_auth.c`, docs/decisions.md 257, INV-86) are
  memory safe and free of UB over any message, any configuration and
  any verdict of the calls they make. Also:
  - `srv_client_auth_config_ok` takes a server that asks for nothing
    only with no field of either arm and no buffer. It takes a server that
    asks only under one of the two modes, with no buffer or one of
    `cfg.buf_len` bytes or more, and with one arm. The host arm is an
    anchor and no field of the device arm, with CRLs only beside a scope,
    and a scope only beside CRLs that `webpki_crls_ok` takes
    (docs/decisions.md 262). The device arm is a configuration that
    `srv_client_device_config_ok` took, with no anchor and no CRL;
  - `srv_send_certificate_request` builds, sends and hashes nothing in a
    handshake that does not ask. In one that asks it builds the request
    with the five schemes of the host arm or with the schemes that
    `srv_client_device_schemes` gave, hashes it once, whole, and then
    sends it once;
  - `srv_read_client_certificate` answers `*presented` 1 only after the
    check of the server's arm accepted the list: the walk, and under a
    scope `webpki_check_client_crls` on the path that the walk accepted,
    or `srv_client_device_verify_chain`. It answers 0 only for an empty
    list where no certificate is required. It adds the message to the
    transcript once on `CH_OK` and never on an error, and an error
    leaves `*presented` and records no client;
  - the entries that the check read go to the buffer the caller gave, and
    a client with no certificate leaves that buffer with no certificate;
  - `srv_read_client_certificate_verify` answers `CH_OK` only after the
    verifier of the server's arm took the body: the scheme of the leaf's
    key and a signature that verified, or
    `srv_client_device_verify_signature`. Only then it records the
    client and the scheme and adds the message to the transcript;
  - `ch_client_auth` answers `CH_OK` for a connected session that
    recorded a client and for no other, and a refusal writes nothing. It
    reports what matched, the hash of the leaf's key, and the index of
    the anchor or of the pin that matched, with 0 for the other index.
- **Bound:** messages ≤ 24 B, 2 anchors, 2 CRLs and the SHA-256
  transcript.
- **Not proved:** that a chain or a signature is valid. `hsr_next_msg`,
  `hsr_transcript_hash`, `webpki_verify_client_chain`, `webpki_crls_ok`,
  `webpki_check_client_crls`,
  `peer_chain_keep`, `peer_chain_keep_none`,
  `hsp_parse_certificate_verify`, the three `handshake_auth.h` calls,
  the five `srv_client_auth_device.h` calls,
  `srv_build_certificate_request`, `srv_out_sealed` and the transcript's
  `sha256_update` are contract stubs. [webpki_client_chain](#webpki_client_chain),
  [peer_chain](#peer_chain), [certverify_webpki](#certverify_webpki)
  [srv_message](#srv_message), [webpki_crl](#webpki_crl),
  [webpki_crl_check](#webpki_crl_check) and
  [srv_client_auth_device](#srv_client_auth_device) prove what the stubs
  state. `bin/srv_client_auth_test`, `bin/srv_client_device_test` and
  `test/e2e.sh` run whole handshakes.

#### srv_client_auth_device

- **Harnesses:** `srv_client_auth_device` (fast), `srv_client_auth_device_host` (fast)
- **Build:** a server role outside `PROFILE=cnsa2`. The second harness
  compiles the same file under a host server's defines, where the arm
  takes a client's ML-DSA-87 key beside the other two algorithms
  (docs/decisions.md 297).
- **Proves:** the device arm of a server that asks its client for a
  certificate (`srv_client_auth_device.c`, docs/decisions.md 257,
  INV-86) is memory safe and free of UB over any configuration, any
  pins and any verdict of the calls it makes. Also:
  - `srv_client_device_unset` answers 1 exactly for a configuration
    with no CA key, no key length, no algorithm, no pin, no pin count
    and no buffer of the client's leaf;
  - `srv_client_device_config_ok` answers 1 exactly for a CA key, pins
    or both, beside a buffer of the client's leaf. A CA key is 64 B under ECDSA P-256, 256 to 384 B in whole
    words of 8 B with an odd last byte under RSA-PSS, or in a host server
    2,592 B under ML-DSA-87, beside a buffer that holds two entries at
    the algorithm's cap. Pins have a count of 1 or more. The rule reads
    the key's last byte only for a length it admits;
  - `srv_client_device_schemes` writes the scheme of each algorithm
    where the server holds a pin, mldsa87 first in a host server, then
    ECDSA P-256 and RSA-PSS. Otherwise it writes the scheme of the CA
    key's algorithm alone;
  - `srv_client_device_verify_chain` answers `CH_OK` two ways and no
    other. A pin holds the hash that `x509_client_read_leaf` gave and
    `x509_client_read_key` took the leaf's key: the session then
    reports that pin, the first that holds the hash, and one entry. Or
    no pin holds the hash and `x509_verify_client_leaf` took the list
    under the configuration's CA key and algorithm: the session then
    reports the CA key and 1 or 2 entries. The reader and the verifier
    get the session's `ch_cfg.cpu` in `srv_client_auth_device_host`, and
    0 in the device object (`docs/decisions.md` 334). A list that the reader
    refuses is compared with no pin and is given to no verifier. Every
    error leaves what the session reports;
  - `srv_client_device_verify_signature` answers `CH_OK` only for a
    body that is one scheme and a signature that fills the rest, whose
    scheme the request listed and the leaf's key produces, and whose
    signature the verifier of the leaf's algorithm took. ECDSA P-256 and
    RSA-PSS take the digest of the signed content. ML-DSA-87 takes the
    session's transcript hash, and no digest precedes it. It calls that
    verifier once and the others never, and it writes `*scheme` on
    `CH_OK` alone.
- **Bound:** 3 pins, a list ≤ 16 B, a body ≤ 12 B. `buf.c` and `ct.c`
  are real, so the compare of a pin is the code's own.
- **Not proved:** that a chain or a signature is valid.
  `x509_client_read_leaf`, `x509_client_read_key`,
  `x509_verify_client_leaf`, `p256_ecdsa_verify`, `rsa_pss_verify`,
  `srv_mldsa_verify_client` and `srv_hash_client_signed_content` are
  contract stubs.
  [x509_client_read](#x509_client_read) and [x509_client](#x509_client)
  prove what the first three state. `bin/srv_client_device_test` runs
  whole handshakes under a CA key of each algorithm, under pins and
  under both. `bin/diff_x509_client` holds
  `srv_client_device_verify_chain`, over the real readers and the real
  verifier, to `Spec/X509Client.lean`'s `verify`
  ([What `make diff` runs](#what-make-diff-runs)). Its theorems
  `verify_pin` and `verify_caKey` state the two ways to pass: the pin is
  the SHA-256 of the SubjectPublicKeyInfo the leaf carries, or
  `Spec.X509.parse` accepts the list under the CA key with the client's
  purpose and no pin names the leaf. In a host server,
  `bin/srv_client_mldsa_host_test` holds each rule of the ML-DSA-87 key
  at its boundary, on certificates and signatures that the test-only
  signer makes. `bin/diff_srv_client_mldsa_host` holds
  `srv_client_device_verify_chain` to `verifyHost`, which reads an
  ML-DSA-87 key after the other two. Its theorems `verifyHost_pin` and
  `verifyHost_caKey` state the same two ways to pass.

#### srv_client_auth_mldsa

- **Harness:** `srv_client_auth_mldsa` (fast)
- **Build:** the server of `PROFILE=cnsa2`.
- **Proves:** the device arm of that server (`srv_client_auth_mldsa.c`,
  docs/decisions.md 257, INV-86) is memory safe and free of UB over any
  configuration, any pins and any verdict of the calls it makes. Also:
  - `srv_client_device_unset` answers 1 exactly for a configuration
    with no CA key, no key length, no pin, no pin count and no buffer of
    the client's leaf;
  - `srv_client_device_config_ok` answers 1 exactly for a CA key, pins
    or both, beside a buffer of the client's leaf. A CA key is 2,592 B beside a buffer that holds two entries
    at `CH_X509_DEFAULT_MAX_MLDSA`: 15,656 B in a TCP object and 15,634 B
    in a QUIC one. Pins have a count of 1 or more;
  - `srv_client_device_schemes` writes mldsa87 alone;
  - `srv_client_device_verify_chain` answers `CH_OK` two ways and no
    other. `x509_client_read_key` took the leaf's key and a pin is that
    whole key: the session then reports that pin, the first that is the
    key, and one entry. Or no pin is the key and `x509_verify_client_leaf`
    took the list under the configuration's CA key: the session then
    reports the CA key and 1 or 2 entries. The reader and the verifier
    get the session's `ch_cfg.cpu` (`docs/decisions.md` 334). A list that
    the reader refuses is compared with no pin and is given to no verifier.
    Every error leaves what the session reports;
  - `srv_client_device_verify_signature` answers `CH_OK` only for a
    body that is one scheme and a signature that fills the rest, whose
    scheme is mldsa87, and whose signature `srv_mldsa_verify_client` took
    under the leaf's key over the session's transcript hash. It writes
    `*scheme` on `CH_OK` alone.
- **Bound:** 2 pins of 2,592 B, a list ≤ 16 B, a body ≤ 12 B. `buf.c`
  and `ct.c` are real, so the compare of a pin is the code's own, over
  all 2,592 B.
- **Not proved:** that a chain or a signature is valid.
  `x509_client_read_leaf`, `x509_client_read_key`,
  `x509_verify_client_leaf` and `srv_mldsa_verify_client` are contract
  stubs. [x509_client_read](#x509_client_read) and
  [x509_client](#x509_client) prove what the first three state.
  `bin/srv_client_mldsa_test` runs each call on certificates and
  signatures that the test-only signer makes, and
  `bin/diff_srv_client_mldsa` holds `srv_client_device_verify_chain`,
  over the real readers and the real verifier, to
  `Spec/X509Client.lean`'s `verifyMldsa`
  ([What `make diff` runs](#what-make-diff-runs)). Its theorems
  `verifyMldsa_pin` and `verifyMldsa_caKey` state the two ways to pass.

#### srv_parser_frozen

- **Harness:** `srv_parser_frozen` (slow)
- **Proves:** the frozen digest a HelloRetryRequest cookie carries
  (`docs/decisions.md` 59):
  - over any extension block, the ascending walk and
    `srv_ext_duplicate` stay safe and read only inside the block;
  - on a whole block, `srv_ext_duplicate` answers 1 exactly when two
    extensions share a type, unknown types included;
  - on a whole block with no duplicate, the walk hands SHA-256 each
    covered extension once, whole, in strictly ascending type order.
    That is what lets the retry check compare a second ClientHello's
    extensions as a set.

  SHA-256 is a stub that records what it is handed.
- **Bound:** blocks ≤ 24 B, six extensions.
- **Not proved:** that the digest itself resists collision. That rests
  on SHA-256.

#### srv_parser_count

- **Harness:** `srv_parser_count` (fast)
- **Proves:** `srv_ext_over_max`, the count that bounds the parser's two
  walks whose cost is the square of the count (`docs/decisions.md` 59).
  Over any extension block it stays safe, answers 1 exactly when the
  block begins with more than `SRV_CLIENT_HELLO_EXT_MAX` whole
  extensions, and reads no header past the one that passes the bound.
- **Bound:** blocks ≤ 24 B, six extensions, the bound at 3, which
  `srv_parser.h` admits for a harness.
- **Not proved:** the real bound, 128. `bin/srv_test`,
  `bin/srv_tcp_nonblocking_test` and `bin/srv_quic_test` test it.

#### srv_message

- **Harness:** `srv_message` (fast)
- **Proves:** every builder in `srv_message.c` writes only inside the
  caller's buffer, for any capacity:
  - memory safety and absence of undefined behavior;
  - the return contract `srv_message.h` states for all of them: zero, or
    a length that fits the capacity;
  - the three refusals a builder makes on something other than the
    capacity: a cert_data length past the three-byte field, a
    request_update that is neither of its two legal values, and a
    transport-parameters body past `CH_TRANSPORT_PARAMS_MAX`;
  - a ServerHello, whatever group the selection names, is never longer
    than `SRV_SERVER_HELLO_MAX`, and a buffer of that length always
    holds it, so the constant `session.h` sizes `ch_tls.tx` by is
    sufficient;
  - `srv_certificate_fits` answers exactly the chain rule
    `srv_message.h` states, over entries of any length and either
    pointer, so no sum inside it wraps.

  The `wbuf` writer is real, not stubbed.
- **Bound:** capacity ≤ 256 B, larger than any message these builders
  emit under the bounds here; signatures ≤ 64 B; transport parameters ≤
  16 B; chains of 2 entries. A signature or parameter length past its
  real cap is also drawn, to cover the refusal, which returns before it
  reads a byte.

#### srv_message_certificate_request

- **Harness:** `srv_message_certificate_request` (fast)
- **Build:** a server role outside `PROFILE=cnsa2`.
- **Proves:** `srv_build_certificate_request` (`srv_message.c`,
  docs/decisions.md 257) writes the message of 1 to 5 schemes inside a
  buffer that holds it, and nothing for another count or in a shorter
  buffer. The message has an empty certificate_request_context (RFC 9846
  §4.4.2), and each of its length fields states the length of what
  follows it. Its one extension is `signature_algorithms`, which holds
  the caller's schemes in the caller's order.
- **Bound:** capacity ≤ 256 B, 0 to 6 schemes.
- **Not proved:** nothing of the builder. `bin/srv_client_auth_test`
  compares the host arm's whole message with its 23 bytes, and
  `bin/srv_client_device_test` the device arm's.

#### srv_auth

- **Harnesses:** `srv_auth` (fast), `srv_auth_mldsa` (fast)
- **Proves:** the six entries of `srv_auth.c` read and write only
  inside their own buffers and commit no undefined behavior, over an
  unconstrained configuration, an unconstrained transcript hash at every
  length the contract admits, and every SignatureScheme code point.
  - Each key pointer names one of four objects: the one its scheme
    wants, the one the other scheme wants, an object too short for
    either, or NULL. A chain pointer names 255 certificates, the most
    `chain_count` counts.
  - Under the caller's contract that each key length measures its
    object, `key_lengths_match` is the only line that keeps `srv_auth.c`
    from handing a signer, or a signer's key test, a buffer shorter than
    it reads. The signer stubs assert the key buffer is readable at the
    length they read, and those assertions fail if that line stops doing
    its job.
  - `srv_identities_usable`, the rule a configuration is held to before
    a session starts, answers 0 or 1, and an assert against either
    answer fails, so the formula holds both.
  - `srv_auth_mldsa` proves the same under `CH_SIGN_MLDSA`, which every
    host server sets, with the `mldsa87` slot beside the other two
    (`docs/decisions.md` 180). There `srv_select_sigalg` names mldsa87
    exactly when the client offered it and the slot is live, and
    `srv_sign_certificate_verify` refuses mldsa87 with internal_error,
    because `srv_mldsa.c` signs it. `srv_mldsa.h`'s four calls are
    contract stubs there, and [srv_mldsa](#srv_mldsa) proves them.

  The two signers, the two verifiers, the ECDSA key test, the chain rule
  and SHA-256 are contract stubs. [p256_sign](#p256_sign),
  [rsa_sign](#rsa_sign), [srv_message](#srv_message) and
  [sha256](#sha256) prove the real ones. The RSA key test is inline in
  `rsa_sign.h` and runs as written. The RSA-PSS salt `sign_rsa_pss`
  draws through `rand_draw` goes to a `ch_rand_bytes` stubbed to its
  contract, and the signer stub asserts the salt is readable at its
  length.
- **Bound:** the full domain. `srv_auth.c` holds no parser and no loop,
  and the harness varies all of its inputs: both identity slots, the
  sigalg code point, `hash_len` and the capacity.
- **Not proved:** that a signature is correct. The stubs return an
  unconstrained verdict, so the proof covers both answers.

#### srv_mldsa

- **Harnesses:** `srv_mldsa` (fast), `srv_mldsa_host` (fast)
- **Proves:** the entries of `srv_mldsa.c`, a `PROFILE=cnsa2` server's
  authentication (docs/decisions.md 162), and through `srv_mldsa_host`
  a host server's third identity (docs/decisions.md 180), read and write only inside
  their own buffers and commit no undefined behavior, over an
  unconstrained `mldsa87` slot, every SignatureScheme code point and
  every selection hash length.
  - Each key pointer names an object of the length
    `ch_mldsa_key_from_pem` writes, an 8-byte object or NULL, and its
    length measures it. The signer stub asserts the secret key readable
    at 4,896 bytes and the public key at 2,592, so `key_lengths_match`
    is the line the proof holds.
  - The signer and the verifier stubs assert the context is empty.
  - A refusal of `srv_mldsa_send_certificate_verify` names
    internal_error.
- **Bound:** the full domain at 747 properties, 17 s and 0.16 GB of
  resident memory in the pinned amd64 container (2026-11-02), and
  `srv_mldsa_host` at 747 properties, 15 s and 0.16 GB. Each selection
  hash length is SHA-256's or SHA-384's.
- **Not proved:** that a signature is correct. `mldsa87_sign`,
  `mldsa87_verify`, the transcript snapshot, the two `srv_frag` calls,
  the CertificateVerify head and the chain rule are contract stubs, and
  [mldsa_sign](#mldsa_sign), [srv_message](#srv_message) and the
  handshake record harnesses prove the real ones.

#### The PROFILE=cnsa2 arms of srv_kex, srv_cookie, srv_ticket and srv_parser_ext

- **Harnesses:** `srv_kex_cnsa2` (fast), `srv_cookie_cnsa2` (fast), `srv_ticket_cnsa2` (fast), `srv_parser_ext_cnsa2` (fast), `srv_parser_ext_cnsa2_share` (fast), `srv_parser_ext_mlkem1024_share` (fast)
- **Defines:** each runs under the profile server's defines
  (docs/decisions.md 162).
- **Proves:**
  - `srv_kex_cnsa2`: `srv_kex_group` answers ML-KEM-1024 exactly when
    the hello listed it, `srv_kex_shared` exactly when its share arrived,
    `srv_kex_share` hands the encapsulation the client's whole share and
    reports the ciphertext's length or refuses with no secret left, and
    `srv_kex_secret` writes the encapsulation's secret as the whole input
    keying material and wipes it.
  - `srv_cookie_cnsa2`: `srv_cookie_harness.c`'s properties for the
    133-byte cookie under its 48-byte HMAC-SHA-384, over any 32-bit cpu
    value. A call that computed a MAC under the bit of SHA-384 ran the
    HMAC on `sha512_hw.c`, and no call ran it there without the bit
    (`docs/decisions.md` 334).
  - `srv_ticket_cnsa2`: `srv_ticket_harness.c`'s properties for the
    AES-256-GCM ticket, version byte 3 included.
  - `srv_parser_ext_cnsa2`: every reader's memory safety and verdicts under
    the profile's group, scheme and share length, on a body up to 24 bytes.
  - `srv_parser_ext_cnsa2_share`: a key_share entry for ML-KEM-1024 is
    kept exactly at 1,568 bytes, `mlkem_share` points at its key_exchange
    inside the body, and one byte short or long is illegal_parameter.
    `srv_parser_ext_mlkem1024_share` proves the same of a server outside
    the profile, which holds ML-KEM-1024 beside its other groups
    (`docs/decisions.md` 179).
- **Not proved:** the encapsulation, HMAC-SHA-384's hash and the three
  AES calls, which are contract stubs, and the round trip of a cookie or
  a ticket, which `bin/cnsa2_server_test` tests. `srv_parser.c` holds no
  profile arm, so `srv_parser_walk` covers it as it stands.

#### srv_cookie

- **Harnesses:** `srv_cookie` (fast), `srv_cookie_host` (fast)
- **Proves:**
  - `srv_cookie_mint` writes only inside the caller's buffer and returns
    zero or a length that fits the capacity and equals the format's own;
  - at a capacity of `SRV_COOKIE_MAX` the mint always succeeds, so the
    constant `srv_flight.h` asserts against `HSP_COOKIE_MAX` is
    sufficient;
  - `srv_cookie_open` reads only inside the bytes the client echoed and
    answers one of its two verdicts, and a `CH_OK` answer reports a hash
    length the caller's buffer holds, over a cookie whose length is the
    one its suite fixes;
  - `srv_cookie_host` builds the same harness in a host object, over any
    32-bit cpu value. A mint that wrote a cookie and an open that
    answered `CH_OK` under `CH_CPU_CONSTANT_TIME_SHA256` ran the HMAC on
    the instructions, and no call ran it there without the bit
    (`docs/decisions.md` 334). `srv_cookie` builds a device object, which
    holds one HMAC and reads no value.
- **Bound:** cookies ≤ 118 B, one past `SRV_COOKIE_MAX`; transcript
  hashes ≤ `SRV_COOKIE_HASH_MAX` (48 B).
- **Not proved:** the round trip, that a minted cookie opens back to
  what it carried. SHA-256 is the contract stub, so the MAC comparison
  is unconstrained. `test/srv_cookie_tests.h` tests the round trip and a
  tamper sweep. The HMAC on the instructions is a stub that runs the
  portable call, so no harness reads `hkdf_hw.c`.
  `bin/hash_runtime_exporter_test` counts the calls of one mint and one
  open on each path under 257 values.

#### srv_ticket

- **Harness:** `srv_ticket` (fast)
- **Proves:**
  - `srv_ticket_seal` writes only inside the caller's buffer, and writes
    either nothing or the whole `SRV_TICKET_LEN`-byte ticket, which it
    always writes when the capacity and the ALPN length allow;
  - `srv_ticket_open` reads only inside the bytes it is given, answers
    `CH_OK` only for a ticket of exactly `SRV_TICKET_LEN` bytes whose
    first is `SRV_TICKET_VERSION` and whose ALPN length fits its field,
    and leaves the contents zeroed on a refusal, the QUIC version
    included.
- **Bound:** tickets ≤ 109 B, one past `SRV_TICKET_LEN`, and any
  contents, the QUIC version any `uint32_t`.
- **Not proved:** that a sealed ticket opens under its own key and under
  no other, and to the QUIC version it carried. The AEAD is a contract
  stub; `test/srv_ticket_tests.h` tests both and the body byte by byte.

#### srv_resume

- **Harness:** `srv_resume` (slow)
- **Proves:**
  - `srv_select_auth` walks any identities and binders lists without
    reading past either, selects a ticket only under `psk_dhe_ke` with a
    ticket key and a clock, names an index inside the list, and answers
    `CH_OK` with a way to authenticate, `CH_EAUTH` with decrypt_error, or
    `CH_EPROTO` with missing_extension or handshake_failure;
  - a selected ticket records the session's QUIC version, which over the
    TCP build the harness compiles is 0, whatever version each opened
    ticket carries;
  - every open runs under `ticket_key` or `ticket_key_previous`, and an
    open under `ticket_key_previous` follows an open of the same
    identity that `ticket_key` refused (`docs/decisions.md` entry 220);
  - `srv_send_new_session_ticket` sends at most one ticket, none without
    a key and a clock, with a lifetime of 1 to `SRV_TICKET_LIFETIME`,
    seals it under `ticket_key` alone, and seals the session's QUIC
    version into it.
- **Bound:** identities ≤ 121 B, one whole ticket and a short entry;
  binders ≤ 35 B.
- **Not proved:** which binder matches, and the QUIC arm, where the
  session's version is `ch_tls.quic_negotiated_version`. `srv_ticket.c`,
  the key schedule and the builders are contract stubs;
  `test/srv_resume_tests.h` tests the binder, and
  `test/quic_loop_ticket_versions.h` the QUIC arm.

#### srv_resume_client_auth

- **Harness:** `srv_resume_client_auth` (fast)
- **Build:** a server role beside `TRUST=webpki`.
- **Proves:** the two ticket rules of a server that asks its client for
  a certificate (`srv_resume.c`, docs/decisions.md 257, INV-86):
  - under `CH_CLIENT_AUTH_REQUIRED`, `srv_select_auth` opens no ticket
    and selects none, whatever the hello offers;
  - `srv_send_new_session_ticket` sends nothing and answers `CH_OK` for
    a session whose server requires a certificate, and for one that
    certified its client.
- **Bound:** as [srv_resume](#srv_resume).
- **Not proved:** every other rule of the two calls in this build.
  [srv_resume](#srv_resume) proves them in a server object without
  `TRUST=webpki`, where the two rules above do not compile.

#### srv_flight

- **Harness:** `srv_flight` (fast)
- **Build:** `ROLE=server`.
- **Proves:** the fifteen `srv_flight.h` handlers (`srv_flight.c`) are
  memory safe and free of UB over an unconstrained ClientHello,
  selection and session. Also:
  - every refusal, `CH_EIO` included, leaves `h->alert` holding a
    description somebody wrote (INV-13);
  - a checked retry hello asks for no second retry;
  - `srv_check_retry_hello` reads no byte past the echoed cookie, which
    the harness ends where its buffer ends, whatever cookie the session
    holds;
  - `srv_derive_handshake_secrets` leaves the x25519 scalar and its
    public value wiped on both exits;
  - `srv_complete` leaves the session connected.
- **Bound:** messages of at most 36 B, a client Finished; a chain of at
  most 2 certificates of at most 8 B; at most 2 ALPN protocols.
- **Not proved:** a certificate past the three-byte `cert_data` field,
  which the 8-byte bound excludes, and the `CH_ASSERT` arms. The parser,
  the builders, the cookie, the key schedule, the record keys, the
  transcript's SHA-256, `srv_kex.h`, `srv_auth.h`, `srv_resume.h` and
  `srv_out.h`'s five calls are contract stubs; [srv_out](#srv_out-srv_out_nonblocking-and-srv_out_quic)
  proves those five, and [srv_kex](#srv_kex) proves `srv_kex.h`'s.

#### srv_out, srv_out_nonblocking and srv_out_quic

- **Harnesses:** `srv_out` (fast), `srv_out_nonblocking` (fast), `srv_out_quic` (fast)
- **Build:** `ROLE=server`, under each `TRANSPORT`.
- **Proves:** `srv_out.c` is memory safe and free of UB over an
  unconstrained peer limit, message and transport answer. Also:
  - `srv_out_limit` is the smaller of `CH_TX_PT` and, over TLS, the
    peer's limit (INV-38);
  - `srv_out_plain` sends one handshake record whose header names its n
    bytes, or over QUIC the n bytes alone;
  - `srv_out_sealed` seals the message in order, in pieces of at most
    `srv_out_limit` bytes, and sends each sealed record whole; on
    `CH_OK` every byte went out;
  - `srv_frag_bytes` and `srv_frag_flush` send every byte they take
    once, in pieces of at most `srv_out_limit` and `SRV_FRAG_MAX` bytes;
  - every refusal is `CH_EIO`, or `CH_ECAP` from a seal, with
    internal_error in `h->alert`, and a success writes no alert
    (INV-13).
- **Bound:** messages of at most 200 B over TLS and 260 B over QUIC,
  and a peer limit of 64 B or more, the least `srv_parser.h` accepts.
- **Not proved:** the bytes of a record. `rec_seal`, the transport, the
  transcript's SHA-256 and `memcpy` are contract stubs, and the `memcpy`
  stub copies nothing. The clamp to `SRV_FRAG_MAX` runs only in a build
  that raises `CH_TX_PT`. `bin/srv_flight_test` and the `.violation`
  mutants test the rest.

#### srv_tcp_nonblocking

- **Harness:** `srv_tcp_nonblocking` (fast)
- **Build:** `ROLE=server`, `TRANSPORT=tcp-nonblocking`.
- **Proves:** `ch_srv_tcp_init`, `advance` and `ch_srv_tcp_in`
  (`srv_tcp_nonblocking.c`), with the framing, the wipe and the death
  path of `tcp_nonblocking_frame.c`, are memory safe and free of UB over
  an unconstrained `ch_cfg`, saved state and caller bytes. Also:
  - init answers `CH_OK` with a session at its first step, or
    `CH_EINVAL` with a dead one;
  - a step number that no step wrote kills the session with
    unexpected_message, and a step that succeeds consumes its message;
  - `ch_srv_tcp_in` never reports more bytes than it was handed;
  - a call on a dead session sends nothing (INV-13);
  - every other failure pushes at most one record, its alert, sealed
    before the wipe and never after the peer's fatal alert (INV-13);
  - such a failure leaves the session dead and holding no secret
    (INV-17).
- **Bound:** a receive buffer of 8 B and caller bytes of at most 13 B:
  one record with two 4-byte messages, or two empty records and a
  partial third.
- **Not proved:** the fifteen handlers, `rec_open`, `rec_seal`,
  `hsr_feed`, `hsr_peek_message`, `hsr_refuse_alert`, `srv_out_alert`
  and `ct_wipe` are contract stubs. `ct_wipe` writes its zeros with one
  `memset`, and [ct](#ct) proves the body. `ch_tcp_record_len` and
  `ch_tcp_whole_len` are in [record_whole_len](#record_whole_len).
  `bin/srv_tcp_nonblocking_test`, `bin/tcp_nonblocking_loop_test` and the
  `.violation` mutants test the rest.

#### srv_tcp_nonblocking_client_auth

- **Harness:** `srv_tcp_nonblocking_client_auth` (fast)
- **Build:** a server role beside `TRUST=webpki`,
  `TRANSPORT=tcp-nonblocking`.
- **Proves:** what [srv_tcp_nonblocking](#srv_tcp_nonblocking) proves,
  in the object whose server asks its client for a certificate
  (docs/decisions.md 257), over a saved state under any
  client-certificate mode and at any step. Also, by stubs that count
  whose turn it is (INV-86):
  - the flight of a handshake that asks holds one request, before the
    server's Certificate;
  - each handler runs only at its turn: the client's Certificate after
    such a flight, a CertificateVerify after a Certificate that carried
    a list, and the Finished last;
  - the step each call leaves is the step of the message whose turn it
    is, so no later call reads a Finished where a Certificate or a
    CertificateVerify is pending.
- **Bound:** as [srv_tcp_nonblocking](#srv_tcp_nonblocking).
- **Not proved:** as [srv_tcp_nonblocking](#srv_tcp_nonblocking).
  `srv_client_auth.h`'s calls are contract stubs, and
  [srv_client_auth](#srv_client_auth) is where they are real. The saved
  state's turn is read from its step number, so the proof holds each
  call and rests on the calls before it.

#### srv_quic

- **Harness:** `srv_quic` (fast)
- **Build:** `ROLE=server`, `TRANSPORT=quic-nonblocking`.
- **Proves:** `ch_srv_quic_init`, `ch_srv_quic_crypto_in`,
  `ch_srv_quic_retry_tag` and the step table (`srv_quic.c`), with the
  failure path of `quic_fail.c` and the QUIC arm of
  `handshake_record.c`, are memory safe and free of UB over an
  unconstrained `ch_cfg`, saved state, level and caller bytes. Also:
  - init answers `CH_OK` with the session at its first step and the
    Initial level, in the client's version, or `CH_EINVAL` with a dead
    session (INV-13);
  - a first ClientHello with no quic_transport_parameters is refused
    with missing_extension (INV-14);
  - a version that `cfg.srv.choose_version` answers and
    `quic_version_derived` refuses is `CH_EIO` with internal_error, and
    the negotiated version stays;
  - a step after the handshake fails with unexpected_message, and a
    retry hello never asks for a second retry;
  - the client Finished step leaves the session connected at the 1-RTT
    level, with the handshake secrets wiped (INV-17);
  - a level reaches `cfg.on_level_ready` only after its bit is set, and
    1-RTT read only once the session is connected;
  - every failure of `ch_srv_quic_crypto_in` but `CH_EINVAL` leaves the
    session dead, with nothing unread and no read key or traffic secret
    (INV-13, INV-17).
- **Bound:** a receive buffer of 12 B, the bound of
  [handshake_record](#handshake_record).
- **Not proved:** the fifteen handlers are the contract stubs
  `proof/srv_flight_stubs.h` states, which [srv_flight](#srv_flight)
  proves. `quic_keys.c`'s derivations and `quic_retry_tag` are stubs,
  and `ct_wipe` writes its zeros with one `memset`. `bin/srv_quic_test`
  and the `.violation` mutants test the rest.

#### srv_quic_client_auth

- **Harness:** `srv_quic_client_auth` (fast)
- **Build:** a server role beside `TRUST=webpki`,
  `TRANSPORT=quic-nonblocking`.
- **Proves:** what [srv_quic](#srv_quic) proves, in the object whose
  server asks its client for a certificate (docs/decisions.md 257), and
  what [srv_tcp_nonblocking_client_auth](#srv_tcp_nonblocking_client_auth)
  proves of the order of the client's messages, for `srv_quic.c`'s step
  table. A flight leaves the session at the Handshake level whether the
  client's Certificate or its Finished comes next.
- **Bound:** as [srv_quic](#srv_quic).
- **Not proved:** as [srv_quic](#srv_quic), and `srv_client_auth.h`'s
  calls are contract stubs.

#### tcp_nonblocking and tcp_nonblocking_in

- **Harnesses:** `tcp_nonblocking` (fast), `tcp_nonblocking_in` (fast)
- **Build:** the client, `TRANSPORT=tcp-nonblocking`.
- **Proves:** `ch_tcp_init`, `ch_tcp_in`, `ch_tcp_out` and
  `ch_tcp_close` (`tcp_nonblocking.c`), the step table
  (`tcp_nonblocking_step.c`) and the framing of
  `tcp_nonblocking_frame.c` are memory safe and free of UB over an
  unconstrained `ch_cfg`, saved state and caller bytes. Also:
  - init answers `CH_OK` with the ClientHello staged as one plaintext
    record whose `record_size_limit` fits the caller's buffer, or
    `CH_EINVAL` with a dead session and nothing staged (INV-13);
  - a step number that no step wrote, a step after the handshake, and a
    second HelloRetryRequest fail the session;
  - a step that succeeds consumes its message, and the Finished step
    stages the record that ends the client's last flight and wipes the
    handshake state (INV-17). That record holds the Finished, after the
    empty Certificate a request that selects no slot gets, or it ends a
    presenting flight whose other records went to `on_record_out`. A
    record `on_record_out` refuses fails the session with
    internal_error;
  - `ch_tcp_in` never reports more bytes than it was handed, refuses
    input while a record is staged, and leaves a failed session dead,
    with no secret and at most its alert record staged (INV-13,
    INV-17);
  - `ch_tcp_out` hands over the next staged bytes, at most `cap`,
    and the session is connected only after the last Finished byte;
  - `ch_tcp_close` leaves a closed session with no secret.
- **Layers:** `tcp_nonblocking` runs the real step table, and
  `tcp_nonblocking_in` runs `ch_tcp_in` over a stub of
  `tcp_nonblocking_advance` that states the contract the first one
  proves, the way [quic_step](#quic_step) and
  [quic_driver](#quic_driver) divide the QUIC driver.
- **Bound:** a receive buffer of 8 B and caller bytes of at most 13 B.
- **Not proved:** the handlers of `handshake_flight.h` and
  `handshake_auth.h`, `hsf_presented_scheme` and `hsf_present_records`
  (`proof/tcp_nonblocking_present_stubs.h`), `rec_open`, `rec_seal`, `rec_dir_init`, the
  `handshake_record.h` calls, `tlsi_config_ok`, `tlsi_epoch_init` and
  `hspost_trust_holds` are contract stubs, and `ct_wipe` writes its
  zeros with one `memset`. `bin/tcp_nonblocking_loop_test` and the
  `.violation` mutants test the rest.

#### tcp_read, tcp_read_parts and tcp_read_joined

- **Harnesses:** `tcp_read` (fast), `tcp_read_parts` (fast), `tcp_read_joined` (slow)
- **Build:** the client, `TRANSPORT=tcp-nonblocking`.
- **Proves:** `ch_read_in_place` (`tcp_read.c`), with `session.c`'s
  `tlsi_fail_into`, `tlsi_seal_alert`, `tlsi_wipe` and
  `tlsi_close_read_side` and `buf.c`'s reader real, is
  memory safe and free of UB over a connected session and caller bytes
  at the start or at the end of a fixed array, so an access below `p[0]`
  or at `p[n]` fails a bounds check. `tcp_read` takes a session between
  messages, with any `skip_left`, and `tcp_read_parts` a session that
  holds a message in parts, with every `held_fill` above 0.
  `tcp_read_joined` is `tcp_read_parts` with two checks more: the message
  that reaches `hspost_handle` from `tx` holds the bytes `tx` held and
  then the front of the record's plaintext, byte for byte. Also:
  - the call opens one record, at the front of `p`, with the plaintext
    over the ciphertext, `REC_HDR` bytes after the record's start
    (docs/decisions.md 247);
  - it returns only the codes `tcp_nonblocking.h` lists, and a refusal
    on entry changes neither `p`, the session nor the result. A connected
    session at another address than the one its init call wrote gets
    `CH_EINVAL` (INV-78);
  - `CH_OK` consumes exactly the record's bytes, with the plaintext
    inside them, and a record that gives plaintext leaves no message in
    parts; `CH_TCP_AGAIN` opens nothing and changes neither `p` nor the
    session; a close_notify sets `read_closed` and wipes the read secrets
    (INV-22);
  - a message in parts reaches `hspost_handle` from `tx` as one whole
    message of the length its header names, at most `CH_HELD_MAX`, with
    `ends_record` set only when its last bytes took the whole plaintext.
    The handshake bytes after it reach `hspost_handle` where they lie, as
    a run that ends where the plaintext ends. What that run leaves starts
    the next message in parts: `tx` holds those bytes, byte for byte, or
    `skip_left` counts what a ticket too long for `tx` still has to send;
  - the state `session.h` states between calls holds after a call that
    found it (INV-77);
  - a failure leaves the session dead with no secret and no message in
    parts, with the bytes `tx` held wiped, seals one alert into `reply`
    unless the peer's fatal alert arrived, with a reply length of one
    alert record or, when the seal is refused, 0, wipes every byte it
    opened, and changes no byte past them (INV-13, INV-17, INV-73).
- **Bound:** caller bytes of at most 20 B in `tcp_read` and 14 B in
  `tcp_read_parts` and `tcp_read_joined`, one record each, whose length field is
  unconstrained. The stub of `rec_open` opens any body of 1 byte or more,
  so a plaintext of 8 bytes holds what a header in parts lacks, a byte of
  its body and a rest of 4 bytes. `tx` is the build's whole array, 622
  bytes. 14 s and 0.11 GB of `tcp_read`, 272 s and 0.59 GB of
  `tcp_read_parts`, and 876 s and 0.60 GB of `tcp_read_joined`, on a
  4-core amd64 host beside other work.
- **Not proved:** `rec_open`, `rec_seal`, `hspost_handle`, `hspost_part`
  and `hsr_refuse_alert` are contract stubs, and `ct_wipe` writes its
  zeros with one `memset`. [hspost_part](#hspost_part-and-hspost_part_both)
  proves `hspost_part`, and `handshake_post` what `hspost_handle` leaves
  of a run. Inputs past those bounds rest on
  `bin/tcp_nonblocking_loop_test`, which reads records of every length
  it seals and messages in parts longer than `tx`, and
  `bin/record_in_place_test` holds each AEAD path's open in place. The
  session's layout is the default client build's; a server role differs
  only in the struct's layout.

#### tcp_close_in

- **Harness:** `tcp_close_in` (fast)
- **Build:** the client, `TRANSPORT=tcp-nonblocking`.
- **Proves:** `ch_close_in` (`tcp_read.c`), with `session.c`'s
  `tlsi_fail_into`, `tlsi_seal_alert` and `tlsi_wipe` real, is memory safe
  and free of UB over any session, with a message in parts or none, at its
  own address or another, an out and an out_len that may each be NULL, and
  any cap. Also:
  - `CH_OK`, with a length of 0 and nothing changed, on a closed session
    and on a connected one that read the peer's close_notify, and on no
    other;
  - `CH_EIO` on a connected session at its own address that read no
    close_notify, and on no other. The session is dead and holds no secret
    and no message in parts, with the bytes `tx` held wiped, and
    decode_error is sealed into out as one alert record, or nothing after
    the peer's fatal alert or at the last sequence number (INV-79);
  - `CH_EINVAL` for a NULL out or out_len, a short cap, or a connected
    session at another address, with no length written (INV-78), and
    `CH_EPROTO` on every other state, with a length of 0. Neither changes
    the session.
- **Bound:** `tx` is the build's whole array, and `held_fill` takes every
  value. 1581 properties, 2 s and 0.05 GB on a 4-core amd64 host.
- **Not proved:** `rec_seal` and `ct_wipe` are the stubs of
  [tcp_read](#tcp_read-tcp_read_parts-and-tcp_read_joined). The caller's
  part rests on the caller: chapulin cannot see a socket end, and
  `bin/tcp_nonblocking_loop_test` holds what the call answers after each
  kind of end.

#### tcp_seal, tcp_seal_suite and tcp_seal_rest

- **Harnesses:** `tcp_seal` (fast), `tcp_seal_suite` (fast), `tcp_seal_rest` (fast)
- **Build:** `TRANSPORT=tcp-nonblocking`, and `tcp_seal_suite` under
  `-DCH_SUITE_AES_GCM` with the write key's suite and sequence number
  unconstrained. `tcp_seal` and `tcp_seal_suite` prove the seal, and
  `tcp_seal_rest` proves `ch_writable_len`'s answer, the close and the
  failure, because each 64-bit division costs the solver a divider and one
  formula of all four passed the fast tier's five minutes.
- **Proves:** `ch_seal_in_place`, `ch_writable_len`, `ch_close_out` and
  `ch_fail_out` (`tcp_seal.c`), with `tls_write_rules.h`'s rules real, are
  memory safe and free of UB over a havocked session, any cap and n, a
  buf, a side and a result that may each be NULL, and any side_cap, with
  buf at the start or at the end of a fixed array. Also:
  - a refusal on entry and the `CH_ECAP` of an n above
    `ch_writable_len` write no byte of buf or side and change no field
    of the session;
  - a write that no key can seal fails the session with internal_error
    in side and writes no byte of buf;
  - a seal that succeeds seals ceil(n / limit) records from the last to
    the first, each at i × (limit + `REC_OVERHEAD`) with its plaintext
    `REC_HDR` after that, each holding the caller's bytes of its place in
    the run and each at sequence number first + i; records_len counts
    them, at most cap, and no byte past them changes;
  - the KeyUpdate goes into side before the first record, exactly when
    the key has fewer data records left than the write holds;
  - `ch_writable_len`'s answer is the most plaintext whose records fit
    cap (INV-38, INV-74, docs/decisions.md 248);
  - `ch_close_out` and `ch_fail_out` close or fail a connected session
    alone, wiped, and write the alert record's length, or 0 when the
    alert's seal is refused at the last sequence number;
  - a connected session at another address than the one its init call
    wrote gets `CH_EINVAL` from the seal, the close and the failure, and
    nothing changes (INV-78).
- **Bound:** buf of at most 72 B; the record limit takes every value, and
  the content check follows limits of 1 to 4 bytes, so three records and
  two moves at a limit of 1 or 2. `tcp_seal_rest` takes a cap of 11 bits.
  183 s and 1.26 GB of `tcp_seal`, 340 s and 1.55 GB of `tcp_seal_suite`, and
  41 s and 0.11 GB of `tcp_seal_rest`, in CPU time on a 4-core amd64 host
  beside other work. `tcp_seal` and `tcp_seal_suite` take a session at its
  own address, and `tcp_seal_rest` one at its own address or at another.
- **Not proved:** `rec_seal`, `hspost_seal_key_update`, `tlsi_fail_into`,
  `tlsi_seal_alert` and `tlsi_wipe` are contract stubs here.
  [tcp_read](#tcp_read-tcp_read_parts-and-tcp_read_joined) proves the bodies of `tlsi_fail_into` and of
  `tlsi_seal_alert` for a fatal alert, and
  [key_update_seal](#key_update_seal) the body of `hspost_seal_key_update`.
  The close_notify that `tlsi_seal_alert` seals rests on
  `bin/tcp_nonblocking_loop_test`. Writes past 72 bytes rest on that test
  and the Zig loop, which seal records of 16 KiB.

#### tcp_seal_len_max and tcp_seal_len_max_suite

- **Harnesses:** `tcp_seal_len_max` (fast), `tcp_seal_len_max_suite` (fast)
- **Build:** `TRANSPORT=tcp-nonblocking`, and `tcp_seal_len_max_suite` under
  `-DCH_SUITE_AES_GCM` with the write key's suite and sequence number
  unconstrained, so `records_per_key`'s AES-GCM arm runs. Each builds
  `proof/tcp_seal_harness.c` under `CH_PROOF_SEAL_LEN_MAX`.
- **Proves:** `ch_seal_len_max` (`tcp_seal.c`), with `tls_write_rules.h`'s
  rules real, is memory safe and free of UB over a havocked session and
  any cap. Also, at any record limit and any cap of 11 bits:
  - the answer is 0 at a limit of 0;
  - the answer's records are no more than one key seals, and they and the
    KeyUpdate record a seal of the answer writes first, when the key has
    fewer data records left than the write holds, fit cap together;
  - one byte more does not fit (docs/decisions.md 253, INV-80);
  - the answer is at most `ch_writable_len`'s, so a seal of it passes that
    check.
  The KeyUpdate rule is the harness's own statement, `records_left`, so
  the proof holds the call's reading of the session to that statement.
- **Bound:** a cap of 11 bits. The call holds no loop. Measured on
  2026-12-02 in an amd64 Linux container of 4 cores, three formulas at
  once, under CBMC's CaDiCaL: `tcp_seal_len_max` 456 properties in 99 s, and
  `tcp_seal_len_max_suite` 486 in 137 s. kissat is the solver the check
  workflow runs.
- **Not proved here:** the answer at every cap. `Spec.TlsWrite`'s
  `sealLenMaxInPlace_spec` proves that for `seal_len_max_in_place` at every
  size, and `test/diff_writable_len.h` holds the C to that model.

#### key_update_seal

- **Harness:** `key_update_seal` (fast)
- **Build:** `TRANSPORT=tcp-nonblocking`.
- **Proves:** `hspost_seal_key_update` (`handshake_post.c`), the KeyUpdate
  that `ch_seal_in_place` writes into side, is memory safe and free of UB
  over an unconstrained session below the cap of KeyUpdates and any cap.
  Also:
  - `CH_OK` seals one KeyUpdate that asks for no answer (RFC 9846 §4.7.3)
    under the old write key, writes its length,
    `CH_KEY_UPDATE_RECORD_LEN`, and then moves the write key once, with
    one more KeyUpdate sent and no answer pending;
  - `CH_ECAP` writes a length of 0 whatever `rec_seal` wrote there, and
    leaves the write key, the count of KeyUpdates sent and the pending
    answer as they were (INV-74).
- **Bound:** an out of at most 35 B. The call has no loop. 379 properties,
  0.3 s and 0.02 GB on a 4-core amd64 host.
- **Not proved:** `rec_seal` and `rec_dir_update` are contract stubs. The
  rec_seal stub writes any length when it refuses a record, which
  `record.h` allows. `bin/tcp_nonblocking_loop_test` seals and reads the
  KeyUpdate under the real record layer.

#### hspost_part and hspost_part_both

- **Harnesses:** `hspost_part` (fast), `hspost_part_both` (fast)
- **Build:** `TRANSPORT=tcp-nonblocking`, and `hspost_part_both` under
  `-DCH_ROLE_SERVER -DCH_ROLE_BOTH` with the session's server mark at any
  value.
- **Proves:** `hspost_part` (`handshake_post.c`), which reads the header
  of a post-handshake message in parts for `ch_read_in_place`, is memory
  safe and free of UB over any 4 header bytes, any `hold_cap` and any
  `cfg.buf_len`. Also:
  - a header that names more than 2^14 bytes, or more than `cfg.buf_len`
    with its own, is refused with the caller's alert, and nothing is
    written;
  - a message of at most `hold_cap` bytes is held, and a longer one is
    read past only when it is a NewSessionTicket on a client's session;
  - a longer KeyUpdate is refused with decode_error, and a longer ticket
    on a server's session or a message of another type with the caller's
    alert (INV-77).
- **Bound:** none. The call has no loop and reads the 4 header bytes
  alone. 364 and 388 properties, under 1 s each on a 4-core amd64 host.
- **Not proved:** nothing the call reaches is a stub.
  `bin/tcp_nonblocking_loop_test` runs each answer through
  `ch_read_in_place`.

#### hspost_trust_host

- **Harness:** `hspost_trust_host` (fast)
- **Build:** `-DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_CPU_RUNTIME`, the one
  host object whose client holds the trust of a raw or ca ticket. The
  harness includes `handshake_post.c` to call `ticket_trust`.
- **Proves:** the two callers of `hspost_trust_hash` are memory safe and
  free of UB over any configuration whose two pin slots and external PSK
  are each unset or up to 4 bytes, any `ch_cfg.cpu`, any ticket and any
  `pin_slot`. Also:
  - each hash reads the label, the kind and the slot's bytes in that
    order, and each update and final runs on the path that the
    configuration's `ch_cfg.cpu` names (decision 334);
  - `hspost_trust_holds` runs one hash for each set slot, in order and
    with the slot's kind, and answers 1 exactly when a digest equals the
    ticket's `trust_hash`;
  - `ticket_trust` copies a resumed ticket's `trust_hash` with no hash,
    else writes the digest of the external PSK, else of the pin that
    `pin_slot` names.
- **Bound:** a slot of at most 4 bytes. 674 properties, 16 s and 0.24 GB
  on an Apple M1 Pro.
- **Not proved:** SHA-256 is a stub on each path that answers any digest.
  The rows in `test/session_ticket_tests.h` hold the real digests in a
  device object.

### QUIC

Every harness in this group builds `TRANSPORT=quic-nonblocking`. The
[aes](#aes) entry covers the AES-128 cipher the Initial keys run on.

#### quic_keys

- **Harness:** `quic_keys` (fast)
- **Proves:** `quic_keys_init`, `quic_hp_key_init`, `quic_keys_update`,
  `quic_receive_keys_init` and `quic_receive_keys_update` read and write
  only inside their buffers and commit no undefined behavior, for any
  traffic secret and any QUIC version, the value that chooses their
  labels. Each update writes the next secret back over the caller's
  buffer and derives the key set from it, so the same 32 bytes are an
  input and an output of one call, and the harness covers that aliasing.
  HKDF is a contract stub (`proof/aes_stubs.h`).
- **Bound:** the full domain. Every buffer is a fixed-size array, every
  derivation asks HKDF for a constant number of bytes, and the harness
  varies all 32 secret bytes.
- **Not proved:** what the derivations compute. `test/quic_vectors.c`
  checks them against RFC 9001 Appendix A.5's four printed values and
  RFC 9369 Appendix A.5's four in version 2, and the Lean differential
  compares them with `spec/lean/Spec/Quic.lean` over random secrets in
  both versions.

#### quic_packet

- **Harness:** `quic_packet` (fast)
- **Proves:** every entry of `quic_packet.c` reads and writes only inside
  the buffers its caller gave it and commits no undefined behavior, over
  unconstrained packets, keys, lengths, packet numbers and key set
  names. The formula exists for two things:
  - `quic_pn_read` and `quic_pn_decode` commit no undefined shift for
    any `pn_len`: both pick bytes by a mask and shift by constants alone,
    so both calls take an unconstrained `pn_len`;
  - the offsets the open path derives from `pn_off` and `pn_len` (the
    packet number field, the associated data, the ciphertext and the
    tag) stay inside the packet.

  ChaCha20 and the AEAD are contract stubs, so this formula holds the
  framing rather than a keystream and a tag.
- **Bound:** headers ≤ 8 B, payloads ≤ 8 B, packets ≤ 40 B.
- **Not proved:** the bytes. `test/quic_packet_tests.h` checks RFC 9001
  Appendix A.5's whole packet end to end.

#### quic_initial

- **Harness:** `quic_initial` (fast)
- **Proves:** `quic_initial_seal` and `quic_initial_open` read and write
  only inside their buffers, commit no undefined behavior, and answer
  one of the codes their header documents, over unconstrained
  connection-ID, packet-number, header, payload, capacity and packet
  lengths and any QUIC version. Three properties beside safety:
  - a refusal writes neither output;
  - a successful open reports a plaintext length inside the packet it
    was handed;
  - a version `quic_version_derived` refuses is refused with `CH_EINVAL`
    before a key is built, and the key constructor is handed only a
    version it admits.

  The eight calls the two entries make are stubbed to their contracts
  (`proof/quic_initial_stubs.h`). [aes](#aes) and the three [gcm](#gcm)
  harnesses prove four of them, and [quic_packet](#quic_packet) proves
  the header protection pair and the packet number pair.
- **Bound:** headers ≤ 6 B, payloads ≤ 6 B, packets ≤ 28 B (two bytes
  either side of §5.4.2's sample bound), connection IDs ≤
  `CH_QUIC_DCID_MAX` (20 B).
- **Not proved:** what the derivation, the seal and the mask compute.
  `test/quic_vectors.c` checks them against RFC 9001 Appendix A.2's
  client Initial packet, and against RFC 9369 Appendix A.2's and A.3's
  packets byte for byte in version 2.

#### quic_retry

- **Harness:** `quic_retry` (fast)
- **Proves:** `quic_retry_ok` reads only inside the pseudo-packet and the
  tag it is handed and commits no undefined behavior. For any QUIC
  version `quic_version_derived` admits it answers 1 for the tag
  `gcm_seal` computed over that pseudo-packet, and 0 for a tag that
  differs in one byte, at any position and by any nonzero amount; for any
  other version `quic_retry_tag` returns `CH_EINVAL` and writes no tag
  byte, and `quic_retry_ok` answers 0 to the genuine tag.
  `gcm_seal` and `aes_public_key_retry` are contract stubs the harness
  defines. The `aes_public_key_retry` stub asserts it is asked for the
  version the caller named, and the `gcm_seal` stub asserts what RFC
  9001 §5.8 fixes at this one call site: the key `aes_public_key_retry`
  wrote, the nonce that version's RFC prints (RFC 9001 §5.8's for
  version 1, RFC 9369 §3.3.3's for version 2, both written in the
  harness), the caller's whole pseudo-packet as associated data, and an
  empty plaintext.
- **Bound:** pseudo-packets ≤ 64 B.
- **Not proved:** that the AEAD meets that contract, or that the key
  `aes_public_key_retry` writes is the one the version's RFC prints. The
  [gcm](#gcm) harnesses, RFC 9001 Appendix A.4, RFC 9369 Appendix A.4
  and the Lean differential's Retry rows cover that, not this harness.

#### quic_token

- **Harnesses:** `quic_token` (fast), `quic_token_host` (fast)
- **Build:** `ROLE=server` or `ROLE=both`.
- **Proves:**
  - `ch_srv_quic_token_mint` writes only inside the caller's buffer;
    writes the type byte, the issue instant, both lengths and both
    connection IDs where `quic_token.h`'s layout puts them; writes
    nothing on a refusal; and never refuses a capacity of
    `CH_QUIC_TOKEN_MAX`.
  - `ch_srv_quic_token_check` reads only inside the token and the
    address. It answers `CH_EINVAL` for exactly the cpu values
    `cpu_value_ok` refuses, the address lengths outside 1 to
    `CH_QUIC_TOKEN_ADDRESS_MAX` and the QUIC versions
    `quic_version_derived` refuses, as the mint does, `CH_EPROTO` only for a
    token that is not a Retry token, and `CH_EAUTH` only for one that
    is. It writes nothing on any refusal. It answers `CH_OK` only for a
    token whose length its two length bytes fix, whose connection IDs
    fit their arrays, and whose issue instant is at most the lifetime
    before now and not after it.

  `quic_token` builds a device object, which takes the cpu value 0 alone
  and holds one HMAC. `quic_token_host` builds the same harness in a host
  object (docs/decisions.md 330). There the HMAC on the SHA-256
  instructions runs only under `CH_CPU_CONSTANT_TIME_SHA256`. A call that
  answers `CH_OK` under that bit ran the tag's HMAC on them.
- **Bound:** any 32-bit cpu value, any address length, any QUIC version,
  any connection ID length a byte holds, any instant and lifetime; tokens
  ≤ 84 B, one past `CH_QUIC_TOKEN_MAX`.
- **Not proved:** that a minted token checks, and that another address,
  key or QUIC version does not. SHA-256 is the contract stub, so the tag
  is unconstrained; `test/quic_token_tests.h` tests them. The HMAC on the
  instructions is a contract stub over that stub, so no proof shows that
  both paths compute one tag. `test/quic_token_cpu_tests.h` holds a token
  minted under each value to one set of bytes.

#### quic_driver

- **Harness:** `quic_driver` (fast)
- **Proves:** `quic.c`'s eighteen public entries and its input loop are
  safe and free of undefined behavior over any saved state, any saved
  QUIC version and any caller argument:
  - the unread window stays inside `cfg.buf`;
  - `CH_EINVAL` changes nothing and names one of the three refusals
    `quic.h` lists;
  - every other error leaves the session dead with nothing staged and
    nothing unread, no read key, no traffic secret and no write key at a
    level whose write bit is clear;
  - a level delivered out of order reports RFC 9001 §4.1.3's
    PROTOCOL_VIOLATION;
  - a dead session seals and opens no packet through `ch_quic_seal` and
    `ch_quic_open`;
  - `ch_quic_seal_close` seals only for a failed session at a level
    whose write bit is set, in a version that level admits, wipes that
    level's write keys and clears its bit, and refuses a second call at
    that level (`docs/decisions.md` entry 57);
  - `ch_quic_init` refuses an original version `quic_version_derived`
    does not admit and starts the negotiated version at the one it
    admits, and refuses a receive buffer one byte under `CH_MIN_RXBUF`;
  - `ch_quic_init` accepts a presented ticket only when the trust check
    answered 1, its PSK is a hash length, its identity fits a
    ClientHello, its lifetime is 1 s or more, its age is inside that
    lifetime and 7 days, and it comes from the original version. The
    session then offers the ticket's PSK and identity and no pin
    (`docs/decisions.md` entries 79 and 142);
  - `ch_quic_init` accepts a configuration only when the rule of the
    client's own slots, `hca_config_ok`, answered 1 (`docs/decisions.md`
    entry 257);
  - a packet call refuses a version its level does not admit, and an
    open refused so counts no failure and changes no bit or state;
  - `ch_quic_open` opens no 1-RTT packet before the handshake completes
    (RFC 9001 §5.7);
  - an open that meets the integrity limit keeps exactly the write bits
    it found;
  - `key_phase` stays one bit after every entry, and the 1-RTT open
    receives one bit;
  - `ch_quic_retry_ok` answers 0 in any version but the original;
  - `ch_quic_switch_version` succeeds only for a live client session that
    waits for the ServerHello with no server byte taken, has not
    switched, and is given a different version this build derives; it
    writes that version and nothing else, and refuses the next switch
    (`docs/decisions.md` entry 79).

  The QUIC arm of `handshake_record.c` and all of `quic_config.c` in a
  raw build are compiled in, and [quic_config_webpki](#quic_config_webpki)
  proves its `TRUST=webpki` arm. `hsq_advance`, the two flight handlers
  `ch_quic_init` calls, the trust check of a presented ticket, the rule
  of the client's own slots and the packet calls are contract stubs
  (`proof/quic_driver_stubs.h`). [quic_step](#quic_step) proves the step
  table against the same `hsq_advance` contract, so the two read as a
  pair.
- **Bound:** 12 B receive buffer, 32 B staged message. `ch_quic_init`
  alone takes a buffer of `CH_MIN_RXBUF` bytes, which it stores and does
  not read, because it refuses every buffer under that floor.
  `ch_quic_open` takes a packet of 20 B, the shortest that holds a
  header protection sample, because it discards a shorter one before
  the packet call.

#### quic_step

- **Harnesses:** `quic_step` (fast), `quic_step_ca` (fast)
- **Proves:** `hsq_advance` is safe over any saved state, a step number
  no step wrote included. It:
  - consumes its message, and raises the step or waits for the retry
    hello;
  - never raises `t.state`;
  - touches no packet counter and writes no version;
  - derives every key under the session's negotiated version;
  - stages nothing on an error;
  - at the Finished step, stages the client Finished at the Handshake
    level, moves to 1-RTT, reports that level in both directions, and
    writes the back pointer again after the wipe. The Finished follows
    the empty Certificate a request that selects no slot gets. A
    presenting flight hands its Certificate and CertificateVerify to
    `on_crypto_out` first, and a refusal there fails the session with
    internal_error.

  Every flight handler, `hsf_presented_scheme` and `hsf_present` among
  them, and the three `quic_keys.c` derivations are contract stubs. `quic_step_ca` is the same harness under a ca mode,
  where `hsa_epoch_commit` runs and the wipe bound is that build's
  larger `handshake_state`.
- **Bound:** 12 B receive buffer.

#### quic_config_webpki

- **Harnesses:** `quic_config_webpki` (fast), `quic_config_webpki_suite` (fast)
- **Build:** `TRUST=webpki TRANSPORT=quic-nonblocking` only, and
  `quic_config_webpki_suite` under `SUITE=aesgcm` as a host object
  (`-DCH_CPU_RUNTIME`) too.
- **Proves:** `ch_quic_init`'s configuration rules under `TRUST=webpki`,
  which are `webpki_cfg_ok`'s, SPKI pins included, plus RFC 9001's
  (`docs/decisions.md` entry 64). `quic_config_ok`:
  - is safe over any configuration;
  - reads no protocol entry past its cap, whatever the count says, and
    no anchor past the count, which no cap bounds (decision 131);
  - runs `webpki_resumption_ok` only once the pin, hostname and anchor
    rules hold;
  - answers `CH_OK` only for a configuration that keeps the rules
    `webpki_cfg.h` and `quic.h` state: 0 to `CH_SPKI_PIN_MAX` pins;
    either pins alone or 1 anchor or more with a hostname and a clock;
    no pin slot; a ticket `webpki_resumption_ok`
    took or no PSK; with `resumption` set, a ticket age no older than
    the ticket's lifetime or `CH_TICKET_LIFETIME_MAX` seconds, and a
    ticket QUIC version equal to the original version; 1 to
    `CH_ALPN_MAX` protocols; the transport parameters; `on_level_ready`;
    the buffer floor; an original version `quic_version_derived` admits;
    and no epoch callback;
  - in `quic_config_webpki_suite`, answers `CH_OK` only when the
    client's `cipher_suites` is unset with a count of 0, or holds 1 to
    `SUITE_HELD_COUNT` suites the build holds with none repeated, and
    reads no suite past that cap whatever the count says
    (`docs/decisions.md` entry 80). Narrowing the harness's rule to two
    suites fails the formula, so the cap it admits is exact. There it also
    answers `CH_OK` only when `ch_cfg.cpu`, any 32-bit value, holds
    `CH_CPU_PROBED` and no bit `cpu_cfg.h` leaves undefined for the
    architecture, and without `CH_CPU_CONSTANT_TIME_AES` only for a
    `cipher_suites` that names no AES-GCM suite (`docs/decisions.md`
    entries 81 and 89). There it also runs `webpki_resumption_ok` only
    once the cpu rule holds. That check hashes on the path that
    `ch_cfg.cpu` names (`docs/decisions.md` entry 132).

  `quic_config.c` and `webpki_cfg.c` are real; `webpki_hostname_ok`,
  `webpki_resumption_ok` and `ct_memeq` are contract stubs.
- **Bound:** every pointer NULL or set, every count and length any
  `size_t`, the ticket age any `uint64_t`, the lifetime and both versions
  any `uint32_t`, anchor names and keys ≤ 4 B. A set anchors pointer
  holds its count, up to the harness's array of 12 entries. The rule
  reads each entry the same way, so 12 entries stand for any count.
- **Not proved:** which hostnames pass, which bindings match and which
  names repeat. Those are tested.

#### quic_keys_suite, quic_packet_suite

- **Harnesses:** `quic_keys_suite` (fast), `quic_packet_suite` (fast)
- **Build:** `SUITE=aesgcm`.
- **Proves:** the QUIC key derivations and packet protection, over each
  of the three suites:
  - the three §5.1 derivations and the §6.1 update derive at the suite's
    hash and key length, under one of the four labels of the QUIC version
    they were given, and so do the derivation and the update of a 1-RTT
    receive set, which stores no schedule and no powers;
  - the mask, the seal and the Handshake open run the cipher the key
    set's suite names, at its key length;
  - the seal counts and refuses under AES-GCM's §6.6 limit alone.

  Every cipher is a contract stub, because the AES entries run on the
  instructions.
- **Bound:** headers ≤ 8 B, payloads ≤ 8 B, packets ≤ 40 B.
- **Not proved:** the bytes. `bin/quic_suite_test` checks them.

### Certificates: provisioning and the ca modes

#### base64

- **Harness:** `base64` (fast)
- **Proves:** `base64_class` returns exactly what RFC 4648 §4's alphabet
  table returns, on all 256 bytes. It returns a class above 63 of its own
  for each of `=`, CR, LF and `-`, and one for every other byte. It reads
  the character through masks alone, because a key file's characters are
  a secret (decision 131). [Constant-time behavior](#constant-time-behavior)
  says what holds the emitted code to that. Under `CH_JWS` it proves the
  same of `base64url_class` and RFC 4648 §5's table, where `-` and `_`
  are the characters of 62 and 63 and every other byte is refused. It
  also proves that `base64url_char` is that table for every value below
  64, so each function is the other's inverse. And it proves that
  `base64_char` is §4's table, with `base64_class` as its inverse.
- **Bound:** unbounded: one byte, all 256 values, and one value, all 64.

#### pem_step

- **Harnesses:** `pem_step` (fast), `pem_step_ecdsa` (fast)
- **Proves:**
  - `pad_ok` is exactly §3.5's rule;
  - one body character's class, any byte, keeps the decoder's invariant
    on its counts from any state it admits. So induction carries that
    invariant to any input length. `base64_step` accepts no class above
    63 but `BASE64_PAD`;
  - each boundary line of each of the five labels is read safely at any
    input length: CERTIFICATE, PRIVATE KEY, EC PRIVATE KEY, EC
    PARAMETERS and X509 CRL;
  - `pem_begins_boundary` leaves its reader where it was. It answers 1
    exactly when the input opens with the 11 bytes of `-----BEGIN `.
- **Bound:** unbounded: one character, any state.

#### pem

- **Harnesses:** `pem` (fast), `pem_ecdsa` (fast), `pem_one` (fast)
- **Proves:** the PEM decoder stays safe on hostile bytes at the shipped
  caps and honors its contract: a success yields a non-empty length
  inside the caller's array, every rejection yields zero, and an input
  over `CH_PEM_MAX` is refused before a byte is read. `pem_one` proves
  the same of `pem_decode_one` under the three labels of a key file. It
  writes into the key's buffer of `CH_PEM_KEY_DER_MAX` bytes, or the EC
  PARAMETERS block's buffer of `CH_PEM_PARAMETERS_DER_MAX` bytes. An
  assertion that no block of that label is accepted in that buffer fails.
- **Bound:** inputs ≤ 64 B, which holds an accepted block of every
  label.
  [PEM input longer than 64 bytes](#pem-input-longer-than-64-bytes)
  states what holds past that.

#### x509der

- **Harnesses:** `x509der` (fast), `x509der_ecdsa` (fast), `x509der_mldsa` (fast)
- **Proves:** every DER primitive stays safe on hostile bytes at the
  rbuf shape its caller hands it, honors the pointer contracts the
  walker rests on, and consumes no more than the per-primitive cap the
  walker proof replays, in all three builds. Under `CH_PIN_MLDSA` the
  SPKI reader yields a key of exactly 2592 bytes inside its input
  (decision 157).
- **Bound:** inputs ≤ 448 B; keyusage at its 256 B extnValue cap. The
  ML-DSA-87 SPKI reader reads 2624 B, past the 2614 B of the largest
  SPKI it admits.

#### x509parse

- **Harnesses:** `x509parse` (slow), `x509parse_ecdsa` (slow), `x509parse_mldsa` (slow)
- **Proves:** the certificate walker stays safe on any entry list, with
  the primitives stubbed to their proven contracts. `ct_memeq` is one
  of them: its body made 28 of the formula's 29.5 million clauses, and
  `ct` proves it. The ECDSA and
  ML-DSA-87 builds prove the full two-entry flight. Under `CH_PIN_MLDSA`
  the signature covers the TBS span itself, and the stub of
  `mldsa87_verify` asserts that span readable in the caller's buffer and
  the context empty.
- **Bound:** ECDSA and ML-DSA-87: ≤ 256 B, two entries. RSA: ≤ 840 B,
  one entry. The ML-DSA-87 SPKI stub hands back a 2592 B key in an
  object of its own, because a list that holds the key itself took the
  formula past 8 GB at 2640 B. `x509der_mldsa` proves the real reader's
  key inside its input. Probes of `assert(0)` at the `CH_OK` tail and at
  the refusal of a leaf under its intermediate each fail, so both are
  reached at the bound.
- **Not proved:** the RSA build's two-entry walk. The RSA bound holds one
  maximum certificate plus framing, so its two-entry walk rests on the
  ECDSA proof and on the walker being identical outside the SPKI arm.

#### x509_client

- **Harnesses:** `x509_client` (fast), `x509_client_parse_ecdsa` (slow), `x509_client_parse_rsa` (slow), `x509_client_mldsa` (fast), `x509_client_parse_mldsa` (slow), `x509_client_host` (fast), `x509_verify_one_ecdsa` (fast), `x509_verify_one_rsa` (fast), `x509_verify_one_mldsa` (fast)
- **Build:** a server role. `x509_client_mldsa` and
  `x509_client_parse_mldsa` build under `PROFILE=cnsa2`, the first three
  outside it, and `x509_client_host` and the three `x509_verify_one`
  harnesses under a host server's defines.
- **Proves:** the verifier of the chain a client sends to a server that
  trusts its clients through one CA key (`x509_client.c`,
  `x509_client_ecdsa.c`, `x509_client_rsa.c`, `x509_client_mldsa.c`,
  docs/decisions.md 257).
  - `x509_client_parse_ecdsa` and `x509_client_parse_rsa` compile
    [x509parse](#x509parse)'s harness over the two copies of `x509.c`'s
    walker. Each copy stays safe on any entry list and keeps the
    walker's result contract. The key that it copies out fits
    `x509_client_leaf_info`: 64 B in the P-256 copy, and a modulus of
    256 to 384 B in the RSA copy.
  - Each copy's proof runs in a build whose own sizes are the other
    algorithm's. The P-256 copy runs where `CH_X509_KEY_MAX` is 384. The
    RSA copy runs under `CH_PIN_ECDSA`, where `CH_X509_KEY_MAX` is 64 and
    `CH_X509_MAX` is 768. So a copy that read the object's sizes fails.
  - `x509_client` proves `x509_verify_client_leaf` over stubs of both
    copies. It calls the copy of the caller's algorithm once and the
    other copy never. It gives that copy the caller's cpu value, list,
    CA key, leaf and alert, with the second pin slot empty
    (`docs/decisions.md` 334). It returns the copy's
    result and leaves the copy's alert. On `CH_OK` the leaf names the
    caller's algorithm and holds the key that the copy wrote.
  - `x509_client_parse_mldsa` compiles the same harness over
    `x509_client_mldsa.c`, the copy that the server of `PROFILE=cnsa2`
    holds, with `x509parse_mldsa`'s stubs. The object names no pin, so
    its own `CH_X509_KEY_MAX` is 384 and its `CH_X509_MAX` is 1,536. The
    copy writes a key of 2,592 B, which fits `x509_client_leaf_info`.
    `x509_client_mldsa` proves the call in that object over a stub of the
    one copy, with the same five claims as `x509_client`.
  - `x509_client_host` proves the call in a host server, which holds the
    three copies (docs/decisions.md 297), over a stub of each, with the
    same five claims.
  - `x509_verify_one_ecdsa`, `x509_verify_one_rsa` and
    `x509_verify_one_mldsa` prove `verify_one` in each copy as a host
    server compiles it, over a stub of the verifier's `_cpu` entry. The
    copy calls it once for each key length it admits, and never for
    another. The call gets the caller's cpu value, key and signature,
    and the digest or the TBS of the signed part. `verify_one` returns
    the verifier's verdict (`docs/decisions.md` 334).
- **Bound:** the P-256 copy: ≤ 256 B, two entries. The RSA copy: ≤ 840 B,
  one entry. The ML-DSA-87 copy: ≤ 256 B, two entries, with the key in an
  object of its own, as in `x509parse_mldsa`. These are
  [x509parse](#x509parse)'s bounds, and that entry argues them.
- **Not proved:** a copy's two rules that differ from `x509.c`'s. The
  leaf's one purpose is a byte compare, which the stub of `ct_memeq`
  answers either way. The entry cap of 768 B, 1,536 B or 7,808 B is
  above each proof's bound.
- **Tested instead:** `bin/x509_client_test` and
  `bin/x509_client_test_ecdsa` hold the copy that an algorithm picks,
  the leaf's purpose, and each cap at its last length and one byte past
  it, on chains that OpenSSL issued. `bin/diff` and `bin/diff_ecdsa`
  hold both copies to `Spec.X509.parse .client` on every row family of
  the server's chain. `bin/x509_client_test_mldsa` holds the ML-DSA-87
  copy the same way, on chains that the test-only signer signs, and
  `bin/diff_x509_mldsa` holds it to `Spec.X509.parse .client .mldsa`.

#### x509_client_read

- **Harnesses:** `x509_client_read_leaf` (fast), `x509_client_read_key` (fast), `x509_client_read_leaf_mldsa` (fast), `x509_client_read_key_mldsa` (fast), `x509_client_read_key_host` (fast)
- **Build:** a server role. The two harnesses without a suffix prove the
  readers outside `PROFILE=cnsa2`, and the two with `_mldsa` under that
  profile's server. `x509_client_read_key_host` proves the key reader
  under a host server's defines. The leaf reader compiles there as it
  does outside the profile.
- **Proves:** the two readers of a leaf whose key a pin may name
  (`x509_client.c`, docs/decisions.md 257, INV-5) are memory safe and
  free of UB, and keep `x509_client.h`'s contracts.
  - `x509_client_read_leaf` answers `CH_OK` exactly for a list that RFC
    9846 §4.5.1 frames whole and whose first certificate
    `x509_pem_read_subject_key` took. Its count of entries is the count
    of a walk on indices that the harness writes apart from the code. It
    gives that reader the first entry's certificate once, and no
    certificate of a list that it could not frame. The
    SubjectPublicKeyInfo is the one that reader gave, inside the leaf.
    Outside the profile the reader's hash is `sha256_of`'s, over that
    SubjectPublicKeyInfo. Under the profile it hashes nothing, since a pin
    there is the whole key. Every refusal is `CH_EPROTO`, with the
    framing rule's alert or with bad_certificate for a leaf that does not
    read.
  - `x509_client_read_key` answers 1 exactly when one of
    `x509_der.h`'s key readers took the whole input. Outside the profile
    it calls the P-256 reader first, and the RSA reader only when the
    P-256 one did not take the input. In a host server it calls the
    ML-DSA-87 reader after them, only when neither took the input
    (docs/decisions.md 297). Under the profile it calls the ML-DSA-87
    reader alone, once. The key, its length and its algorithm
    are that reader's, and every other byte of the leaf is 0.
- **Bound:** a list ≤ 20 B, which holds three entries. Outside the
  profile a SubjectPublicKeyInfo ≤ 448 B and a key of 64 B or of 256 to
  384 B. Under it a SubjectPublicKeyInfo ≤ 2,624 B and a key of 2,592 B.
  In a host server a SubjectPublicKeyInfo ≤ 2,624 B and a key of each of
  the three lengths.
- **Not proved:** that a leaf's key is the key of its certificate's
  subject: the readers verify nothing. `x509_pem_read_subject_key`,
  `sha256_of`, `x509_read_spki_ecdsa`, `x509_read_spki_rsa` and
  `x509_read_spki_mldsa` are
  contract stubs. [x509_pem](#x509_pem) and [x509der](#x509der) prove
  what they state. A stub of a key reader gives its key as an object of
  exactly the key's length, so a read of one byte past the key fails.
- **Tested instead:** `bin/x509_client_test` holds both readers on
  certificates that OpenSSL issued, and 26 mutants of the two readers
  each fail it. `bin/diff_x509_client` holds both to
  `Spec/X509Client.lean`'s `readLeaf` and `readKey`, which read the leaf
  and the key through the spec's own readers and not through a stub
  ([What `make diff` runs](#what-make-diff-runs)). Under the profile,
  `bin/srv_client_mldsa_test` and `bin/diff_srv_client_mldsa` hold both
  readers on chains that the test-only signer makes, the second to the
  spec's `readKeyMldsa`.

#### x509ca

- **Harnesses:** `x509ca` (fast), `x509ca_ecdsa` (fast), `x509ca_mldsa` (fast)
- **Proves:** the provisioning walk stays safe on any input and honors
  its contract: a success yields a key inside `CH_X509_KEY_MAX`, and
  every rejection yields zero with the key wiped. DER primitives are
  stubbed to the contracts [x509der](#x509der) proves. The SPKI stub
  deliberately returns lengths outside the real range, so the entry's
  own bound check is what keeps the copy in range.
- **Bound:** any input; decoded certificate ≤ `CH_X509_MAX`.
  `x509ca_mldsa` proves the 2592 B key under a `CH_X509_MAX` of 2688 B
  in place of the build's 7808: at 7808 the formula passed 8 GB. The
  stub's key length still runs past `CH_X509_KEY_MAX`, so the entry's
  length check meets both sides, and the walk reads `CH_X509_MAX`
  nowhere else (decision 157).

### Certificates: the PEM files an operator provisions

The three calls of `pem_files.h` (decision 131) are proved in layers.
Each harness stubs the layer below to the contract that the layer's own
harness proves.

#### pem_blocks

- **Harness:** `pem_blocks` (fast)
- **Proves:** `pem_blocks_init` and `pem_blocks_next` stay safe on any
  text, under any of the five labels and into a buffer of any size. The
  driver makes the calls a caller makes, until the text ends or a rule
  breaks. The two calls honor their contract:
  - a read names the DER this call appended, 1 byte or more, inside the
    buffer, with the writer's sticky error clear;
  - an end appends nothing and leaves the reader empty;
  - every call returns one of the three values, and hands `pem_read_block`
    the label its caller named.

  Under the text rule (decisions 131 and 170) the scan asks
  `pem_begins_boundary` about each byte in turn and skips none unasked:
  - its first question is about the text's first byte. That is the
    input's first byte, or after a block the byte after the LF that ends
    the END line's line;
  - each next question is about the byte after the last one;
  - a call that ends the run asked about each byte to the end, or had no
    byte to ask about.

  The scan stops at the first byte where the answer is 1. A block opens
  only there, and only at the start of a line. A call that met
  `-----BEGIN ` never returns an end. [pem_step](#pem_step) proves the
  answer exact, so the text a file skips holds no `-----BEGIN `.

  `pem.c`'s two calls are stubbed to what [pem](#pem) and
  [pem_step](#pem_step) prove.
- **Bound:** text ≤ 64 B, which holds two blocks of the stub's 27 bytes
  and the gaps around them. The driver makes three calls, and a buffer
  holds up to 8 bytes. An assertion that no call after the first reads a
  block fails. Assertions that `-----BEGIN ` inside a line never refuses,
  and that the scan after a block never ends the run, fail too. Two mutants of `pem_blocks.c` fail
  two assertions and no other. One assertion holds the first question,
  and the other holds a call that asked about no byte. One mutant skips
  the text's first byte unasked, and the other skips its first line.
  `bin/pem_files_test` catches both too.
- **Not proved:** that `pem_read_block` refuses a BEGIN line of another
  label, since the stub answers either way. `Spec/PemBlocks.lean`'s
  `readBlock?_begins` proves it of the model's block reader.
  `readCertificates?_begins` proves the rule over a whole run of the
  model, a chain's or a bundle's: `-----BEGIN ` starts only at the start
  of a line, and CERTIFICATE's BEGIN line starts there. `bin/diff_pem_files`
  and `bin/pem_files_test` hold the C to them.

#### x509_pem

- **Harnesses:** `x509_pem` (fast), `x509_pem_key` (fast), `x509_pem_rsa` (fast), `x509_pem_rsa_integer` (slow)
- **Proves:**
  - the certificate walk stays safe on any certificate of up to 2^40
    bytes. On success it points the subject Name and the
    SubjectPublicKeyInfo at whole TLVs of two bytes or more inside the
    certificate, the Name first. The DER primitives are stubbed to what
    [x509der](#x509der) proves;
  - the P-256 key compare returns 1 only for exactly 91 bytes, over any
    input of up to 2^40 bytes;
  - the PKCS #8 and SEC 1 readers stay safe on any DER of up to one byte
    past `CH_PEM_KEY_DER_MAX`, over the real primitives. Any point they
    return lies inside the DER, and a refusal writes no byte of the
    scalar;
  - `x509_pem_parameters_are_p256` stays safe on any DER of up to one
    byte past `CH_PEM_PARAMETERS_DER_MAX`, and answers 1 only for the 10
    bytes of prime256v1's OBJECT IDENTIFIER;
  - in a server role (decision 184), the RSA PKCS #8 reader and the RSA
    key compare (`x509_pem_rsa`) stay safe on any input of up to 2^40
    bytes, over the stubs of the DER primitives. Each of the seven
    INTEGERs the reader returns lies inside the DER. Over the real
    primitives the reader gave no verdict in 20 minutes.
    `x509_pem_integer_to_bytes` (`x509_pem_rsa_integer`) stays safe on
    content of up to two octets past its field, at the two field lengths
    the key call passes at the bound of 384: 384 and 192 bytes. Over fields of up to 6 bytes and content
    of up to 8 octets, it answers 1 exactly for a canonical non-negative
    INTEGER that fits, and then the field holds the value, padded on the
    left with zero bytes. `bin/pem_files_rsa_test` holds the RSA key
    compare's verdict on OpenSSL's leaves.
- **Bound:** each input is a heap object of its exact length. The
  certificate walk and the key compare take up to 2^40 bytes, which
  stands for no cap. The key call passes its caller's leaf with no cap of
  its own. A
  key's DER and an EC PARAMETERS DER take up to one byte past their real
  caps.

#### pem_files

- **Harnesses:** `pem_files` (fast), `pem_files_host` (fast)
- **Proves:** the calls stay safe and honor their contracts over
  any input and any buffers the caller gives. Every reader below them is
  stubbed to its proven contract, and `p256_ecdh_keygen` to its header's.
  - A chain's certificates lie back to back inside the caller's DER buffer,
    1 to `chain_max` of them, and each one's outer fields were read.
  - A bundle's Names and keys lie inside the caller's DER buffer, 1 to
    `anchor_max` of them.
  - A file's CRLs lie inside the caller's DER buffer, 1 to `crl_max` of
    them, and `webpki_crl_read` took each one ([webpki_crl](#webpki_crl)).
  - A key is accepted only under a `cpu` value the object takes. Its
    point is the one `p256_ecdh_keygen` wrote,
    under the multiply answer that `cpu` gives, and the leaf was asked
    about that point and answered yes. A NULL leaf is asked nothing
    (docs/decisions.md 275).
  - Each call names the labels it reads: CERTIFICATE for a chain and a
    bundle, and the three key labels for a key. Each key reader runs only
    on the DER of its shape's key block, in a run of blocks that ended:
    the PKCS #8 reader after a PRIVATE KEY block alone, and the SEC 1
    reader after an EC PRIVATE KEY block alone, or after an EC PARAMETERS
    block whose check answered yes. The check reads the DER that the block
    wrote, and no other byte of its buffer.
  - Every refusal zeroes the key's two outputs and counts 0.

  `pem_files` runs in a device object, where a `cpu` value of 0 alone is
  taken. `pem_files_host` runs in a host object, where the value needs
  `CH_CPU_PROBED`, holds no undefined bit, and picks the multiply. The
  stub of the outer-field reader puts the Name and the key anywhere in
  the certificate, the Name first, as [x509_pem](#x509_pem) proves.
- **Bound:** any input; up to 4 entries and 16 bytes of DER buffer; a
  leaf of up to 16 bytes, or NULL. Each
  pass of a call's loop over the blocks runs the same steps, so these
  sizes stand for any buffers a caller gives. Four probes fail in both
  objects. So the formulas reach a chain and a bundle that fill their
  entries, and a key with an EC PARAMETERS block and one without.
- **Not proved:** the composition's values, and the chain's bound of 255
  certificates, which lies past the formula's entries.
  `bin/diff_pem_files` holds the three calls to `Spec/PemFiles.lean`.
  `bin/pem_files_test` decodes real files, holds 255 certificates and
  refuses 256, and searches the stack the key call leaves.
- **Violations:** each of these mutants is caught by
  `bin/pem_files_test`:
  - the grammar: `inv05-pem-sec1-curve-optional`,
    `inv05-pem-sec1-curve-unchecked`, `inv05-pem-sec1-trailing-field`,
    `inv05-pem-pkcs8-outer-length-unchecked`,
    `inv05-pem-cert-outer-length-unchecked`,
    `inv05-pem-bundle-lone-cr-ends-line`,
    `inv05-pem-bundle-inner-begin-skipped` and
    `inv05-pem-bundle-other-label-skipped`;
  - the EC PARAMETERS block: `inv05-pem-key-parameters-any-curve`,
    `inv05-pem-key-parameters-trailing-byte` and
    `inv05-pem-key-parameters-before-pkcs8`;
  - the caller's buffers and the bound of 255:
    `inv05-pem-chain-entries-unchecked`,
    `inv05-pem-anchors-entries-unchecked`,
    `inv05-pem-chain-count-past-255`,
    `inv05-pem-chain-buffer-one-byte-over` and
    `inv05-pem-anchors-buffer-one-byte-over`;
  - the composition: `inv05-pem-key-leaf-unchecked`,
    `inv05-pem-key-file-point-unchecked`, `inv05-pem-chain-unframed`,
    `inv05-pem-key-alone-refused`, `inv05-pem-key-empty-leaf-taken`,
    `inv05-pem-key-alone-point-unchecked`,
    `inv05-pem-anchors-skip-non-certificate`,
    `inv05-pem-key-other-label-after-key` and `inv14-pem-key-cpu-unchecked`;
  - the anchor index past one byte: `inv33-webpki-anchor-index-one-byte`;
  - the wipes: `inv17-pem-key-der-not-wiped` and
    `inv17-pem-key-scalar-not-wiped`.

  `bin/pem_files_host` catches `inv16-pem-key-multiply-ignores-cpu`.
  The `pem_files` proof catches `inv05-pem-key-parameters-length-unchecked`.
  That mutant checks the whole buffer of the EC PARAMETERS block. Then
  only a byte that an earlier call left in the buffer tells it apart, so
  no test catches it on every compiler.
  The RSA key call has its own entry, [pem_files_rsa](#pem_files_rsa).
  Where the calls live is held by `inv05-pem-reader-in-raw-client`
  (`make lint-trust-separation`), `inv20-pem-files-called-by-srv`
  (`make lint-invariants`), `inv35-anchors-not-transport-named`
  (`lib-check`) and `inv36-header-pem-files-outside-server`
  (`make lint-zig-build`).

#### pem_files_rsa

- **Harnesses:** `pem_files_rsa` (fast), `pem_files_rsa_host` (fast)
- **Proves:** `ch_rsa_key_from_pem` (decision 184) stays safe and honors
  its contract over any input. Every reader below it is stubbed to its
  proven contract, and the signers and verifiers to their headers'.
  - A key is accepted only under a `cpu` value the object takes, and
    only after one PRIVATE KEY block alone and the end of the run. Its
    `n_len` lies inside `rsa.h`'s bound.
  - The leaf was asked about the key's own modulus and answered yes, or
    the leaf is NULL and was asked nothing (docs/decisions.md 275).
  - The ladder signed, and its signature verified under that modulus.
    In a host object under `CH_CPU_CONSTANT_TIME_MULTIPLY`,
    `rsa_sign64.c` signed too, and its signature verified. In a host
    object both primes' top bits are set in the key.
  - Every refusal zeroes every byte of the key.

  `pem_files_rsa` runs in a device object and `pem_files_rsa_host` in a
  host object. The DER buffer is the call's own array, which CBMC lets hold
  any bytes, so the stub of the block reader writes none of them.
- **Bound:** any input; the buffer of `CH_PEM_RSA_KEY_DER_MAX` bytes at a
  modulus bound of 384; a leaf of up to 16 bytes, or NULL.
- **Not proved:** the values. `bin/pem_files_rsa_test` and
  `bin/pem_files_rsa_host` read OpenSSL's keys, compare the integers with
  the ones Python read, and search the stack the call leaves.
- **Violations:** each of these mutants is caught by
  `bin/pem_files_rsa_test`: `inv05-pem-rsa-key-leaf-unchecked`,
  `inv05-pem-rsa-ladder-check-skipped`,
  `inv05-pem-rsa-prime-top-bit-unchecked`,
  `inv05-pem-rsa-integer-leading-zero-admitted`,
  `inv05-pem-rsa-integer-negative-admitted`,
  `inv05-pem-rsa-integer-one-octet-over`,
  `inv14-pem-rsa-key-cpu-unchecked`, `inv17-pem-rsa-key-der-not-wiped`,
  `inv17-pem-rsa-crt-buffer-not-wiped`,
  `inv17-pem-rsa-refusal-keeps-key`, `inv05-pem-rsa-key-alone-refused`,
  `inv05-pem-rsa-key-alone-unsigned` and
  `inv05-pem-rsa-key-empty-leaf-taken`. `bin/pem_files_rsa_host` catches
  `inv05-pem-rsa-crt-check-skipped`.

### Certificates: TRUST=webpki

#### webpki_spki

- **Harness:** `webpki_spki` (fast)
- **Proves:** `webpki_read_spki` over any bytes, with the real DER
  primitives:
  - it reads no byte outside the input, a heap object of exactly its
    length;
  - a success leaves the reader's error clear and consumes exactly the
    length of the returned key's canonical encoding, at most 550 bytes
    (the largest SubjectPublicKeyInfo the modulus check admits). Every
    part of that encoding has a minimum size, so the equality leaves no
    container buffer for a byte after its last field;
  - the key lies inside the consumed bytes and has its algorithm's
    shape: an RSA modulus of 256 to `CH_RSA_MODULUS_MAX` bytes in steps
    of 8 with its top and low bits set, a 64-byte P-256 point, or a
    96-byte P-384 point.
- **Bound:** inputs ≤ `CH_WEBPKI_CERT_MAX` (3,072 B),
  `CH_RSA_MODULUS_MAX` 512.
- **Not proved:** whether the point is on the curve; that is tested.
  `p256_ecdsa_verify` and `p384_ecdsa_verify` check it, and the `p256`
  and `p384` harnesses call that check for memory safety with no
  assertion on its result. `test/webpki_sigalg_test.c` gives
  `webpki_verify` signatures forged for the point (1, 0), which only the
  curve check refuses.

#### webpki_sigalg

- **Harnesses:** `webpki_sigalg` (fast), `webpki_sigalg_host` (fast)
- **Build:** `TRUST=webpki`. `webpki_sigalg_host` compiles the same
  harness with `-DCH_CPU_RUNTIME`, as a host object compiles the file.
- **Proves:**
  - `webpki_read_sigalg` over any bytes in a heap object of exactly
    their length: it reads no byte past the end, and a success yields
    one of the four algorithms and consumes exactly its encoding.
  - `webpki_verify` over any certificate and signer, with the key in an
    anchor buffer or in the certificate buffer, and both hashes and the
    three verifiers stubbed to their contracts:
    - a TBS over the cap, an unknown algorithm, or a key of the other
      family calls no hash and no verifier;
    - the hash is the one the algorithm names, over the DER SEQUENCE
      header for the TBS length, checked against bytes the harness
      writes itself, and then exactly the TBS;
    - the verifier is the one the key's algorithm names, and it gets the
      signer's key and the certificate's signature at their own lengths;
    - `p256_ecdsa_verify` gets the digest's first 32 bytes, and
      `p384_ecdsa_verify` the SHA-384 digest or 16 zero bytes then the
      SHA-256 digest (FIPS 186-4 §6.4);
    - the verdict is the verifier's.
  - In `webpki_sigalg_host`, each hash call and the RSA and P-256
    verifiers get the caller's cpu value through their `_cpu` entries
    (`docs/decisions.md` 334).
- **Bound:** inputs ≤ `CH_WEBPKI_CERT_MAX`, TBS lengths to one byte past
  it.

#### webpki_time

- **Harness:** `webpki_time` (fast)
- **Proves:**
  - the `TRUST=webpki` Time reader stays safe on hostile bytes from any
    reader state, any position and either err value included. A success
    leaves err clear, consumes exactly one Time TLV (15 or 17 bytes),
    and yields a packed date inside [19500101000000, 99991231235959];
  - the reader of an anchor's dates, `webpki_read_anchor_time`, the same
    way. It takes a GeneralizedTime of any year (docs/decisions.md 263),
    so its packed date lies inside [101000000, 99991231235959], from
    0000-01-01T00:00:00Z;
  - the clock packer stays safe over every uint64, its clamp at
    9999-12-31T23:59:59Z included, and yields a value inside the same
    range.
- **Bound:** Time bytes ≤ 40 B; the clock at its full range.
- **Not proved:** that the packer keeps the order of clocks. Asserted
  over two nondet clocks, it returned no verdict in 30 minutes. The
  evidence for that order is `Spec.WebpkiTime.packSeconds_mono` and the
  differential; see
  [The subjectAltName walk against a full-length hostname](#the-subjectaltname-walk-against-a-full-length-hostname).

#### webpki_name

- **Harness:** `webpki_name` (fast)
- **Proves:**
  - the `TRUST=webpki` hostname shape check stays safe over any host and
    honors the contract `webpki_match_san` depends on: a name it accepts
    is 1..253 bytes of `[A-Za-z0-9.-]`, so it holds no NUL and no `*`,
    and every `-` in it has a byte other than a dot on each side, so no
    label starts or ends with `-`;
  - the per-entry dNSName compare, both its exact and its wildcard arm,
    stays safe over any presented name against any host.
- **Bound:** host ≤ `CH_HOSTNAME_MAX` (253 B), the real bound; presented
  name ≤ `CH_WEBPKI_EXT_TLV_MAX` (1024 B), the Extension bound, which no
  dNSName inside an Extension exceeds.

#### webpki_san

- **Harness:** `webpki_san` (fast)
- **Proves:** the subjectAltName walk, in two parts like
  [pem_step](#pem_step) and [pem](#pem):
  - reading one GeneralName entry (its tag, its length, its content, the
    dNSName compare) is safe from any reader state, any position and
    either err value included. An entry it accepts starts with one of
    the nine GeneralName tags, leaves err clear, and moves the position
    forward by two or more bytes and never past the end, which is why
    the loop ends;
  - `webpki_match_san` whole (the SEQUENCE header, its length check, the
    loop over entries) is safe on any bytes.

  The host is short in both parts: the walk passes it to the compare
  without change and reads no byte of it, and [webpki_name](#webpki_name)
  proves that compare with a 253-byte host and a presented name of up to
  1024 bytes; see
  [The subjectAltName walk against a full-length hostname](#the-subjectaltname-walk-against-a-full-length-hostname).
- **Bound:** one entry at `CH_WEBPKI_EXT_TLV_MAX` (1024 B), the real
  bound; the whole walk ≤ 32 B; host ≤ 16 B. At 64 B the unrolled loop
  returned no verdict in 16 minutes, and before the split the walk at
  1024 B was still being converted at 30 minutes.

#### webpki_common_name

- **Harness:** `webpki_common_name` (fast)
- **Proves:** the commonName reader that matches a leaf with no
  subjectAltName under a flagged anchor (docs/decisions.md 296), in two
  parts like [webpki_san](#webpki_san):
  - reading one AttributeTypeAndValue (its SEQUENCE, its type's OID, its
    value's tag and length, the compare with id-at-commonName) is safe
    from any reader state, any position and either err value included.
    An attribute it reads leaves err clear, moves the position forward
    by two or more bytes and never past the end, which is why the loop
    over a SET ends, counts one commonName at most, and writes a value
    that lies inside the bytes it consumed;
  - `webpki_match_common_name` whole (the Name's SEQUENCE, the loops over
    the SETs and their attributes, the compare) is safe on any bytes and
    answers 0 or 1.

  The host is short, as in [webpki_san](#webpki_san): the reader passes
  it to the compare without change, and [webpki_name](#webpki_name)
  proves that compare at the real bounds. `test/webpki_name_common_name.h`
  tests which Names match.
- **Bound:** one attribute in a SET of up to 256 B; the whole Name ≤ 32 B;
  host ≤ 16 B.

#### webpki_ext

- **Harnesses:** `webpki_ext` (slow), `webpki_ext_one` (slow), `webpki_ext_walk` (slow)
- **Proves:** the certificate extension walk, in parts like
  [webpki_san](#webpki_san).
  - `webpki_ext` proves the pieces that read one element, the first
    three over heap objects of exactly their input's length, so none
    reads a byte past the end:
    - one KeyPurposeId from any reader state, for either purpose an arm
      names, which, when accepted, leaves err clear and moves the
      position forward by three bytes or more and never past the end, so
      the purposes loop ends;
    - `x509_read_extension` at the 1024-byte cap from any reader state,
      whose accepted Extension takes 7 to 1024 bytes with its extnID and
      extnValue inside them;
    - basicConstraints over any extnValue, cA 0 or 1 and a
      pathLenConstraint from −1 to 32767;
    - the decoders of a subjectKeyIdentifier and an
      authorityKeyIdentifier over any extnValue, each answering 0 or 1;
    - the whole purposes loop;
    - `id_repeats` over any table of up to 15 extnIDs, each a heap
      object of 1 to 16 bytes, which answers 1 exactly when an entry
      holds the extnID's bytes, as the harness's own compare finds.
  - `webpki_ext_one` judges one Extension from any reader state and any
    walk state before it. A refusal names one of the two alerts. An
    accepted one consumes 7 to 1024 bytes, gives its extnID of 1 to 16
    bytes inside them, and adds at most one seen bit not already set, with
    the critical bit beside basicConstraints' alone. It moves san only
    with subjectAltName's extnID, its bit set and san inside the consumed
    bytes. It moves is_ca and path_len only with basicConstraints'
    extnID, is_ca set for the three issuer arms alone, and the two issuer
    arms of the web profile take a critical one alone (docs/decisions.md
    296). It
    moves values only from `WEBPKI_VALUES_HOLD` to
    `WEBPKI_VALUES_REFUSED`, after a stub of `x509_extension_value_ok`
    that asserts the extnID and the extnValue are readable
    (docs/decisions.md 265). The three lines compile with
    `-DCH_TRUST_WEBPKI`, because the step is in that build alone.
  - `webpki_ext_walk` runs `webpki_read_extensions` whole, the field
    read from its first byte, under any value of the arm, the two RFC5280
    arms included (docs/decisions.md 296). On `CH_OK` the arm's required
    extensions were seen, is_ca is set for the three issuer arms alone, the
    two issuer arms of the web profile saw a critical basicConstraints,
    path_len is −1 on a leaf, and san is inside the consumed bytes
    and present on a server's leaf. A value that names no arm reads as a
    server's leaf. values moves only from `WEBPKI_VALUES_HOLD` to
    `WEBPKI_VALUES_REFUSED`. Asserting 0 on each arm's success tail fails
    both, so both tails are reached.
- **Bound:** one KeyPurposeId, `x509_read_extension`, basicConstraints
  and the two key identifiers at `CH_WEBPKI_EXT_TLV_MAX` (1024 B), the
  real bound; the purposes loop ≤ 64 B; the repeat check over 15 extnIDs,
  the most the walk holds when it asks, of 16 B or fewer, the most
  `x509_read_extension` takes, both real bounds; one judged Extension
  ≤ 96 B; the whole walk ≤ 48 B, which holds the leaf's shortest
  accepted field of 47 B.
  - One judged Extension at 128 B returned no verdict in 31 minutes.
  - The whole walk from any reader state converged at 40 B and returned
    no verdict at 48 B in 31 minutes; from the first byte it returned
    none at 64 B in 30 minutes.

#### webpki_cert

- **Harness:** `webpki_cert` (fast)
- **Proves:** `webpki_parse_certificate` over any bytes and any arm
  value, with the four readers it hands fields to
  (`webpki_read_sigalg`, `webpki_read_time`, `webpki_read_spki`,
  `webpki_read_extensions`) stubbed to the contracts their own harnesses
  prove and the DER primitives real:
  - it reads no byte outside the certificate, a heap object of exactly
    its length, so a read one past the end fails a bounds check at any
    length;
  - it returns `CH_OK` or `CH_EPROTO`, and a refusal leaves
    `ALERT_BAD_CERTIFICATE` or sets `ALERT_UNSUPPORTED_CERTIFICATE`;
  - a success leaves the alert untouched and is at most
    `CH_WEBPKI_CERT_MAX` bytes;
  - tbs lies inside the certificate; issuer, subject, the key and a
    non-NULL san lie inside tbs; the signature is non-empty, inside the
    certificate and after tbs;
  - notBefore is no later than notAfter, the algorithm values are in
    range, and is_ca is 1 for the three issuer arms and 0 for every other
    value, with that arm's extensions seen (docs/decisions.md 296);
  - values is `WEBPKI_VALUES_REFUSED`, or `WEBPKI_VALUES_HOLD` after
    `x509_extension_name` took both Names. A stub of that check asserts
    the Name is readable and answers either verdict (docs/decisions.md
    265).

  Asserting at the success tail that the length is under
  `CH_WEBPKI_CERT_MAX` fails, so a certificate at the cap reaches the
  tail.
- **Bound:** certificates ≤ 3,073 B, the real bound and the first length
  refused.
- **Not proved:** the stubbed `webpki_read_extensions` contract past
  `webpki_ext_walk`'s bound, the only bound it is proven at; see
  [The extension walk over a full-size extensions field](#the-extension-walk-over-a-full-size-extensions-field).

#### webpki_cert_anchor

- **Harness:** `webpki_cert_anchor` (fast)
- **Proves:** `webpki_parse_anchor_certificate`, the parse of an
  anchor's own certificate (docs/decisions.md 263), over the same bytes,
  arms and stubs as [webpki_cert](#webpki_cert), whose file it includes:
  - the contract of `webpki_cert`, with sigalg `WEBPKI_SIG_NOT_READ` and
    values `WEBPKI_VALUES_NOT_READ`, and the Name check never called;
  - it calls neither `webpki_read_sigalg` nor `webpki_read_time`, whose
    stubs assert that, and reads each date through the stub of
    `webpki_read_anchor_time`;
  - it frames the serial, the TBS signature field and the outer
    signatureAlgorithm, and compares neither signature field, so it calls
    `ct_memeq` on the version alone.

  One formula over both parses passed the runner's memory cap, so each
  parse has its own line.
- **Bound:** as [webpki_cert](#webpki_cert).
- **Not proved:** as [webpki_cert](#webpki_cert), and that the stub of
  `webpki_read_anchor_time` is the reader; [webpki_time](#webpki_time)
  proves the reader.

#### webpki_crl

- **Harness:** `webpki_crl` (fast)
- **Build:** a server role beside `TRUST=webpki`.
- **Proves:** the reader of a certificate revocation list
  (`webpki_crl.c`, docs/decisions.md 262, INV-88) is memory safe and free
  of UB over any bytes and any answer of the DER primitives it calls.
  Also:
  - `webpki_crl_read` answers 1 only with the TBSCertList and the
    signature inside the input, the issuer Name and revokedCertificates
    inside the TBSCertList, revokedCertificates NULL exactly when it is
    empty, an issuer of 2 bytes or more, a signature of 1 byte or more,
    both dates in the packed range, and an algorithm the walk takes;
  - `webpki_crl_lists`, over a CRL the reader filled and any serial
    number of up to 3 bytes, reads inside the CRL and answers 0 or 1;
  - `webpki_crls_ok` refuses an entry with no bytes.
- **Bound:** inputs of up to 96 bytes, which hold a CRL with one entry,
  and serial numbers of up to 3 bytes.
- **Not proved:** the DER's grammar. `x509_read_header`, `x509_skip`,
  `x509_read_exact`, `x509_read_bitstring` and `x509_read_extension` are
  contract stubs that consume any count of bytes their real bodies could,
  and [x509der](#x509der) proves them. `webpki_read_sigalg` and
  `webpki_read_time` are the stubs of [webpki_cert](#webpki_cert). With
  `x509_der.c` real, the formula passed 13 GB at 96 bytes and gave no
  verdict. `bin/webpki_crl_test` runs the reader over CRLs that OpenSSL
  signed, each breaking one rule.

#### webpki_crl_check

- **Harness:** `webpki_crl_check` (fast)
- **Build:** a server role beside `TRUST=webpki`.
- **Proves:** the check of a client's path against the server's CRLs
  (`webpki_crl_check.c`, docs/decisions.md 262, INV-88) is memory safe and
  free of UB over any certificate list, either scope, any anchors and any
  clock. Also:
  - `CH_OK` leaves the alert as it was, and comes only after each
    checked certificate had a CRL that did not list it: the leaf under
    `CH_CRL_SCOPE_LEAF`, and each certificate of the path under
    `CH_CRL_SCOPE_CHAIN`;
  - a CRL is asked about a serial number only after its signature
    verified;
  - a CRL that lists a checked certificate ends the check with
    `CH_EAUTH` and certificate_revoked.
- **Bound:** lists of up to 48 bytes, paths of 1 or 2 certificates, and
  1 or 2 CRLs.
- **Not proved:** that a CRL lists a serial number, or that its
  signature is valid. `webpki_crl_read`, `webpki_crl_lists`,
  `webpki_read_entry`, `webpki_parse_certificate`, `webpki_read_spki`,
  `webpki_verify_signed` and `webpki_pack_seconds` are contract stubs, and
  the DER primitives are real. [webpki_crl](#webpki_crl) proves the
  reader. `bin/webpki_crl_test` checks the r2 chain against CRLs that
  OpenSSL signed, and `bin/srv_client_auth_test` runs whole handshakes.

#### webpki_cert_key

- **Harness:** `webpki_cert_key` (fast)
- **Proves:** `webpki_read_certificate_key`, the reader a leaf pinned
  with no anchor goes through (`docs/decisions.md` entry 65), over any
  bytes, with [webpki_cert](#webpki_cert)'s four reader stubs:
  - it reads no byte outside the certificate, a heap object of exactly
    its length, so a read one past the end fails a bounds check at any
    length;
  - it returns `CH_OK` or `CH_EPROTO` with one of the two alerts;
  - a success keeps the alert, is at most `CH_WEBPKI_LEAF_PIN_CERT_MAX`
    bytes, and puts tbs inside the certificate; issuer, subject and the
    SubjectPublicKeyInfo TLV inside tbs; and the key inside that TLV;
  - on every return, the extensions reader and the Name check never ran,
    values is `WEBPKI_VALUES_NOT_READ`, and the fields the call does not
    write are untouched.

  Asserting at the success tail that the length is under
  `CH_WEBPKI_LEAF_PIN_CERT_MAX` fails, so a certificate at the cap
  reaches the tail.
- **Bound:** certificates ≤ 16,376 B: `CH_WEBPKI_LEAF_PIN_CERT_MAX`, the
  real bound, which one entry of the largest Certificate message holds,
  and the first length refused. cbmc gives each read at a symbolic offset
  into a fixed-size array clauses in proportion to its length, so a
  fixed array of that size made 78 million clauses and a 9.1 GB solve;
  the certificate is a heap object of symbolic size instead, 0.8 million
  clauses and 0.44 GB.

#### webpki_chain

- **Harness:** `webpki_chain` (fast)
- **Proves:** `webpki_verify_chain` over any CertificateEntry list and
  any anchor array, with the ten calls it makes
  (`webpki_parse_certificate`, `webpki_parse_anchor_certificate`,
  `webpki_read_spki`, `webpki_verify`, `webpki_match_san`,
  `webpki_match_common_name`, `webpki_web_profile_holds`,
  `webpki_pack_seconds`, `webpki_values_ok`, `ct_memeq`) stubbed to the
  contracts their own harnesses prove. `webpki_web_profile_holds`'s stub
  answers either verdict on any arm, and
  [webpki_common_name](#webpki_common_name) proves the commonName reader:
  - each anchor carries no certificate or one of 1 to 8 B, and any flags.
    The walk reads an anchor's certificate through the anchor parse
    alone, after the leaf, under the RFC5280 issuer arm when the anchor
    holds `CH_ANCHOR_RFC5280` and the web profile's otherwise. It reads
    every entry of the list through `webpki_parse_certificate` alone,
    under the RFC5280 arms when an anchor of the configuration holds the
    bit and the web profile's otherwise (docs/decisions.md 296);
  - it returns `CH_OK`, `CH_EPROTO` or `CH_EAUTH`;
  - a refusal names one of the five alerts `webpki.h`'s table lists;
  - a success keeps the caller's alert and copies out a leaf key of at
    most `CH_WEBPKI_KEY_MAX` bytes under one of the three key
    algorithms;
  - the parse stub answers `WEBPKI_VALUES_HOLD` or
    `WEBPKI_VALUES_REFUSED` for each entry of the list, and on a success
    no entry the walk parsed answered `WEBPKI_VALUES_REFUSED`. The walk
    calls `webpki_values_ok` on an anchor's certificate alone, and
    [webpki_values](#webpki_values) proves the call (docs/decisions.md
    265).

  Asserting 0 at the success tail fails, so the tail is reached.
- **Bound:** lists ≤ 48 B, which holds eight framed entries of 6 bytes
  each, so entries past `CH_WEBPKI_FLIGHT_ENTRIES`, which are framed and
  not stored, and the `CH_WEBPKI_CHAIN_MAX` refusal are inside it; 2 anchors of ≤ 8 B
  each.
- **Not proved:** which chains it accepts. The verify and match stubs
  answer an unconstrained verdict, so the formula says nothing about
  soundness. The `ct_memeq` stub asserts that it may read both Names and
  answers an unconstrained verdict too, so the formula does not say
  which Names the walk finds equal; the [ct](#ct) harness proves the
  comparison. `Spec.Webpki.verifyChain_ok` states that an accepted chain
  has a verified signature path to an anchor, and
  `test/webpki_chain_test.c` and `test/diff_webpki_chain.h` test it over
  the corpus; see
  [Which chains the TRUST=webpki walk accepts](#which-chains-the-trustwebpki-walk-accepts).

#### webpki_client_chain

- **Harnesses:** `webpki_client_chain` (fast), `webpki_client_chain_host` (fast)
- **Build:** `TRUST=webpki` with `CH_WEBPKI_CLIENT_CHAIN_TEST`.
  `webpki_client_chain_host` compiles the same harness with
  `-DCH_CPU_RUNTIME`, as a host object compiles the file.
- **Proves:** `webpki_verify_client_chain`, the walk a server runs over
  the chain a client sent (docs/decisions.md 257), over the same lists
  and anchors as [webpki_chain](#webpki_chain), whose file and stubs it
  shares:
  - the three results of `webpki_chain`, and the same path;
  - the walk reads its first certificate under the arm of the leaf a
    client presents, and each one after it under the issuer arm of a
    client's chain. The `webpki_chain` line asserts the same of the two
    arms of a server's chain;
  - the walk never calls the hostname match;
  - on `CH_OK` it hashed the leaf's SubjectPublicKeyInfo, whole and
    once, into the caller's 32 bytes, and on a refusal it hashed nothing.
    Three stubs stand for SHA-256;
  - in `webpki_client_chain_host`, the update and the final of that hash
    get `trust->cpu` through their `_cpu` entries (`docs/decisions.md`
    334).
- **Bound:** as [webpki_chain](#webpki_chain).
- **Not proved:** which chains it accepts, for `webpki_chain`'s reason.
  `Spec.Webpki.verifyClientChain_ok` states that an accepted chain has a
  verified signature path to an anchor, with no hostname among its
  conditions. `test/webpki_client_chain_tests.h` runs both walks over
  the corpus, and `test/diff_webpki_client_chain.h` compares the C with
  the spec on every case of the chain differential.

#### webpki_values

- **Harness:** `webpki_values` (fast)
- **Proves:** `webpki_values_ok`, the values check that the walk holds an
  anchor's certificate to and whose answer the parse of each chain entry
  records (docs/decisions.md 265), is memory safe
  and free of UB over any certificate of up to 16 bytes. The five
  readers it calls are stubs held to what their own harnesses prove:
  `x509_fields_read_uncompared` ([x509_fields](#x509_fields)),
  `x509_extension_name` and `x509_extension_value_ok` (the
  `x509_extension_*` harnesses), `x509_public_key_read`
  ([x509_keys](#x509_keys)) and `x509_extension_next`
  ([x509_fields](#x509_fields)). The call keeps the contract in
  `webpki.h`:
  - it answers 1 or 0;
  - it answers 1 exactly when every reader it called passed;
  - on 1 it held each extension that the list gave to the value check,
    once, with that extension's own extnID and value;
  - its loop over the extensions ends.

  An assert of 0 at the tail fails, and so does one that no two
  extensions pass, so the tail is reached with two extensions taken.
- **Bound:** certificates ≤ 16 B. An extension takes two bytes or more,
  so the list holds up to 8, and the unwindset bounds the loop at 10.
- **Not proved:** which certificates each reader refuses. The harnesses
  of the readers prove what each one reads, and `bin/x509_fields_test`
  holds the check to whole certificates. `bin/webpki_chain_test` and
  `test/diff_webpki_chain.h` run the walk over the corpus's chains whose
  leaf, issuer or anchor carries a value that breaks its RFC's ASN.1
  module.

#### webpki_pin

- **Harnesses:** `webpki_pin` (fast), `webpki_pin_host` (fast)
- **Build:** `TRUST=webpki`. `webpki_pin_host` compiles the same harness
  with `-DCH_CPU_RUNTIME`, as a host object compiles the file.
- **Proves:** the SPKI pin calls of `webpki_pin.c` are memory-safe and
  UB-free over any input at their real bounds, and hold
  `webpki_pin.h`'s contracts:
  - `webpki_verify_raw_key`, the rule for an RFC 7250 raw public key,
    reads no byte outside the list, a heap object of exactly its length,
    returns `CH_OK`, `CH_EPROTO` or `CH_EAUTH` with an alert from
    `webpki_pin.h`'s table, and a refusal leaves the output as it was.
    `CH_OK` means the list is one CertificateEntry (its u24 length, that
    many bytes, an empty u16 extensions vector, and nothing after it);
    the one pin compare hashed exactly the entry's bytes, and one of the
    pins equals that digest; and the output holds a key of one of the
    three algorithms and at most `CH_WEBPKI_KEY_MAX` bytes, with
    `path_entries` and `anchor_index` 0, and the caller's alert.
  - The key copy into the output writes at most `CH_WEBPKI_KEY_MAX`
    bytes, to a writable destination, from a readable source that does
    not overlap it.
  - `webpki_path_pinned` answers 0 or 1. It parses at most
    `path_entries` certificates, the first under the walk's leaf arm and
    the rest under its issuer arm, the RFC5280 pair when an anchor of the
    count holds `CH_ANCHOR_RFC5280`, over any flags (docs/decisions.md
    296). It hashes each of their
    SubjectPublicKeyInfo ranges and then the spki of
    `cfg->anchors[anchor_index]`, and nothing else. A leaf the walk
    cannot write, a path over `CH_WEBPKI_CHAIN_MAX`, or an anchor index
    past `anchor_count` answers 0.
  - In `webpki_pin_host`, each hash gets the configuration's
    `ch_cfg.cpu` through `sha256_of_cpu` (`docs/decisions.md` 334).

  `webpki_read_spki`, `webpki_parse_certificate` and SHA-256 are stubs,
  as in [webpki_chain](#webpki_chain); `webpki_read_entry`, the `rbuf`
  reader and `ct_memeq` are real.
- **Bound:** raw lists up to one byte past a raw entry at
  `CH_WEBPKI_SPKI_MAX` (550 B); up to `CH_SPKI_PIN_MAX` pins; pinned
  paths ≤ 24 B; 2 anchors of ≤ 8 B each.
- **Not proved:** that a digest names the key it was taken over. The
  SHA-256 stub answers any digest; `spec/lean/Spec/WebpkiPin.lean`
  states the rule over the real SHA-256, and the differential compares
  the two.
- **Tested instead:** `webpki_verify_raw_key` with the real key reader
  and SHA-256 the harness stubs, over lists longer than the bound.
  `fuzz/fuzz_webpki_raw_key.c`, which the nightly runs, drives the call
  over the lists and pins libFuzzer generates: up to `CH_SPKI_PIN_MAX`
  pins, in inputs of up to 4,096 bytes. Its seeds are the 27 distinct
  keys of `test/webpki_auth_vectors.h`'s raw rows and
  `test/webpki_corpus.h`, each the one entry of a list after its own
  pin, two RSA-4096 anchors at `CH_WEBPKI_SPKI_MAX` among them, and one
  entry a byte past that cap after `CH_SPKI_PIN_MAX` pins.

#### webpki_leaf_pin

- **Harness:** `webpki_leaf_pin` (fast)
- **Proves:** `webpki_verify_leaf_pin`, the rule for a chain under SPKI
  pins alone (`docs/decisions.md` entry 65), over any list and up to
  `CH_SPKI_PIN_MAX` pins, with the list framing real and
  `webpki_read_certificate_key` and SHA-256 stubbed:
  - it returns `CH_OK`, `CH_EPROTO` or `CH_EAUTH` with an alert from
    `webpki_pin.h`'s table;
  - it runs the key reader at most once, and on entry 0;
  - it leaves the output alone on a refusal;
  - a success has a framed first entry, hashed exactly the
    SubjectPublicKeyInfo the reader returned for it, matched one of the
    pins, and returns that key with a path of the leaf alone.
- **Bound:** lists ≤ 30 B, which hold five one-byte entries, one past
  `CH_WEBPKI_FLIGHT_ENTRIES`; pins alone store only the leaf, and cap no
  count. Every entry of so short a list is far shorter
  than `CH_WEBPKI_LEAF_PIN_CERT_MAX`, the cap pins alone put on each
  entry: that cap is one compare in `webpki_read_entry`, which
  [webpki_pin](#webpki_pin) proves on both sides of its own cap, and
  `test/webpki_leaf_pins.h` tests on both sides of this one. The key
  reader's stub admits a certificate up to that cap, which
  [webpki_cert_key](#webpki_cert_key) proves. The key copy it shares
  with the raw rule is proved at the raw rule's full bound, in
  [webpki_pin](#webpki_pin).
- **Not proved:** which digests match. `Spec.WebpkiPin.verifyLeafPin_ok`
  states the rule over the real SHA-256, and
  `test/diff_webpki_leaf_pin.h` compares the two.
- **Tested instead:** lists longer than the bound, and the rule inside
  a handshake:
  - `fuzz/fuzz_webpki_leaf_pin.c`, which the nightly runs, drives the
    call over the lists and pins libFuzzer generates: up to
    `CH_SPKI_PIN_MAX` pins, in inputs of up to 16,413 bytes. Its seeds
    are every list in `test/webpki_corpus.h`, the corpus leaf over
    `CH_WEBPKI_CERT_MAX`, 5,558 bytes, included, and the r2 leaf rebuilt
    at `CH_WEBPKI_LEAF_PIN_CERT_MAX`, whose seed sets that input length.
    Each seed carries the pin of its leaf's key, but for the two leaves
    the key reader refuses.
  - `bin/webpki_loop_tcp_nonblocking` and `bin/quic_loop_webpki` run
    pins alone against this tree's server presenting the corpus leaf
    over `CH_WEBPKI_CERT_MAX`. A pin on its key completes the handshake,
    and a server that presents the same chain and signs with another key
    is refused with decrypt_error.

#### peer_chain

- **Harness:** `peer_chain` (fast)
- **Proves:** the hand-over of the certificates a session verified
  (`docs/decisions.md` entry 259), in `peer_chain.c`: the copy
  `peer_chain_keep`, the reader `peer_chain_certificate` and the report
  `ch_peer_certificate`, with `buf.c` real:
  - the copy returns `CH_OK`, `CH_ECAP` or `CH_EPROTO`. A refusal leaves
    the buffer's count at 0 where the buffer has a byte, and `CH_OK` leaves
    it at `path_entries`, which is then 1 or more;
  - after `CH_OK` the reader gives each of the first two certificates as
    the list's entry holds it, byte for byte, and refuses the index
    `path_entries`. The harness reads the list's entries with code of
    its own, and passes over each entry's extensions;
  - over a buffer of any bytes, the reader returns `CH_OK` or `CH_EINVAL`.
    A refusal writes nothing. On `CH_OK` the index is under the buffer's
    count, and the certificate is 1 byte or more inside the buffer;
  - the report answers `CH_OK` only for a session that is connected,
    gave a buffer, selected no PSK and read an X.509 chain. Every other
    session, and a NULL out pointer, gets `CH_EINVAL` with nothing
    written.
- **Bound:** lists ≤ 30 B, which hold five entries of one certificate
  byte each, buffers ≤ 34 B, any `path_entries`, any index, and any value
  of the three session fields the report reads.
- **Not proved:** that the count the session passes is the path the
  walk verified, and that the copy runs after the verification. Those
  are two lines of `handshake_auth.c`, which INV-84's mutants hold.

#### peer_chain_keep_none

- **Harness:** `peer_chain_keep_none` (fast)
- **Build:** a server role beside `TRUST=webpki`.
- **Proves:** `peer_chain_keep_none` (`peer_chain.c`), the call of a
  server whose client sent no certificate (docs/decisions.md 257),
  writes a count of 0 and no other byte, writes nothing to an empty
  buffer, and `peer_chain_certificate` then reports no certificate at any
  index.
- **Bound:** buffers ≤ 34 B.
- **Tested instead:** whole chains and whole handshakes:
  - `bin/webpki_chain_test` copies the path of each accepted corpus row
    and reads each certificate back, in a buffer of the path's exact
    length and in one a byte shorter;
  - `bin/webpki_auth_test` runs the server's flight under pins, and
    requires a buffer that is unwritten after a refused path and after a
    raw public key;
  - `bin/webpki_loop_tcp_nonblocking` reads the chain after a full
    handshake, a resumed one, a refused one and one under pins alone.

#### webpki_ticket

- **Harnesses:** `webpki_ticket` (fast), `webpki_ticket_host` (fast)
- **Proves:** the `TRUST=webpki` resumption rule in `webpki_ticket.c`:
  - the configuration hash reads only inside the hostname and the
    anchors the config names;
  - `webpki_resumption_ok` reads a presented ticket's PSK and binding
    only after the shape check admits them;
  - it answers 0 or 1, and 1 only for a config whose PSK fields are all
    unset or that presents a ticket of the shape `webpki_ticket.h`
    states.

  `webpki_ticket` builds a device object, where the hash and the
  binding read no `cpu` value (docs/decisions.md 132).
  `webpki_ticket_host` builds the same harness in a host object, the
  arm that every `TRUST=webpki` client on arm64 and x86-64 runs. There
  `ch_cfg.cpu` takes any 32-bit value. The calls on the SHA-256
  instructions run only under `CH_CPU_CONSTANT_TIME_SHA256`. A ticket
  check under that bit ends its hash and runs its binding on them.
- **Bound:** hostname ≤ 253 B, 0 to 12 anchors with name and spki ≤ 4 B
  each, every PSK field NULL or set. No cap bounds the anchor count
  (decision 131). The hash reads each anchor the same way, so 12 anchors
  stand for any count.
- **Not proved:** which bindings match. SHA-256 is the contract stub,
  and the calls on the instructions are contract stubs over it.
  `test/webpki_resume_cases.h` tests the bindings against a known answer
  computed outside this tree. `bin/hash_runtime_test` counts which path
  each call runs on a real CPU.

## Known-answer vectors

Unit tests replay [RFC 8448](https://www.rfc-editor.org/rfc/rfc8448)'s
traces message by message:

- the shared secret;
- every derived secret at its transcript snapshot;
- both Finished MACs;
- the ticket's resumption PSK;
- the PSK binder chain and the HelloRetryRequest restart.

Those traces use AES-128-GCM, which the default build excludes, so the
replay stops at secrets and MACs. `bin/aes_suite_test` opens one of
their records under `SUITE=aesgcm`.

## What rests on tests, not proofs

Each section below names a property no proof covers and the evidence
that stands in for a proof.

### PEM input longer than 64 bytes

The decoder is a per-character state machine over symbolic bytes, the
shape bounded model checking pays most for. Its cost was measured at
roughly the third power of the input length, so a proof at the shipped
3,136-byte cap would not finish.

64 is the lowest bound that still works. The shortest CERTIFICATE input
that the decoder accepts is 57 bytes, and the shortest EC PRIVATE KEY
input is 63, because the END line needs no terminator. At 56 the success arm is
unreachable, so its assertion passes vacuously while the run still
reports success.

`proof/pem_harness.c` states what holds past 64:

- `pem.c` does no raw buffer arithmetic, so its memory safety is
  `buf.c`'s;
- `pem_step` proves the per-character invariant from an arbitrary state.

What does not carry over is the boundary sequence at lengths this bound
never gets to. `test/diff_pem.h` runs that up to `CH_PEM_MAX` against the
Lean oracle instead. `bin/diff_pem_files` does the same for the three
labels of a key file and for runs of blocks under both text rules. It
runs each limit of the three calls at its last admitted value and one
past it:

- a block of 4,096 bytes of DER in a buffer of that size;
- a chain whose one certificate fills a buffer of 12,288 bytes;
- thirteen blocks in thirteen entries, and in twelve;
- a chain of 255 certificates, and one of 256;
- a key file under its EC PARAMETERS block, with text before, between
  and after the blocks, and 4 KiB of text after them.

No fuzz target covers this parser, on purpose. The differential drives
the same domain against an oracle that checks the verdict and the bytes,
where a fuzzer checks only for a crash, and a tenth target would push
the nightly fuzz job past the budget `lint-fuzz-budget` holds.

### x25519, P-256 and RSA functional correctness

Each rests on published vectors
([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) including the
1,000-iteration chain, [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979),
and OpenSSL-produced PSS at 2048 and 3072 bits), plus fresh signatures
the Lean spec mints and the C must accept. CBMC proves the pieces; it
does not run a scalar multiplication or a 3072-bit exponentiation
whole. For x25519 the Lean spec's ladder is proved:
`spec/lean/Spec/X25519Ladder.lean` proves that on u = 9 it returns the u
of k times the base point in Mathlib's group, for every k below 2^255.
The C is held to that ladder by tests, not by a proof.

The wide X25519 field rests on the same vectors, which `bin/unit_host`
and the host Wycheproof test run on it under the multiply bit, on its own
Lean differential binary, and on `bin/x25519_equiv_test`. In
`make check`, that binary compares the wide field with the 16-word field,
each as a host object compiles it, over 12,175 inputs:

- the RFC vectors and the 1,000-round chain;
- every low-order and non-canonical u-coordinate;
- 10,000 random scalar and u-coordinate pairs;
- 1,000 random scalars on the base point.

### P-521 ECDH functional correctness

The P-521 ladder's value rests on tests too (docs/decisions.md 261). The
661 Wycheproof `ecdh_secp521r1` cases, `test/p521_test.c`'s values from
Python's integers, and `bin/diff_p521` against `spec/lean/Spec/P521.lean`
under each answer say that both copies compute the right point. The
proofs cover the memory safety, the masks, the fold and the range check.

### P-256 ECDH functional correctness

This rests on tests for the same reason. The 355 Wycheproof
`ecdh_secp256r1` cases and `test/p256_ecdh_test.c`'s Python-computed key
pairs and shared secrets are what says the ladder computes the right
point; the proofs cover its memory safety and its range check.
`bin/diff_p256_wide` adds 25 key generations and 25 key exchanges
against the Lean spec under each answer
([What `make diff` runs](#what-make-diff-runs)).

The complete addition formula is correct when a point is added to
itself or to the point at infinity, which is what lets the ladder run
without a branch. That is Renes, Costello and Batina's theorem, tested
here and not machine checked.

The routines a host object's key exchange runs in Jacobian coordinates
(docs/decisions.md 112) are machine checked.
[`spec/lean/Spec/P256WidePoint.lean`](../spec/lean/Spec/P256WidePoint.lean)
holds the steps of `p256_wide_point_double_jacobian`,
`p256_wide_point_add_jacobian_incomplete` and the two conversions. It
proves that the doubling doubles every point of every curve
y^2 = x^3 - 3x + b over every field in which 2 is not zero, the point at
infinity and a point with y = 0 among them; that the addition adds two
finite points whose x differ, over every field; and that the conversions
keep every point. It also proves that the key exchange's odd multiples and
its windows 62 to 1 meet the addition's condition at every addition, so
they compute the multiples and the sum of the windows' multiples of the
point: for digits that are odd and at most 15 in size, wherever the
point's order is at least 2^252, and at P-256 for every finite point with
p and n prime and n • P = 0 as hypotheses. `bin/diff_p256_wide` holds the
C's steps to the model's, coordinate for coordinate, on random coordinates
and where a value a routine computes is zero. What none of this shows:
that the C is the model on every input, which the differential samples,
and anything about the complete additions, the top window of k·G, window 0
of the key exchange or the corrections, which stay tested.

Since docs/decisions.md 224 the key exchange moves its eight multiples to
affine coordinates with one inverse and adds windows 62 to 1 by
`p256_wide_point_add_jacobian_affine_incomplete`. The same module holds its
steps and proves that they compute what `p256_wide_point_add_jacobian_incomplete`
computes for (x : y : 1), so the proof of the windows covers the loop on
the affine entries (`ladderSumAffine_eq`). It also proves Montgomery's trick
as `multiples_to_affine` runs it: where no Z of the eight is zero, each
inverse it takes is its Z's inverse, and the affine entries hold the same
points. `bin/diff_p256_wide` holds the steps of the mixed addition to the
model's on random coordinates, at Z1 = 0 and where the two x are equal.
What none of this shows: that the C runs the trick as the model does, which
`bin/p256_equiv_test` tests on edge and random scalars and on the point at
infinity, whose zero Z the C answers by a mask.

The incomplete addition a host object's k·G runs in windows 1 to 41,
`p256_wide_point_add_affine_incomplete` (docs/decisions.md 111), is
machine checked the same way. The same module holds its steps and proves
that they add a finite point and an affine one whose x differ, over every
field. It also proves that the loop of those windows meets that condition
at every addition, so the loop computes the sum of the windows' multiples
of G: for digits that are odd and at most 63 in size, wherever G's order
is at least 2^252, and at P-256 with p and n prime and n • G = 0 as
hypotheses. `bin/diff_p256_wide` holds the C's steps to the model's on
random coordinates, at Z = 0 and where the two x are equal. The proof takes
the digits and the table as given: `window_digit` builds each digit from
five bits and a sign, the `p256_wide_digit` proof holds the digits to
k | 1, and `bin/p256_equiv_test` recomputes every entry of the table.

The inverse both wide moduli run, `p256_wide_inverse.c` (docs/decisions.md
115), is machine checked too.
[`spec/lean/Spec/P256WideInverse.lean`](../spec/lean/Spec/P256WideInverse.lean)
holds its rounds: the approximations, the 31 steps on them, the factors
and the two combinations, the sums over integers and modulo m. It proves
that 17 rounds invert every y coprime to an odd modulus below 2^256, and
send 0 to 0, and states both at P-256 with p and n prime as hypotheses.
It also proves that `p256_wide_inverse_public`, which stops at the first
round whose a is zero, gives the answer of all 17 rounds for every y
(docs/decisions.md 116).
The core is that a round shortens a and b by 31 bits between them while a
is not zero, although a comparison of the approximations can go the other
way from the comparison of a and b. Pornin's paper argues that bound; the
proof here follows a corrected form of the argument, in which a value may
grow back by one bit after such a step but only while both values are
below 2^(n - 32). The four `p256_wide_inverse` harnesses tie the C's
approximations and steps to references that branch, over every input, and
`bin/diff_p256_wide` holds both entries' answers to the model's at both
moduli on the edges, every power of two and every power of two less one,
and random values of every length. What none of this shows: that the C's
combinations compute the model's sums on every input, which the
differential and `bin/p256_equiv_test` sample.

### What X25519 and P-256's key exchange leave on the stack

The field calls of X25519's 16-word field and P-256's 32-bit field keep
words of their elements in stack slots that their compiler picks. So
`x25519`, `x25519_base`, `p256_ecdh_keygen_cpu` and `p256_ecdh_cpu` each
call a body that is never inlined, and then wipe the stack below their
own frame (decision 289). That the wipe covers the body's frames is
measured, not proved:

- `bin/x25519_wipe_test` paints the stack, calls the 16-word field's
  ladder with no wipe after it, and requires the deepest byte it wrote
  inside `X25519_BELOW_LEN`. A host object's copy under its own names
  compiles to the same code (`test/widemul-builds.sh`).
- `bin/x25519_wipe_test_host` does the same for the wide field's ladder
  and its table's scan against `X25519_WIDE_BELOW_LEN`.
- `bin/p256_ecdh_wipe_test` and `bin/p256_ecdh_wipe_test_host` do the same
  for both bodies on the 32-bit field against `P256_ECDH_BELOW_LEN`. The
  wide files wipe below their own calls ([The wide P-256
  files](#the-wide-p-256-files)).
- `bin/residue_diff_test` and `bin/residue_diff_host` run each entry twice
  with two secrets, under each `ch_cfg.cpu` value in a host object, and
  require no byte of the dead stack below it to differ.
- `bin/residue_diff_test_os` and `bin/residue_diff_host_os` are the same
  two binaries at `-Os`, where gcc keeps functions apart that `-O2`
  inlines (decision 375).

`mlk_pke_encrypt` wipes `MLKEM_BELOW_LEN` bytes below its own frame after
it compresses the ciphertext (decision 372), and `mlk_pke_keygen` after
its last draw of noise (decision 374). The rows of the key generation run
mlkem.c compiled once more, with a G that gives the same rho for each
secret. So they search a copy of the code and not the object's own. No binary measures the depth
of its callees against that length. The ML-KEM rows of the two residue
binaries fail when a byte below an entry still depends on the secret after
the wipe, at any depth.

Each lane that runs `bin/residue_diff_test` runs the device builds, and
check-march builds all four again for each instruction set level. A
register is out of the wipe's reach.

### The wide P-256 files

A host session with the multiply bit signs and exchanges keys on
`p256_wide_field.c`, `p256_wide_scalar.c`, `p256_wide_inverse.c`,
`p256_wide_point.c` and `p256_wide_mul.c`, and computes k·G from
`p256_wide_table.c` (decisions 94 and 115). The 32-bit files carry the Python
vectors, RFC 6979's and the proofs of their masks; these checks carry
the wide files to the same answers:

- `bin/p256_equiv_test`, in `make check`, runs the wide files and the
  32-bit files on the same inputs, 68,051 comparisons on a CPU with the
  SHA-256 instructions, and requires the same words, bytes and verdicts.
  Both fields keep an element in the Montgomery domain with R = 2^256, so
  each comparison is of words taken two at a time, not of a value read
  back through another routine:
  - every field routine on 20,000 random pairs, a quarter of whose words
    are all ones and a quarter zero, on the elements at the edges and on
    values at and above p, and the wide field on
    `test/p256_field_vectors.h`'s values, which Python computed;
  - the scalar product and both scalar inverses, the constant-time one
    and the verifier's, on random scalars and on the ones at the edges;
  - the complete addition on 3,000 pairs of random coordinates, which
    are on no curve, and on a point with itself, with its negative and
    with the point at infinity on either side;
  - every one of the 1,376 entries of the table of multiples of G,
    recomputed from `p256_point_generator` with `p256_point_add` and
    `p256_point_affine`: row i starts six doublings above the row
    before, and each entry must be the affine bytes of the odd multiple
    it stands for. The entry's words leave the Montgomery domain through
    `p256_field.c`, so no wide routine runs on either side;
  - the mixed addition on 3,000 pairs of random coordinates and on a
    point with the generator, the generator with itself, with its
    negative and with the point at infinity, word for word against the
    complete addition with Z = 1;
  - the Jacobian doubling on the point at infinity, on the generator and
    on 24 random multiples of it, four doublings in a row from each,
    against the complete addition of the point with itself. The two
    formulas give the same point in other coordinates, so the comparison
    is of the affine bytes after the conversion back, whose point at
    infinity must also be (0 : Y : 0) with Y not zero, which the affine
    bytes cannot tell from (0 : 0 : 0);
  - the incomplete Jacobian addition on 24 pairs of random multiples of
    the generator and on the seven additions that make the odd multiples
    of a point, against the complete addition as points, and on the
    inputs outside its condition: a point with its negative and the point
    at infinity with itself, where it must give the point at infinity,
    and a point with itself and with the point at infinity on either
    side, where its Z must be zero; and both conversions, there and back,
    on the same points and on the Jacobian point with every coordinate
    zero;
  - the incomplete addition on 24 random multiples of the generator and
    entries of the table, against the complete addition as points, and
    on the three inputs outside its condition: the generator with
    itself and the point at infinity with the generator, where every
    coordinate must be zero, and the generator with its negative, where
    it must give (0 : Y : 0) with Y not zero;
  - the point decode on a point and on each way a point is refused, and
    the affine conversion on a finite point and on the point at infinity;
  - both scalar multiplications on 23 scalars at the edges, 0, 1, n - 1,
    n, n + 1 and 2^256 - 1 among them, the two whose sum before the top
    window of k·G is that window's entry, and n - 2 and n - 3, whose sum
    before window 0 of k·p is that window's entry, and on 40 random ones,
    half of them even;
  - a key pair, a signature and a shared secret under both answers.
- `bin/p256_equiv_test_sum`, in `make check`, is that binary with the
  two carry steps of `p256_wide_word.h` on the 128-bit sums, the form
  gcc compiles for a machine other than x86-64. `bin/p256_equiv_test`
  runs the form its compiler picks: the builtins under clang, and the
  two intrinsics under gcc for x86-64, which is what CI's check job and
  `test/docker-check.sh` compile with. No machine that runs check picks
  the sums, so the second binary names them.
- `bin/p256_equiv_test_builtin`, in `make check`, is that binary with
  the two carry steps on the overflow builtins, the form clang compiles.
  Under clang it runs what `bin/p256_equiv_test` runs. Under gcc for
  x86-64 it is the one binary of check that runs the builtins, so CI
  holds what that form computes too.
- `bin/p256_verify_equiv_test`, in `make check`, holds a host object's
  verifier, `p256_wide_verify.c`, to `p256.c`'s 32-bit arm, which
  `test/p256_verify_portable.c` compiles under a second name. It
  requires one verdict from the two, and the verdict each case names,
  over 1,113 verdicts:
  - signatures `p256_sign.c` wrote under both of its answers, each with
    one bit changed in the hash, in the key and in the signature;
  - signatures the test computes on `p256_scalar.c` and `p256_point.c`,
    an arithmetic that is neither verifier's: an s of 1, 2 and 3, and
    each with n added; a hash at or above n; a hash of zero, where u1
    is zero; u2 of one, where R is the key; u1·G equal to u2·Q, where
    the last addition is a doubling; and their negatives, where R is
    the point at infinity;
  - five cases over four keys whose multiples meet the sum inside the
    host arm's pass over the digits (decision 104): the keys G and -G
    with u1 equal to u2, the key -G with u1 = u2 + 2, and the keys G/2
    and -G/2 with u1 = 1 and u2 = 2, so that an addition there has two
    equal operands or two negatives;
  - r and s at 0, n - 1, n and 2^256 - 1; a key with a coordinate at p
    or above, a key off the curve and a key of zeros; and DER that is
    cut short, runs long, has another tag or pads an INTEGER.

  `bin/p256_equiv_test` reads the signatures it makes with that 32-bit
  arm, which the wide files do not compute. The host Wycheproof test
  runs Wycheproof's ECDSA P-256 vectors on the host verifier, among
  them the signatures whose k·G has an X of n or more.
- `test/aes-runtime-qemu.sh`, which the mips job of `check.yml` runs on
  every push, builds `bin/p256_equiv_test` with gcc for x86-64, the two
  intrinsics named, and for arm64, the 128-bit sums named, and runs each
  under qemu. `test/docker-aes-runtime-qemu.sh p256-equiv` runs those two
  rows alone on any machine with docker, and the two violations of the
  intrinsics name it as their catch: a machine whose compiler is clang
  compiles no line of that form.
- `tools/p256_wide.py`, in `make lint`, writes the table from SEC 2's G
  with Python's integers, and `make lint-p256-wide` fails when the
  checked-in file is not what it prints. The same script recomputes
  every constant the wide files hold from the SEC 2 values: the prime
  and the order in 64-bit words, 2^256 modulo p and 2^512 modulo each,
  2^768 modulo p, which the field's inverse multiplies by, the curve's b
  times 2^256, `N0_INV`, and -p^-1 mod 2^64, which the field's modulus
  for `p256_wide_inverse` carries. It also holds `p256_wide_inverse.c`'s
  `STEPS` and `ROUNDS` to the `steps` and `rounds` of
  `spec/lean/Spec/P256WideInverse.lean`, which the proof covers: every value
  the tests draw needs 14 rounds or fewer, so no test would see fewer.
- `bin/p256_sign_test_host` and `bin/p256_ecdh_test_host` run RFC 6979
  A.2.5 and the Python vectors once with the bit and once without it,
  and the Wycheproof host binary runs the 355 `ecdh_secp256r1` cases and
  signs and verifies every P-256 message in the corpus in each of its
  runs with the bit. In each of its runs `bin/p256_sign_test_host` also
  signs the vectors through `p256_sign_cpu` with the SHA-256 bit, so the
  nonce's HMACs run on the instructions where the CPU has them, and
  without it, and requires the vectors' bytes from both.
- `bin/p256_equiv_test` searches the stack below one more signature,
  made through `p256_sign_cpu` with the SHA-256 bit, for the same words
  it searches for below a signature through `p256_sign`: the nonce's
  HMACs then run in `hkdf_hw.c` and `sha256_hw.c`, whose frames lie
  below the signer's. A CPU without the instructions skips that search,
  or fails it under `CH_REQUIRE_HASH_INSTRUCTIONS=1`.
- `bin/diff_p256_wide`, in `make diff`, runs a key generation, a
  signature and a key exchange against the Lean spec under each answer,
  the incomplete additions, the Jacobian doubling and the two
  conversions against `spec/lean/Spec/P256WidePoint.lean`'s, coordinate for
  coordinate, and `p256_wide_inverse` and `p256_wide_inverse_public`
  against `spec/lean/Spec/P256WideInverse.lean`'s rounds at both moduli
  ([What `make diff` runs](#what-make-diff-runs)).
- `bin/widemul_runtime_test` counts the calls: the wide entries alone
  under the constant-time answer and the 32-bit files alone under every
  other byte ([The host object's two multiplies](#the-host-objects-two-multiplies)).

That the wide files run in constant time rests on how they are written,
and four checks hold parts of it:

- `make lint-wide-multiply` holds each file's count of conditional
  branches at its recorded number on arm64 and x86-64 under clang, so a
  select that clang turns into a branch, or a scan that passes over the
  entries a digit does not name, shows as a count that grows.
- `make lint-p256-wide` runs `tools/p256-wide-carry.py`, which reads
  `p256_wide_word.h` as clang preprocesses it and as gcc does, for arm64
  and for x86-64, and requires the overflow builtins in the two carry
  steps under clang and under no gcc. gcc expands such a builtin to an
  add and a jump on the add's carry, which is a word's, and removes the
  jump only where its if-conversion passes run. Every value stays right
  either way, so no test binary sees which form gcc read.
- The Semgrep rule `inv-16-p256-wide-no-subscript-by-digit` refuses a
  subscript by a digit's index in `p256_wide_mul.c`. A table read by
  index gives the right value in the same time with one branch fewer, so
  nothing else in the tree sees it.
- `make timing`, which no check runs, builds `bin/timing_p256_wide`:
  Welch's t-test over a key generation, a key exchange and a signature on
  the wide files, one fixed scalar against fresh random ones. It is
  evidence about one host, not proof.

Not in the tree: a run under memcheck with every secret marked
undefined, which reports each branch and each address that depends on
one. Decision 94 records one such run by hand and what it found.

Not in the tree either: a count of these files' branches under a 64-bit
gcc. `lint-wide-multiply` counts them under clang, and gcc lowers some
of the same source otherwise: it made jumps of the overflow builtins,
which is why it compiles another form of the two carry steps. Decision
94 has what was read by hand under gcc 13.3 and 15.2: every conditional
branch of the wide files at `-O0`, `-Og`, `-O1`, `-O2`, `-O3` and `-Os`,
and at `-O2` with both if-conversion passes turned off.

What the wide calls leave on the stack is measured, not proved. Each
routine wipes the objects it names, and `widemul.h` calls
`p256_wide_wipe_below` after each wide call whose operands are secret,
because a compiler keeps values in stack slots no `ct_wipe` can name.
`bin/p256_equiv_test` checks three things on a copy of the stack below
its own frame:

- each wide entry writes within `P256_WIDE_BELOW_LEN` bytes of its
  caller, so the wipe covers every frame the call used;
- after each of the six dispatchers that hand a wide entry a secret, the
  stack holds zero where the wipe's array lay;
- after a signature and after a key exchange under the constant-time
  answer, no 64-bit word of the private scalar, the nonce, its inverse,
  z + r d or the shared X coordinate is there, as the value is or in the
  Montgomery domain, and none of the private scalar, the nonce or
  z + r d less n, which `p256_scalar_reduced_mask` and
  `p256_scalar_add` compute into temporaries they wipe.

`make check` builds that binary at `-O2`, the level `make lib` and
`build.zig` compile the object at. The same checks were run by hand at
`-O0`, `-O1`, `-O3` and `-Os` under eight compilers, and decision 94
names them and what they found.

`make san-check` runs the binary under ASan and UBSan without these
three checks: a sanitizer's redzones make its frames several times the
object's, so its depths and its residue are not the object's.

A register is out of every wipe's reach, here as everywhere else in the
tree. The same search finds words of the nonce's inverse and of the
shared X coordinate below a session that runs the 32-bit files: the
Montgomery product modulo n, `p256_scalar_inverse` and `p256_field.c`
wipe none of the temporaries they name. Decision 94 records that and
leaves them as they are.

### The host object's P-384

A host object verifies ECDSA P-384 on six 64-bit words
(`p384_wide_field.c`, `p384_wide_point.c` and `p384_wide_verify.c`,
decision 97), and a device object on `p384.c`'s twelve 32-bit words
over `p384_field.c`, which stay the reference. The 64-bit files carry
the four proofs of [p384_wide](#p384_wide), which hold their memory
accesses, their sums and what they hand each other. That they compute
the right number, and the right verdict, rests on these:

- `bin/p384_equiv_test`, in `make check`, compiles both arms into one
  binary: `test/p384_portable.c` compiles `p384_field.c` and `p384.c`'s
  32-bit arm, the verifier under a second name. It first holds the
  field: each constant must be one number at both widths, and each
  routine must leave `p384_field.c`'s number, for both moduli, on every
  pair of thirteen operands at the moduli's edges and on 300 pairs with
  a random operand, in each shape of its arguments. That is 23,406
  results. It then requires one verdict from the two verifiers, and the
  verdict each case names, over 186 inputs:
  - signatures of random keys and scalars, each with s negated and with
    one bit changed in the hash, in the key, in r and in s;
  - signatures in which the verifier's two scalars are chosen: zero and
    one, the values either side of a signed digit's window, the values
    just under n, and the ones whose digits carry out of bit 383;
  - the keys G, 2G, -G and -2G and a random one, with scalars for which
    u1·G is u2·Q, or its negative, or either but for five times G, so
    that an addition inside the pass meets its own operand or its
    negative;
  - a hash at 0, 1, n - 1, n, n + 1 and 2^384 - 1; an s of 1, 2 and 3,
    and each with n added;
  - the point whose x is n + 2, where r is 2 and x's second value
    verifies; the point whose x is 0 with r = p - n, where r + n is p;
    and a random point with r = x + 2^384 - n, where r + n is x only
    after it wraps;
  - r and s at 0, n and 2^384 - 1;
  - a key whose x is p, the negative of the key, a key whose y is p, a
    key whose x is 2^384 - 1, a key of zeros, and a key off the curve
    under the signature its own multiple makes, which verifies if
    nothing checks the key;
  - a signature whose DER is cut short, runs long, has another tag or
    pads an INTEGER it need not.

  Every key and signature is computed on the 32-bit arm's field and
  points, so a case's signature is right when the reference is, and the
  cases that state a verdict hold both arms to it. The random values
  come from a seeded generator, and `CH_P384_EQUIV_SEED` varies the
  seed.
- `bin/p384_test_host`, in `make check`, is `bin/p384_test`'s main
  built as a host object builds its sources: the RFC 6979 A.2.6
  vectors, the three openssl signatures, the mutations and the
  strict-DER boundary, on the host arm.
- The host Wycheproof test runs Wycheproof's ECDSA P-384 vectors on the
  host arm, and the other Wycheproof tests run them on the 32-bit arm.
- `test/widemul-builds.sh`, in `make check`, compiles `p384.c` either
  side of `-DCH_CPU_RUNTIME` and requires the host arm to call
  `p384_wide_verify_rs` and nothing of `p384_field.c`, and the device
  arm the reverse. It requires `p384_field.c` to define its routines in
  a device object alone and the three 64-bit files in a host object
  alone, and `make` and `build.zig` each to write the three for a
  TRUST=webpki host object and none of them for a device object.

Twenty-four `inv44-*` mutants in `test/violations/` each fail one of
these or the `p384_wide_verify` proof (INV-44).

### x25519's ladder proof abstracts the multiply to its magnitude

Each field-op proof holds inside a stated word range: `carry` at
`|word| < 2^58`, and add, sub, mul and pack at `< 2^24`. `x25519_step`
and `x25519_tail` prove the ladder stays inside them.

The machine-checked part is one loop step and one `invert` round, each
from any state with every word in (-2^17, 2^17) back into it, on the
shipped `step`, `sqr`, `mul` and `pack`. The 255 steps and 254 rounds
are an induction over that. Its base case (`a = d = 1`, `c = 0`, `b` the
unpacked point) is read from five lines of `ladder()`, not checked.

The abstraction: mul's 256 products per call put 2,560 symbolic
multiplies in one step, and that formula returned no verdict past
14 GB. So `proof/x25519_stubs.h` replaces `ct_widemul_s` with a
contract: operands under 2^18, product in [-2^36, 2^36). Two harnesses
prove `ct_widemul_s` meets it, each with every check on and at the
contract's own operand range:

- `x25519_mul`, on the native `(int64_t)a * b` arm the proof runner
  compiles;
- `x25519_mul_ct`, on the 16x16 decomposition firmware ships
  ([#145](https://github.com/c4milo/chapulin/issues/145)).

A bound is a cheaper question than equality. `ctwidemul`'s proof that
the two forms compute the same product converges only at 8-bit
operands; the decomposition's product bound proves at the full range in
128 s.

No property in the ladder harnesses reads a product's value, only
bounds, so the composition loses nothing the stub header does not
state. The stub also checks each operand after mul's narrowing to
int32; the header says why no word gets to that narrowing outside its
exact range.

### The connected-phase driver

The post-handshake parser is proven on hostile bytes, but the `ch_read`
/ `ch_write` / `ch_close` loop around it (record reading and
cross-record reassembly) does not converge as one CBMC formula. It
rests on end-to-end runs, the mock-transport unit tests, and the
fuzzer.

Closing is part of it. A close_notify closes its sender's direction
alone (RFC 9846 §6.1), so the `ch_read` that reads the peer's returns 0,
wipes the read key and sends nothing, and this side writes until its
own `ch_close`. `bin/unit`, `bin/tcp_nonblocking_loop_test` and e2e's
go-half-close test check that (INV-22, INV-17), and no proof covers it.
The peer's fatal alert is the same kind of claim: the call that reads
it sends nothing and records it for `ch_alert_received` (§6.2), and a
record of the alert type that is not one 2-byte alert gets decode_error.
`bin/unit`, `bin/tcp_blocking_loop_test` and
`bin/tcp_nonblocking_loop_test` test it in every TCP reader (INV-22).
The `handshake_record` harness reaches `hsr_refuse_alert` from both of
the blocking reader's alert branches, so it proves the call memory-safe,
and nothing proves what the session sends after it.

### The record boundary before a key change

RFC 9846 §5.1 requires the message before a key change to end its
record: the ServerHello and the server Finished on a client, the
ClientHello a ServerHello answers and the client Finished on a server,
and a KeyUpdate on either (INV-39). Each TCP driver checks it with
`hsr_check_record_end`, which takes a message to be the last of its
record when no handshake byte is left unread after it. That holds
because each reader takes a new record only while the bytes it holds end
in a partial message. No harness proves that property of the reassembly:
the drivers' harnesses stub the check and prove them safe over both
answers, and `handshake_record` proves the reader safe without tracking
which record a byte came from. `handshake_post` proves the KeyUpdate
half of the rule over its own input. The rest is tested: `bin/unit`,
`bin/tcp_nonblocking_loop_test` and `bin/tcp_blocking_loop_test` hold
each check at a record that ends with the message and at one byte more,
`bin/quic_driver_test` and `bin/srv_quic_test` hold the QUIC drivers'
level checks the same way, and twelve `.violation` mutants, one per
check, require them to fail.

### The server's choice of the negotiated version

`srv_quic.c` has no harness (the table above), so the rules of
`ch_srv_cfg.choose_version` rest on tests: one call per connection,
after the client's transport parameters and before `srv_select`, none for
the second ClientHello, and a session failed with `CH_EIO` and
internal_error for an answer `quic_version_derived` refuses.
`bin/srv_quic_test` and `bin/srv_quic_both_test`
(`test/srv_quic_version_tests.h`) hold each rule, the underived answers
at 0, the values beside version 1 and version 2 and a reserved version,
over this tree's hello and ngtcp2's recorded retry round.
`bin/quic_loop_test` completes a handshake packet by packet between a
version 1 client and a server that chooses version 2
(`test/quic_loop_version.h`). `inv07-srv-quic-choose-after-select`,
`inv07-srv-quic-choose-after-retry` and `inv07-srv-quic-choose-unchecked`
require `bin/srv_quic_test` to fail.

### The QUIC version of tickets and Retry tokens

The srv_resume harness proves the server's ticket version rule in the TCP
build, where a session's version is 0. The arm that reads
`ch_tls.quic_negotiated_version` rests on
`test/quic_loop_ticket_versions.h`, which `bin/quic_loop_test` and
`bin/quic_loop_webpki` run: a ticket records the version its connection
negotiated at both ends, the client refuses it in a connection that starts
in the other version, and a server that chose the other version passes it
over. `srv-resume-quic-version-unbound`,
`srv-resume-ticket-records-original-version`,
`inv14-quic-ticket-version-unchecked` and `inv14-ticket-quic-version-unset`
require `bin/quic_loop_test` to fail. The Retry token's version binding sits
under the tag the quic_token harness leaves unconstrained, so it rests on
`test/quic_token_tests.h`, and `quic-token-version-unbound` requires
`bin/srv_quic_test` to fail.

### Constant-time behavior

Constant time comes from construction: no branch and no memory index
depends on a secret, and no secret key is passed to the AES lookup
table. A `SUITE=aesgcm` build runs its traffic keys on AES instructions
or on an AES peripheral: a host object's caller states the instructions'
timing with `CH_CPU_CONSTANT_TIME_AES`, and an `AES=extern` build states
the peripheral's with `CH_AES_EXTERN_CONSTANT_TIME`; nothing here measures
either (INV-26).

`make timing` checks constant time with a Welch's t-test, which is
evidence, not proof. P-256 and RSA verification are variable-time on
purpose, since all of their inputs are public.

#### ML-DSA-87 signing

The signer's five files hold every secret under mask arithmetic, and
the verdicts that decision 159 lists are its only branches on values
derived from a secret. These checks hold that:

- `make lint-wide-multiply` counts no widening multiply in the five files
  under the three clang 32-bit specs and the two 64-bit specs, and
  `lint-wide-multiply-gcc` none under the five gcc specs. Each file sits
  in `BRANCH_SRCS`, and every branch of each count was read: loop control
  on constant counts, the verdicts, the sampler of A, CH_ASSERT, the
  lengths and the encoding of the round that passed. Under the two
  Cortex-M3 compilers some masks become IT blocks.
  `inv62-mldsa-eta-sampler-branches` writes a kept half-byte by index
  behind a branch, and the lint catches it.
- `bin/timing_mldsa`, which `make timing` builds on the decomposition,
  times key generation for one seed against fresh seeds, and one round
  of signing for one key and rnd against 255 other pairs of 16 keys, each
  pair chosen to sign in one round.
- The taint lane runs key generation from a secret seed, and the
  signature of a secret message under a secret key and rnd (INV-60,
  docs/decisions.md 325).

#### The taint lane

`make ct-taint` runs `bin/ct_taint_test`, a host object's secret-key
operations, under Valgrind's Memcheck (docs/decisions.md 155, INV-60).
The test marks each secret input undefined and marks each public output
defined again before it compares the output with the expected bytes.
Memcheck reports each conditional jump and each memory address that an
undefined bit decides, and the run fails on the first report. The lane
gives Valgrind `--vex-guest-max-insns=24`. With origin tracking, a block
of 40 instructions of the NEON inverse NTT under clang 23 needs more spill
slots than VEX holds, and Valgrind aborts. A shorter block changes no
report (docs/decisions.md 313).

What it checks:

- The code the compiler wrote, at `-O2`, as a host object ships. A
  mask that the compiler wrote as a jump, or a table read at a secret
  index, is a report, whatever the C says.
- X25519 on the 16-word field and the wide field, the ladder and the
  key generation from the base point; P-256 key generation, ECDH, and
  both signers, the hedged one among them; RSA-PSS signing on the ladder
  and on the Chinese remainder theorem; ML-KEM-768 key generation,
  encapsulation and decapsulation, with a ciphertext that matches and
  one that the implicit rejection refuses; ML-DSA-87 key generation
  from a secret seed, and the signature of a secret message;
  ChaCha20-Poly1305 and AES-128-GCM and AES-256-GCM under a traffic key,
  the seal and the open
  and a refused tag; HMAC, HKDF and the key schedule over SHA-256 and
  SHA-384; SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512 and SHAKE256
  on a secret message; `ct_memeq`; and `base64_class` over each byte of
  a key file.
- Each `ch_cfg.cpu` value that picks another path and whose
  instructions Valgrind's virtual CPU has. On both architectures that is
  the portable code (`0x1`), the multiply bit (`0x5`) and the AES bit
  with and without it (`0x3`, `0x7`). On x86-64 it adds the AVX2
  kernels (`0xf`), and on arm64 the SHA-256 bit (`0x27`) and the SHA-512
  bit (`0x67`). CI's x86-64 runner, an AMD EPYC 7763, has the SHA
  extensions and VAES, and Valgrind's CPUID reports neither, so `0x27`
  and `0x1f` print SKIP there.
- The places a secret value becomes public. Each is a `CT_DECLASSIFY`
  call in the library, or `ct_memeq_public`, which calls it on
  `ct_memeq`'s verdict, or a `CT_PUBLIC` call in the test. Each states
  its reason. The library's calls mark the tag verdicts of `aead.c` and
  `gcm.c`; the range verdicts of `p256_ecdh.c`; the key test, the nonce
  verdict, the noise assertion, the check verdict, and r and s once that
  verdict passed, of `p256_sign.c`; the salt assertion and the 64-bit signer's
  key test in `rsa_sign.c`; the check verdict of `rsa_sign64.c`; rho
  in `mlkem.c`'s key generation, which ek publishes; and in the
  ML-DSA-87 signer rho and pk in key generation, each sampler's verdict
  at its bound, the range verdict of a key, the rnd assertion, each
  round's verdict, the hints and the signature of the round that passed,
  and the verdict of the check of each signature, which reads the
  message (docs/decisions.md 325).

What it does not check:

- Every input. Memcheck sees the one execution each case runs. A branch
  that another key, another message length or another ciphertext would
  take is not seen.
- Every compiler. The arm64 job runs the binary twice, under gcc and
  under the pinned clang, and the x86-64 kernels job once, under gcc.
- The time of an instruction. A division or a widening multiply whose
  time depends on a secret operand moves the bits through, and Memcheck
  reports nothing. `make lint-wide-multiply` counts those instead
  (below).
- Cache lines, execution ports, speculation and power. Memcheck models
  none of them.
- Code that Valgrind does not run. Its virtual CPU has no AVX-512, no
  VAES and no x86-64 SHA extensions, so the values that name them print
  SKIP, and `gcm_vaes.c`, the 512-bit kernels and `sha256_hw.c`'s x86-64
  arm stay with their equivalence tests. ML-DSA-87's sixteen lanes, which
  multiply s1, s2, t0, y and c, are among those kernels: the lane runs no
  signature under `CH_CPU_AVX512` (decision 318). Valgrind 3.27.1 decodes no
  EOR3 on arm64, so the SHA-3 bit is not on the list, and `sha3_hw.c`
  stays with its own. A device object, and
  every build for the Cortex-M3, mips32r2 or riscv32, runs under no
  Valgrind here. The binary lane below reads rv32im and Cortex-M3
  builds of two operations.
- Under Rosetta, which runs the docker-check image on an Apple silicon
  Mac, the virtual CPU has no AVX2 either, so `make ct-taint-docker`
  prints SKIP for the AVX2 and VAES values there.

`inv60-ct-memeq-returns-early` and `inv60-x25519-wide-table-read-by-digit`
add a branch on a secret byte and a table read at a secret index, and
the lane fails on each.

#### The binary lane

`make ct-binsec` runs BINSEC's checkct over binaries that the pinned
clang and its ld.lld build from `test/binsec` (docs/decisions.md 350,
INV-97). Each driver calls one operation with its secrets in named
globals and its public inputs fixed, then calls `done`, where the run
halts. checkct runs the binary by symbolic execution and holds two
copies of each secret apart. It reports each conditional jump and each
memory address whose value differs between the two copies.

What it checks:

- The code the compiler wrote, as a firmware tree and a host object
  build it: freestanding at `-Os` for rv32im and the Cortex-M3, with
  `lint-wide-multiply`'s flags, and hosted at `-O2` for an x86-64 and an
  arm64 host object under 0x1.
- Every value of the secrets, for the public inputs the driver fixes.
  The public inputs decide each branch, so a run follows one path, and
  its verdict holds for each value of the secrets.
- X25519's ladder with the scalar secret, on rv32im and the Cortex-M3.
  ML-KEM-768 decapsulation with s and z secret, on the four targets,
  with a ciphertext that matches and one that the implicit rejection
  refuses. Each run reads the whole operation, SHA-3 included.
- That the run is whole. A row fails when BINSEC cuts a path at an
  instruction it does not lift, warns that the exploration is
  incomplete, or passes the row's time limit.
- That a secret reaches the check. Each target's `leak-*` row runs
  `memcmp` on a secret, and must be insecure.

On arm64, BINSEC dfe4739 lifts no TBL, and a write of fewer than 128
bits to a SIMD&FP register keeps the bits above it.
`tools/binsec_arm64.py` replaces each TBL opcode of the binary by its
semantics, and adds a hook after each partial write that sets the bits
above it to zero. Both rules are the Arm Architecture Reference
Manual's. The rows `arm64-tbl` and `arm64-upper` run
`test/binsec/arm64_check.S` with the script's lines and hold each
register to the value the manual gives. The rows `arm64-tbl-unstubbed`
and `arm64-upper-unstubbed` run it without them and must fail: a
BINSEC that models either rule fails its row.

What it does not check:

- Another public input. A branch on a public value that another
  ciphertext would take is not read.
- Another `ch_cfg.cpu` value. The multiply bit's native copies, the AVX2
  and AVX-512 kernels and the arm64 SHA-3 instructions run under no row,
  and BINSEC dfe4739 decodes no EOR3, RAX1, XAR or BCAX.
- Another compiler. The pilot ran gcc 13 for rv32im and x86-64 with the
  same verdicts, and no row runs gcc.
- The time of an instruction. checkct's multiplication and division
  checks, which BINSEC calls experimental, are off. `make
  lint-wide-multiply` counts those instructions.
- mips32r2, which BINSEC does not decode.
- Cache lines, speculation and power, and an instruction that BINSEC
  reads wrong. Each verdict holds for BINSEC's reading of the binary.

`inv97-mlkem-tomsg-stores-under-a-bit-*`,
`inv97-x25519-cswap-returns-on-a-clear-bit-*` and
`inv97-mlkem-reject-select-branches-rv32im` add a branch on a secret
bit, and the lane fails on each.

#### Divisions

A division takes a time that depends on its operands on most cores. A
compiler writes UDIV, SDIV, DIV, IDIV or DIVU for a `/` or a `%` whose
divisor is not a constant, and the Arm gcc at `-Os` writes UDIV for a
constant divisor too. On a 32-bit core a division of 64-bit
operands is a call into the compiler's runtime, `__udivdi3`,
`__umoddi3` or `__aeabi_uldivmod`, whose loop branches on both
operands. This is the KyberSlash class of leak. `make
lint-wide-multiply` counts these instructions and calls per file in
every source a secret passes through, apart from the multiplies, and
holds each file at `DIVIDE_CEILING` (docs/decisions.md 156). Every
ceiling is zero but tls_write.c's two divisions of public lengths.
`inv16-mlkem-compress-modulo-divides` divides ML-KEM's coefficients by
q and the lint fails. The count is of the code one compiler writes for
one spec, and it sees a division and not its operands: a new one is
read in the C before it is recorded.

#### A key file's characters

A PRIVATE KEY or EC PRIVATE KEY block is the private scalar in base64,
so each of its characters is a secret (decision 131). `base64.c` maps a
byte to its class through the sum of nine range masks, with no branch
and no table. An alphabet character's class is its value. `=`, CR, LF,
`-` and every other byte have a class above 63. `pem.c`'s body loop
reads each byte through `base64_class` and branches on the class alone.
So each of its tests compares the class with a constant above 63. Every
such test answers the same for all 64 alphabet characters, whatever
compare a compiler writes for it.

`pem.c`'s first loop compared the byte itself with `-`, CR, LF and `=`.
Each clang build that the review compiled wrote those tests as one
compare at 44, for arm64, x86-64, Cortex-M3 and riscv32. That compare
sent `+` (43) one way and the other 63 characters the other. On an M1, a
body of `A` and `+` took 1.52 times as long as one of `A` and `B`. gcc
13.3 and the Arm gcc kept a chain of equalities, so the gcc lanes did
not show it.

These checks hold the rule:

- `.semgrep/invariants.yml`'s `inv-16-pem-body-class` refuses a byte
  that `body_loop` takes from `rb_u8` other than as `base64_class`'s
  argument. It refuses a compare with a character constant in
  `body_loop` or `base64_step` too. `inv16-pem-body-compares-character`
  writes the byte's tests back, and `make lint-invariants` catches it.
- `bin/timing`'s `pem_body` row, which `make timing` runs, times a body
  of `A` alone against bodies of random alphabet characters.
- `base64.c` sits in `BRANCH_SRCS`. `make lint-wide-multiply` holds its
  count of conditional branches at zero under each of the three clang
  32-bit specs and both 64-bit specs. `lint-wide-multiply-gcc` holds it
  under the five gcc specs. So a compiler that writes a mask as a jump
  fails the lint. `inv16-base64-class-branches` writes two of
  `base64_class`'s ranges as an `if`, and `make lint-wide-multiply`
  catches it.
- `pem.c` is not in `BRANCH_SRCS`. Its branches on a class and on the
  text's structure are legitimate, and a count cannot tell them from a
  branch on a byte. The Semgrep rule refuses that branch at the source.
- `pem.c`, `x509_pem.c` and `pem_files.c` hold zero wide multiplies and
  divisions in `WIDEMUL_CEILING`.

The key call wipes the decoded DER and its copy of the scalar on every
path. `bin/pem_files_test` searches the 3,072 bytes of stack below the
key call for any 8 bytes of the scalar, in either byte order. It does so
after a success and after a refusal. `inv17-pem-key-der-not-wiped` and
`inv17-pem-key-scalar-not-wiped` each drop one wipe, and the test catches
each. The call wipes the base64 accumulator on every path too, and that
wipe rests on review. The accumulator holds 4 bytes at most, under the
test's runs of 8 bytes. With the wipe removed, clang for arm64 at `-O2`
keeps it in callee-saved registers. So no search of the stack could find
it there.

In a host object the key call computes the point under the multiply
answer that its `cpu` value gives. `bin/pem_files_host` counts the calls
into each copy of the P-256 files, and
`inv16-pem-key-multiply-ignores-cpu` fails it.

#### Cores with no hardware multiplier

On a core with no hardware multiplier, the compiler turns every `*` into
a runtime-library call that branches on its operands. That would undo
constant time in poly1305, x25519 and ML-KEM. `softmul.c` supplies
constant-time `__mulsi3` and `__muldi3` under those names, so they
replace the library's at link time.

`make lint-runtime-symbols` builds every secret-touching source for
rv32ic under the pinned clang and holds, file by file, the runtime calls
each may make:

- `__mulsi3` in poly1305, x25519, mlkem_poly, rsa_sign, p256_field,
  p256_scalar and tls_write;
- `__udivsi3` in tls_write, for `ch_writable_len`'s division of the
  caller's buffer length by a record's length, both public;
- none anywhere else.

It also checks that `softmul.c` still defines the two names it admits.
It measures clang.

Under the Bootlin riscv32 gcc at `-Os`, `softmul.c` used to recurse. gcc
rewrote `__muldi3`'s mask select `a & (0 - bit)` as `a * bit`, which on
that core is a call to `__muldi3` from inside `__muldi3`. The mask is
now an arithmetic shift of the bit, a form gcc keeps at every
optimization level. The rv32ic spec of `make lint-wide-multiply-gcc`
counts, under that gcc, the calls to `__muldi3` in every
secret-touching file and holds `softmul.c` at zero, so the rewrite
cannot come back unseen. `docs/porting.md` shows the count per file.

#### Variable-time multipliers

A multiplier that exists but is variable-time is the other half. ARM's
Cortex-M3 `umull` returns sooner when both operands are below 65536,
with further undocumented exits on zero and powers of two, and 32-bit
x86 and PowerPC have the same shape; the M3's 32-to-32 `mul` does not.
So `ct.h` builds every widening product out of four 16x16 pieces.

`make lint-wide-multiply` compiles every secret-touching source (the
chain from ct.c to tls.c, drbg.c and softmul.c, twenty-four files) for
Cortex-M3, mips32r2 and rv32imac. It counts, per file, the widening
multiplies, the divisions and the calls into the compiler's 64-bit
division runtime, matching each opcode as a prefix so a condition-code
suffix cannot hide one. Under the pinned clang every file is at zero
except tls_write.c, whose `ch_writable_len` divides the caller's buffer
length by one record's length, both public. A `SUITE=aesgcm` build's
`ch_writable_len` divides by that length a second time when the write
it sizes crosses an AES-GCM key's ceiling; the lint compiles tls_write.c
without the suite define, so it counts the first division alone.

`make lint-wide-multiply-gcc` runs the same count under the gcc each CI
lane ships:

- the Arm GNU gcc for the Cortex-M3;
- Ubuntu's gcc for mips32r2;
- the Bootlin gcc for rv32imac and rv32ic.

At `-Os` every file is at zero there too, except tls_write.c's one
division. At `-O2` the mips gcc
copies that division into both paths of `ch_writable_len`, so
tls_write.c counts two there, one per path.

It was not always so. gcc fused the decomposition's 64-bit
cross-product sum back into `umlal`, and rewrote the sign mask
`x & (0 - bit)` that `ct_widemul_s` and x25519's `cswap` then held as a
multiply by the secret bit: eight widening multiplies on the M3 and one
on rv32imac, until the rework in `ct.h` and `x25519.c` removed both forms
([#106](https://github.com/c4milo/chapulin/issues/106)).
`test/violations/inv16-widemul-mid-widened.violation` puts the old sum
back and requires the gcc lint to object.

The 32-bit specs compile at `-Os`, and the mips gcc spec runs once more
at `-O2`. There that gcc inlines `ct_widemul` into poly1305's block and
puts two of its 75 `product + x` sums through `madd`, a
multiply-accumulate through the 64-bit HI/LO pair, on the same 16-bit
operands. The lint holds that count at two as a record, not an
allowance: the one form that hands gcc no such sum costs 38% of AEAD
seal on mips32r2. `docs/porting.md` has the measurements and the
violation the `-O2` spec alone catches
([#122](https://github.com/c4milo/chapulin/issues/122)).

#### Branch counts

The same pass counts the conditional branches each compiler emits:

- `b<cond>`, `cbz`, `cbnz` and IT blocks on arm;
- `beq`, `bne` and the compare-with-zero forms on mips;
- the six base branches and the compressed pair on rv32.

It counts them in the sixteen arithmetic files under the record layer,
the twelve on the TLS path, and the four AES and GCM sources a QUIC or
`SUITE=aesgcm` build compiles, and holds each file at a ceiling measured
per compiler. Those ceilings are public loop control, not zero: the
block loops, x25519's ladder, Keccak's counters and softmul's fixed
iterations. So the lint holds that no count grows, not that no branch
exists.

What the ceilings record is that these compile to a predicated
instruction, `sltu` or a shift under every compiler measured. That is
each compiler's choice, with no check on it until the count
([#141](https://github.com/c4milo/chapulin/issues/141)):

- the compare-carries in `ct_widemul_opaque`;
- the sign masks in x25519's `cswap` and in `poly1305_final`;
- the two select masks in `gcm.c`'s `multiply_by_subkey`.

Five violations show the count sees a branch:

- `test/violations/inv16-poly1305-final-sign-branch.violation` writes
  the final select as an `if` on the last word's sign, and every spec's
  count rises by one;
- `inv16-widemul-s-sign-branch` writes `ct_widemul_s` as the unsigned
  product with two corrections, each an `if` on an operand's sign.
  clang for the 32-bit targets lowers both to a mask while every gcc
  emits two branches in x25519, so the gcc lint objects;
- `inv16-ghash-subkey-select-branch` writes `multiply_by_subkey`'s first
  mask as an `if` on the accumulator bit, and every clang spec's count
  for `gcm.c` rises;
- `inv16-widemul-s-sign-mask` writes those two corrections as masks of
  the sign bits, and the x86-64 spec's count for `x25519.c@host` and
  the m3 spec's for `x25519.c` each rise by one;
- `inv16-mlkem-frommsg-bit-known` builds `mlk_poly_frommsg`'s mask from
  the bit without the volatile read, and the x86-64 spec's counts for
  `mlkem_poly.c@host` and `mlkem_poly_native.c` each rise by ten.

The last two are compiler choices this count missed for a time.
`ct_widemul_s` held two sign masks, and clang for x86-64 wrote one of
them in x25519's `mul` as a jump on the sign of a word of a field
element. `mlk_poly_frommsg` masked 1665 with a message bit, and the same
compiler wrote a jump on the bit. A host object runs both functions, and
the specs compiled `x25519.c` and `mlkem_poly.c` for 32-bit targets
alone. The second jump was also in `mlkem_poly_native.c`, which the
x86-64 spec did compile, inside that file's recorded ceiling of 36: a
count cannot tell a jump on a bit from a loop's. `ct_widemul_s` now
reads no sign bit by itself, `mlk_poly_frommsg` reads the bit back from
a volatile object, and the two 64-bit specs compile both files as a host
object does (`x25519.c@host`, `mlkem_poly.c@host`).

Those two specs now read what a host object ships
(`docs/decisions.md` 126). They compile hosted and at `-O2`, as `make
lib` and `build.zig` compile a host object, where every other spec
compiles freestanding at `-Os`, as a firmware tree compiles a device
object. And they compile a host object's copies of the files the 32-bit
specs compile, `WIDE64_HOST_COPIES` in the Makefile, each as
`<file>@host`. At `-O2` most of a file's branches are tests clang adds:
a test of a count before a loop's first pass, tests of the count's low
bits for the items a pass of two or four leaves over, and a test of
whether two arguments overlap before a loop runs in vector registers.
Each branch was read by the instruction that sets its flags and by where
the values that instruction reads come from, and the Makefile's comment
above `WIDE64_SPECS` records what each entry's branches read. What the
specs do not read is in decision 126: a 64-bit gcc, and the four files
of the AES instructions.

#### The 32-to-32 multiply

What is left is the 32-to-32 multiply, which ARM documents as
single-cycle on the M3. mips32r2 does not document its own, so on that
core the decomposition narrows the exposure rather than closing it.
`ct.h` says so, and that is the stated assumption, by decision
(https://github.com/c4milo/chapulin/issues/53): a vendor statement on
the multiply's timing would close it, and nothing in this tree can.

Every target gets the decomposition unless its build passes
`CH_NATIVE_WIDEMUL`, and no list exempts architectures by name. RISC-V
publishes Zkt to attest data-independent latency, Arm publishes
FEAT_DIT and Intel DOITM, and all three exist because the base
architectures do not promise it, so no architecture macro carries the
claim. The Makefile passes that flag for host test binaries, where
nothing secret is at risk and solver time is, and filters it out of the
packaged object.

That cost is measured, not assumed:
the pinned handshake's crypto costs 18% more on mips32r2, and the
decomposition is 2.4 kB of flash, itemised in
[`performance.md`](performance.md), "Speed and flash".

#### What carries the proofs to the target

The decomposition is also what carries every other proof to the target.
Those formulas verify the single-multiply form, since the proof runner
asserts `CH_NATIVE_WIDEMUL` on the development machine, so they describe
what ships only if the two forms compute the same function.
[ctwidemul](#ctwidemul) proves that: undefined behavior and shift range
at full 32-bit width, and the products themselves against the C
operator at 8-bit operands, the widest bound whose formula converges.
The x25519 ladder proofs need less than equality: their contract on
`ct_widemul_s` is a product bound, and `x25519_mul_ct` proves it on the
decomposition at the ladder's full operand range.

`make timing` measures the decomposed path rather than the host's native
one. `make ct-widemul-check`, in `check-slow`, rebuilds the unit, ML-KEM
and Wycheproof binaries with `CH_CT_WIDEMUL`. So the RFC 7748, RFC 8439
and RFC 8448 vectors, the FIPS 203 known answers and the Wycheproof
cases are also checked over the decomposition as poly1305, x25519 and
mlkem_poly inline it. That is evidence at those inputs, while the
equality proof stays at 8-bit operands.

#### The wide X25519 field

The wide X25519 field is one of three secret-bearing sources none of
those specs can build, since it needs `unsigned __int128`; the others are
a host object's two vector paths (below). It multiplies on
the 64x64->128 instruction. `ct.h` defines that multiply for a host
object alone, and `widemul.h` runs the field only for a session whose
caller set `CH_CPU_CONSTANT_TIME_MULTIPLY`, the statement that the
multiply runs in constant time at both widths (decision 89):

- Arm lists MUL and UMULH as data-independent while PSTATE.DIT is set;
- Intel lists MUL and MULX in its DOIT instructions, which on recent
  parts hold only while the operating system enables DOITM.

`make lint-wide-multiply` compiles the file for arm64 and x86-64 under
the pinned clang. It holds the file's divisions and 128-bit runtime
calls at zero and its branch count at the loop control it has, and
`inv16-x25519-wide-cswap-branch` shows the count sees a `cswap` written
as an `if`. No gcc measures it.

### The vector ChaCha20

`chacha20_vector.c` computes ChaCha20 on NEON or SSE2 intrinsics, in
passes of nine blocks on NEON, two groups of four side by side and one
block in general registers, and of four blocks on SSE2 (decisions 82, 86
and 193). Every host object holds it,
and every host session runs it: in a host object `chacha20_xor` calls it
in place of `chacha20.c`'s loop, which a device object runs (decision
89). CBMC cannot unwind an intrinsic, so no harness compiles the file,
and the [chacha20](#chacha20) proof covers `chacha20.c`'s loop alone. As
the AES instructions rest on `bin/aes_equiv_test` and the published
vectors, the vector path rests on these, each in `make check` on a host
target:

- `bin/chacha20_equiv_test` compares it with `chacha20.c`'s loop over
  49,211 cases:
  - every length from 0 to 2,048 bytes, which crosses a NEON pass's edge
    four times and an SSE2 pass's eight, in each aliasing shape
    `chacha20.h` allows: a separate output, the output on the input, and
    the output 5 bytes below the input, as `rec_open` writes it;
  - the counter at 0 and at its last 17 values, at every length to 1,280
    bytes, so the 32-bit counter wraps inside each group of a pass, at
    the edge between a pass's two groups, at a pass's edge, inside the
    pass after it and in the last partial pass;
  - 20,000 random cases to 2,048 bytes, at random alignments and shifts;
  - a 16,385-byte and a 65,536-byte input.

  Each case checks every output byte and every byte around the output,
  then runs again on heap buffers of exactly the case's size, which
  `make san-check` runs under AddressSanitizer.
- On NEON the same binary copies the stack below one call of two passes
  less 7 bytes, where the call's dead frame lay
  (test/chacha20_equiv_residue.h). It requires that the copy holds
  neither the key's eight words side by side, as the call's input words
  hold them, nor any word of a block the call computed in general
  registers, before or after the input is added back. It does not search
  for a key word alone: the groups' vectors start as the input words, and
  Apple clang 21 leaves one of them in a spill slot, which no wipe written
  in C can name.
- `bin/unit_host`, the unit suite compiled as a host object, runs on the
  path under each `ch_cfg.cpu` value it takes: RFC 8439's §2.3.2,
  §2.4.2, A.2 and A.5 vectors, of which A.2's 375-byte vector and A.5's
  265 bytes run a whole group of four blocks and a partial one, and
  every record the suite seals and opens.
- `bin/chacha20_equiv_test_os` is the same binary as
  `bin/chacha20_equiv_test` at `-Os`. Both require the depth of each path
  inside the length that its entry wipes (decisions 274 and 377).
- The Wycheproof ChaCha20-Poly1305 suite runs on it in the host binary,
  under every `ch_cfg.cpu` value that binary takes, with messages up to
  513 bytes.
- `make lint-wide-multiply` compiles the file for arm64 and x86-64 under
  the pinned clang and holds its conditional branches at 45 and 26,
  every one loop control over a public count or a test of the byte
  count: most of them test whether the last pass's limit covers a row of
  16 bytes. It multiplies nothing.
- `test/chacha-builds.sh` compiles `chacha20.c` both ways. A host
  object's `chacha20_xor` must call `chacha20_vector_xor`, and a device
  object's must call no vector path.
- `make lint-trust-separation` requires `chacha20_vector.c` and
  `chacha20_avx2.c` in every host object's source list, bans both from
  every device object's, and requires the Makefile to refuse the `CHACHA`
  variable for both.

Thirteen violations break the path or the rule that puts it in a host
object alone, and each is caught. The equivalence test catches
`chacha-vector-tail-whole-rows-only`,
`chacha-vector-counter-carries-into-nonce`,
`chacha-vector-skips-a-lane`,
`chacha-vector-blocks-in-descending-order`. The same binary built for
arm64 in `test/docker-aes-runtime-qemu.sh vector-neon` catches the three
that break the NEON arm alone, which an x86-64 runner never runs:
`chacha-vector-scalar-block-reuses-a-counter`,
`chacha-vector-scalar-row-drops-counter` and
`chacha-vector-keeps-input-words`, whose residue search runs on NEON
alone. `test/chacha-builds.sh`
catches `chacha-vector-header-admits-any-target`,
`chacha-vector-header-admits-big-endian` and
`chacha-vector-falls-back-to-portable`; and `make lint-trust-separation`
catches `inv16-host-object-drops-vector-chacha`,
`inv16-device-object-holds-vector-chacha` and
`inv16-chacha-variable-accepted`.

None of this proves the two paths agree on an input no case runs.
The path's timing rests on construction, as the portable loop's does:
it runs adds, exclusive-ors, shifts, lane moves and byte shuffles by a
constant index, with no table in memory and no multiply. No gcc measures its branches. No proof covers the ChaCha20 a
host session runs: the proved loop runs in a device object alone, which
is the cost decision 89 states.

### The SVE2 copy

`chacha20_sve2.c` is `chacha20_vector.c` compiled once more for an arm64
host object, under the name `chacha20_sve2_xor`, with SVE2 turned on for
its own functions alone (decision 242). It differs from the NEON path in
one step: each XOR followed by a rotation is one XAR. A session whose
`ch_cfg.cpu` holds `CH_CPU_SVE2` runs it, where clang or gcc 14 and
later built the object. What holds it:

- `bin/chacha20_equiv_test` runs every case of the NEON path on the copy,
  and the search of the stack below it, on a CPU with SVE2. CI's arm64
  job, on a Neoverse N2, runs it under `CH_REQUIRE_SVE2=1`, so a CPU
  without SVE2 fails the run and does not skip it.
- `test/docker-aes-runtime-qemu.sh sve2` builds that binary with clang
  for arm64 and runs it under QEMU's max model at SVE vector lengths of
  16, 32, 64 and 256 bytes. The copy reads the low 128 bits of each
  register, so it must agree at each one. The full lane also requires
  both loops to die of SIGILL under the bit on cortex-a72, which has no
  SVE, and to agree with the NEON path on max.
- `bin/unit_host` and the Wycheproof host binary run RFC 8439's vectors
  and the ChaCha20-Poly1305 suite under 0x1005 on arm64.
- `test/chacha-builds.sh` requires `chacha20_xor_cpu` for arm64 to call
  the copy, `chacha20_xor` not to, the copy to hold XAR on SVE
  registers, and `chacha20.c` and `chacha20_vector.c` to hold no SVE
  instruction.
- `make lint-wide-multiply` holds the copy's conditional branches for
  arm64 at its own ceiling, and `make lint-trust-separation` requires it
  in every host object.

Three violations break the copy and each is caught:
`inv16-chacha20-sve2-xar-rotates-left` by the qemu lane's `sve2` part,
`inv16-chacha20-sve2-never-picked` by `test/chacha-builds.sh`, and
`inv16-host-object-drops-sve2-chacha` by `make lint-trust-separation`.
Valgrind 3.27.1 dies of SIGILL at the copy's first XAR, so the taint lane
and the instruction gate do not run it. They run the NEON path, whose
text the copy shares.

### The vector Poly1305

`poly1305_vector.c` runs Poly1305's block loop in two lanes on NEON or
SSE2 intrinsics, four blocks a pass, and on NEON eight blocks a pass in a
call of 2,048 bytes or more (decisions 83 and 194). It exists in a host
object's native copy alone, `poly1305_vector_native.c`, which
`poly1305_native.c` calls, so a session runs it only where its caller
set `CH_CPU_CONSTANT_TIME_MULTIPLY` (decision 89). A session without the
bit, and every device object, runs `poly1305.c`'s loop. CBMC cannot
unwind an intrinsic, so no harness compiles the file, and the
[poly1305](#poly1305) proof covers `poly1305.c`'s loop alone. The vector
path rests on these, each in `make check` on a host target:

- `bin/poly1305_equiv_test` compares it with `poly1305.c`'s loop over
  43,282 cases. Each case compares the accumulator modulo 2^130 - 5
  after the updates, the buffered partial block and the tag:
  - every length from 0 to 416 bytes, which crosses the path's 128-byte
    threshold and four more groups, in one update and cut at every odd
    offset below 128 bytes;
  - keys and messages of all 0x00 and all 0xff bytes, the smallest and
    the largest words;
  - `poly1305_vector_blocks` called alone on one to twelve groups, after
    zero to four blocks, with the word bounds its header states checked
    on return, and once on a group a search found, whose lane totals
    carry h1 past 2^26 in the first pass;
  - 20,000 random cases to 2,048 bytes, cut into three updates at random
    offsets and alignments;
  - a 16,385-byte and a 65,536-byte input.

  The vector build reads each message from a heap buffer that ends where
  the message ends, which `make san-check` runs under AddressSanitizer.
- The same binary copies the stack below one call over 32 groups, where
  the call's dead frame lay, and requires none of r^2, r^3 and r^4 there:
  not as five words side by side, as the call's struct holds each power,
  nor one word every 8 or 16 bytes, as a NEON or SSE2 multiplier holds a
  lane's (test/poly1305_equiv_residue.h). Five words match when they hold
  the power's value modulo 2^130 - 5, whatever their carry form. The
  search also looks for r^5 to r^8, which a NEON call of 2,048 bytes or
  more computes, and for one word every 32 bytes, the AVX2 kernel's
  layout.
- The same binary paints the stack, calls each path's update and final
  from a frame of their own with no wipe after them, and requires the
  deepest byte they wrote inside the length that the entry wipes
  (test/poly1305_equiv_depth.h, decision 288). It measures the block loop
  on the native multiply, the 128-bit path, and on a CPU that runs them
  the AVX2 and IFMA kernels. `bin/poly1305_wipe_test` measures the bodies
  on the decomposition the same way, in each lane that runs
  `bin/residue_diff_test`. A host object's copy under its own names
  compiles to that code (`test/widemul-builds.sh`).
  `bin/poly1305_equiv_test_os` is the same binary at `-Os` (decision 377).
- `bin/diff_poly1305_vector` runs the entry on the host's own
  instructions against `spec/lean/Spec/Poly1305Vector.lean`'s `entry`, a
  model of the C, and compares the accumulator's five words: one to 40
  groups, 16 random rows each and one of all 0xff bytes, so passes of two
  and of four pairs both run, with an odd and an even count of groups on
  each side of 2,048 bytes. The module proves that a pass of up to four
  pairs keeps every operand of a product below 2^32, every sum below
  2^59 and the words its carry leaves below 2^26 + 2^10, the bound the
  next pass takes (`passStep_bounds`), and that it computes
  `(h + b0) x0 + ... + bk xk` modulo 2^130 - 5 (`passStep_mod`)
  (decision 194).
- `bin/unit_host` runs the unit suite on the path under a `ch_cfg.cpu`
  with the multiply bit: RFC 8439's A.3 vectors 2 and 3, 375 bytes each,
  and A.5's 265 bytes run on it, as does every record the suite seals and
  opens with 128 bytes of whole blocks or more. Under the probe's bit
  alone the same suite runs `poly1305.c`'s loop.
- The Wycheproof ChaCha20-Poly1305 suite runs on it in the host binary's
  runs with the multiply bit.
- `bin/widemul_runtime_test` counts the calls into each copy: with the
  bit an AEAD call and a record run the native copy, and without it
  neither does. `bin/quic_loop_host` counts the same for the packets of
  whole QUIC handshakes
  ([The host object's two multiplies](#the-host-objects-two-multiplies)).
- `make lint-wide-multiply` compiles the native copy for arm64 and
  x86-64 under the pinned clang and holds its conditional branches at 10
  and 4: the contract check at the entry and the group loop, and on arm64
  the choice of passes of four pairs, all on the byte count. It divides nothing and calls no runtime routine. Its
  multiplies are the ones the caller's bit states, so the count leaves
  them out, as it leaves out `x25519_wide.c`'s. Under its own name the
  file compiles to nothing, and the count holds that at 0.
- `test/widemul-builds.sh` compiles `poly1305_native.c` as a host object
  does and requires its call to the path, requires none from `poly1305.c`
  under its own names, and none from the native copy under
  `CH_CT_WIDEMUL`. `test/chacha-builds.sh` compiles a device object's
  `poly1305.c`, with `-DCH_NATIVE_WIDEMUL` and without it, and requires
  no call to the path.

Ten violations break the path, and each is caught. The equivalence
test catches `poly1305-vector-last-group-even-powers`,
`poly1305-vector-carry-drops-fold`, `poly1305-vector-one-carry-round`,
`poly1305-vector-wide-pass-drops-carry`,
`poly1305-vector-lane-1-starts-from-h`,
`poly1305-vector-hands-partial-group`,
`poly1305-vector-returns-wide-h1` and `poly1305-vector-keeps-powers`,
which drops the wipe; `test/widemul-builds.sh` catches
`poly1305-vector-falls-back-to-portable`, and `test/chacha-builds.sh`
catches `poly1305-vector-in-device-object`.

None of this proves the two paths agree on an input no case runs.
The word bounds that keep every sum below 2^64 are proved of the Lean
model, and the differential holds the C to the model on the rows it runs;
no CBMC harness compiles the file. The bound on 2,048 bytes, below which
a NEON call keeps passes of two pairs, changes no output word, so no test
sees it; it rests on the timing decision 194 states. The residue check reads the stack one compiler
left on one call; it cannot see registers, or a spill slot that holds a
power in a layout it does not search. It runs under CI's gcc and clang
and under Apple clang on arm64. No CI job builds x86-64 with Apple
clang, the one compiler that kept powers in spill slots before the
x86-64 multiply read them through volatile pointers
([`docs/decisions.md`](decisions.md) 83), so that build's check runs by
hand: `make CC='cc -arch x86_64' bin/poly1305_equiv_test` on a copy of
the tree, under Rosetta. The path's timing rests on the
caller's `CH_CPU_CONSTANT_TIME_MULTIPLY` bit for its multiplies, as the
native copy of the portable loop does, and on construction for the rest:
adds, masks, fixed shifts and lane moves, with no table. No gcc measures
its branches.

### The AVX2 Poly1305

`poly1305_avx2.c` runs Poly1305's block loop eight blocks at a time in
four AVX2 lanes (decision 110). It exists in an x86-64 host object's
native copy alone, `poly1305_avx2_native.c`, which `poly1305_native.c`'s
`poly1305_update_avx2_native` calls for an update with 512 bytes or more
of whole blocks. `widemul.h` calls that update for a session whose caller
set both `CH_CPU_CONSTANT_TIME_MULTIPLY` and `CH_CPU_AVX2`
(`widemul_poly1305_avx2`), and only for a record's or a packet's
ciphertext. CBMC cannot unwind an intrinsic, so no harness compiles the
file. The kernel rests on these:

- `bin/poly1305_equiv_test`, in `make check` on an x86-64 host with AVX2,
  runs the 128-bit path's kinds of case on the kernel, from the same
  seed, 140,562 in all: every length from 0 to 1,056 bytes, which crosses
  the 512-byte threshold and four more groups of 128 bytes, cut at every
  odd offset below 256; the extreme keys and messages; the kernel's entry
  called alone on one to twelve groups, with the bounds its header states
  checked on return, and on a group a search found whose lane totals
  carry h1 past 2^26 in the first pass; 20,000 random cases; and the two
  large inputs. It searches the stack below a call over 32 groups for
  r^2 to r^8 in the layouts the 128-bit path's search reads and in one
  word every 32 bytes, as an AVX2 multiplier holds a lane's power. It
  then reads ymm0 to ymm15 after a call over one group and one over four,
  through `test/avx2_registers.h`'s block of assembly, and requires every
  word zero: the kernel ends with VZEROALL, which clears the powers of r
  and the lanes' sums (decision 129). On a CPU without AVX2 it skips the
  kernel and says so.
- `test/aes-runtime-qemu.sh poly1305-avx2` builds the same binary for
  x86-64 and runs it under qemu-x86_64 with AVX2, in CI's mips job on
  every push, so an arm64 machine runs it too.
- The Wycheproof host binary's runs under 0xf and 0x1f put the four
  messages of the ChaCha20-Poly1305 suite that hold 512 bytes of whole
  blocks through the kernel. RFC 8439's vectors are shorter than that, so
  `bin/unit_host` under 0xd runs none of them on it.
- `bin/x86_kernels_test` counts the kernel's calls under 65 `ch_cfg.cpu`
  values. Every seal and open of a ChaCha20-Poly1305 record or packet,
  with 528 bytes of whole blocks, and an open that refuses a wrong tag
  must call it once where the value holds both bits and never where it
  lacks one, and `aead_seal` and `aead_open` must never call it.
- `test/chacha-builds.sh` compiles for x86-64 and arm64 under the pinned
  clang and requires the kernel's 256-bit instructions in
  `poly1305_avx2_native.c` alone, its call from `poly1305_native.c` on
  x86-64 alone, and no AVX2 entry in `poly1305.c` under its own names or
  in the native copy under `CH_CT_WIDEMUL`. It also compiles `aead.c`
  for x86-64 under `CH_CT_WIDEMUL` and requires no call of
  `poly1305_update_avx2_native` there. `bin/timing_x25519_wide` and
  `bin/timing_rsa_sign64` link that build, and no other build of check
  does.
- `make lint-wide-multiply` holds the kernel's conditional branches at 4
  on x86-64, all on the byte count, and `poly1305_native.c`'s at 22 there,
  which hold the update's test of n against 512 beside the kernel an
  update names. `make lint-trust-separation` holds the copy to the host
  object.

CI's `x86-64-kernels` job runs `bin/poly1305_equiv_test` with
`CH_REQUIRE_X86_KERNELS=1`, so a runner without AVX2 fails it rather than
skips it.

Nine violations break the kernel and its choice, and each is caught.
`test/aes-runtime-qemu.sh poly1305-avx2` catches
`poly1305-avx2-last-group-lanes-exchanged`,
`poly1305-avx2-carry-drops-fold`, `poly1305-avx2-odd-blocks-exchanged`,
`poly1305-avx2-hands-partial-group` and `poly1305-avx2-keeps-powers`,
which drops the wipe. `test/aes-runtime-qemu.sh x86-kernels` catches
`poly1305-avx2-without-multiply-bit`, `poly1305-avx2-ignores-cpu-bit` and
`poly1305-avx2-mac-without-cpu`, and `test/lint-trust-separation.sh`
catches `inv16-poly1305-avx2-copy-dropped`.

None of this proves the kernel and the loop agree on an input no case
runs, and the bounds that keep a lane's sums below 2^58 are argued in the
file's comments, not proved. The stack search reads what one compiler
left on one call: gcc 13 and clang 18 under qemu, and gcc 13 on CI's
runner. The kernel's timing rests on the caller's multiply bit for
VPMULUDQ and on construction for the rest, as the 128-bit path's does.

### The AVX-512 IFMA Poly1305

`poly1305_ifma.c` runs Poly1305's block loop sixteen blocks at a time in
eight 64-bit lanes, on AVX-512 IFMA's VPMADD52LUQ and VPMADD52HUQ. A
lane holds its number in three digits of 44, 44 and 42 bits. The kernel
exists in an x86-64 host object's native copy alone,
`poly1305_ifma_native.c`, which `poly1305_native.c`'s
`poly1305_update_ifma_native` calls for an update with 512 bytes or more
of whole blocks. `widemul.h` calls that update for a session whose caller
set both `CH_CPU_CONSTANT_TIME_MULTIPLY` and `CH_CPU_AVX512_IFMA`
(`widemul_poly1305_ifma`), ahead of the AVX2 kernel, and only for a
record's or a packet's ciphertext.

CBMC and Lean prove parts of the kernel over a model of its
instructions, and nothing proves the instructions equal to that model.
`test/poly1305_ifma_model_lanes.h` writes each lane operation in
portable C from Intel's pseudocode, and `test/poly1305_ifma_model.c`
compiles the kernel's own text over it under second names. The
[poly1305_ifma](#poly1305_ifma) harnesses compile the same text with
each lane multiplication a contract that `poly1305_ifma_lanes`
discharges on the model. They prove that no sum wraps and no operand of a
multiplication is 2^52 or more, from the start through a group, the powers
of r and the lane totals, and that the whole call reads and writes inside
its arrays. They prove no value.

[`spec/lean/Spec/Poly1305Ifma.lean`](../spec/lean/Spec/Poly1305Ifma.lean)
models one lane of the C's group step, its product and its carry, and
`compute_powers` lane by lane with the C's masks, on whole numbers. Its
theorems state that:

- a group step computes (h + first) x + second y modulo 2^130 - 5, for
  digits, blocks and multipliers within the bounds (`groupStep_mod`), and
  `multiplier_product` computes a b (`product_mod`);
- from those bounds every operand is below 2^52, every sum below 2^56,
  and the result within the bounds again (`groupStep_bounds` and
  `product_bounds`), on the real products where the CBMC harnesses take
  the contracts;
- lane l of the last group's two multipliers holds r^(16 - b) and
  r^(8 - b), and every lane of the other groups' multipliers r^16 and
  r^8, b being the block `load_blocks` gives lane l (`powers_mod`);
- `load_blocks`, `digits_of_words` and `words_of_totals` keep the number
  they convert (`blockDigits_value`, `digitsOfWords_value` and
  `totals_value`).

`bin/diff_poly1305_ifma`, in `make diff`, holds the C over the lane model
to the spec in 4,001 comparisons: the selftest, 1,000 runs of
`compute_powers` from r's words at 0, at 2^26 - 1, at random below 2^26
and from random keys, and 3,000 group steps from digits at and below the
bounds and from the multipliers `compute_powers` writes for random keys,
over random blocks and blocks of all ones bits. Each row compares every
digit of every lane.

Tests hold the rest:

- `bin/poly1305_equiv_test`, in `make check` on every host, runs the
  128-bit path's kinds of case on the kernel's text over the model, from
  the same seed, 358,545 in all. On an x86-64 CPU with AVX-512 IFMA it
  runs them again on the instructions and searches the stack below a call
  over 32 groups for r^2 to r^16 in every layout the residue search
  reads, three 64-bit digits among them. On a CPU without it skips that
  run and says so, and under `CH_REQUIRE_AVX512_IFMA=1` fails instead.
  The model run searches no stack: the model's lane operations are plain
  C functions that the compiler spills as it chooses, and no object ships
  them. Under gcc 13 for arm64 and Apple clang for x86-64 that run's
  spills held powers of r.
- The Wycheproof host binary's run under 0x11f puts the four messages of
  the ChaCha20-Poly1305 suite that hold 512 bytes of whole blocks through
  the kernel, where the CPU has AVX-512 IFMA.
- `bin/x86_kernels_test` counts the kernel's calls under its 33
  `ch_cfg.cpu` values: every seal and open of a record or packet with 528
  bytes of whole blocks must call it once where the value holds both bits
  and never where it lacks one, and the AVX2 kernel must not run where
  the IFMA kernel does.
- `bin/avx512_wipe_test` sets every bit of zmm0 to zmm31 and k1 to k7,
  calls `avx512_wipe_registers`, and requires each to read back as zero.
- `test/chacha-builds.sh` compiles for x86-64 and arm64 under the pinned
  clang and requires the kernel's 512-bit instructions in
  `poly1305_ifma_native.c` alone, its call to `avx512_wipe_registers`,
  its call from `poly1305_native.c` on x86-64 alone, and no IFMA entry in
  `poly1305.c` under its own names or in the native copy under
  `CH_CT_WIDEMUL`. It also requires no call of
  `poly1305_update_ifma_native` from `aead.c` for x86-64 under
  `CH_CT_WIDEMUL`, as for the AVX2 kernel.
- `make lint-wide-multiply` holds the kernel's conditional branches at 4
  on x86-64, and `poly1305_native.c`'s at 22 there.
  `test/widemul-builds.sh` refuses a library build that names
  `CH_POLY1305_IFMA_MODEL`.

The nightly's `rsa-ifma-sde` job runs `bin/poly1305_equiv_test`,
`bin/chacha20_equiv_test` and `bin/avx512_wipe_test` with
`CH_REQUIRE_AVX512_IFMA=1` under Intel SDE's model of an Ice Lake server,
and requires each binary's line for a pass.

Fifteen violations break the kernel, its model, its choice and its wipe,
and each is caught. `bin/poly1305_equiv_test`, through the model on every
host, catches `poly1305-ifma-carry-drops-fold`,
`poly1305-ifma-block-without-high-bit`,
`poly1305-ifma-last-group-powers-exchanged`,
`poly1305-ifma-product-without-times-20` and
`poly1305-ifma-digits-keep-high-bits`. `test/chacha-builds.sh` catches
`poly1305-ifma-ignores-cpu-bit`, `poly1305-ifma-runs-without-cpu-bit`,
`poly1305-ifma-without-target`, `inv17-poly1305-ifma-keeps-registers`,
`inv17-avx512-wipe-skips-zmm31` and `poly1305-kernels-under-ct-widemul`,
which names both kernels' updates under `CH_CT_WIDEMUL`.
`test/aes-runtime-qemu.sh x86-kernels` catches
`poly1305-ifma-without-multiply-bit`.
`test/lint-trust-separation.sh` catches `inv16-poly1305-ifma-copy-dropped`
and `inv16-device-object-holds-avx512-wipe`, and `test/widemul-builds.sh`
catches `inv16-poly1305-ifma-model-in-library`.

None of this proves the kernel and the loop agree on an input no case
runs, and no proof joins the eight lanes' Horner steps into the whole
message's polynomial. The stack search reads what one compiler left on
one call. The kernel's timing rests on the caller's multiply bit for
VPMADD52LUQ and VPMADD52HUQ and on construction for the rest, as the
other kernels' does.

### A host session without the AES bit

A host object's session whose caller did not set
`CH_CPU_CONSTANT_TIME_AES` must run neither AES nor the carry-less
multiply (decisions 81 and 89). The [aes_runtime](#aes_runtime) proof
holds the cipher `aes.c` puts each key on, over contract stubs of both
ciphers. No proof reads the instructions the compiler emits, or the calls
the rest of a session makes. Three checks stand in:

- `bin/aes_runtime_test`, in `make check`, counts every call into the
  table, the instructions and the carry-less multiply over RFC 9001 and
  RFC 9369 Appendix A with the bit and without it. Without the bit no
  call goes to the instructions.
- `test/aes-runtime-qemu.sh`, in CI's mips job on every push, builds that
  binary and the two suite loop binaries for x86-64 with the runner's gcc,
  as host objects. It runs them under `qemu-x86_64 -cpu
  max,-aes,-pclmulqdq,-avx2`, where each of those instructions raises
  SIGILL. The
  vectors must pass without the bit, and so must the whole QUIC and TCP
  handshakes, resumptions and pin rows with both ends stating the probe's
  bit alone. The rows with the bit, and `bin/quic_test_hw`'s vectors,
  must die of SIGILL, so a qemu whose CPU model kept the instructions
  fails the step rather than passing it. `test/docker-aes-runtime-qemu.sh`
  runs the same script in a container on a development machine.
- `test/aes-runtime-disasm.sh`, in CI's arm64 job and by hand on a Mac,
  builds three host objects, disassembles every source's object, and requires
  the AES and carry-less multiply instructions in `aes_hw.c`'s,
  `ghash_hw.c`'s, `gcm_hw.c`'s and `gcm_vaes.c`'s functions alone. It
  requires an AES instruction in the first, a carry-less multiply in the
  second and both in the third, so a disassembler that spelled them
  another way would fail it rather than pass it.

`inv26-runtime-initial-seal-ignores-answer` makes `quic.c` seal every
Initial packet as though the caller had set the bit. Both ciphers compute
the same packet, and `bin/aes_runtime_test` links no `quic.c`, so no test
on a CPU with the instructions sees it; the qemu lane's `x86-loops` part
catches it.

None of this runs a session without the bit on an arm64 CPU without the
AES extension: QEMU's arm64 models all implement it, and none turns it
off. On arm64 the claim rests on the counts and the disassembly. The qemu
run executes the vectors and the rows the loop binaries hold, and no
other path.

### The AVX-512 one pass

`aead_avx512.c` seals and opens a ChaCha20-Poly1305 message of 2,048
bytes or more in one pass for a session whose `ch_cfg.cpu` holds
`CH_CPU_AVX512_IFMA` and the multiply bit (decision 226): each pass of
sixteen ChaCha20 blocks also absorbs four groups of sixteen Poly1305
blocks in the IFMA lanes. The pass is `chacha20_avx512_lanes.h`, the text
`chacha20_avx512.c` runs, and the groups are `poly1305_ifma_group.h`, the
text `poly1305_ifma.c` runs.

`bin/aead_avx512_equiv_test` holds both entries to the two-pass AEAD in
two forms. On every machine it runs the entries' own text over the two
lane models (`test/aead_avx512_model.c`) at every length from 2,048 to
5,120 bytes, at the edges of the passes and the rows at 64 alignments,
and at 16 KiB and 16,385 bytes, with the output apart from the input, on
it, and 5 bytes below it. On a CPU with AVX-512 IFMA it runs the
instructions through `aead_seal_cpu` and `aead_open_cpu` at every length
from 0 to 5,120 bytes, every length from 2,048 to 3,071 bytes at each of
64 alignments, the edges and the two records, in the same three shapes,
checks that no byte outside the output changed, and opens each under a
changed tag, which must return 0 and leave zeros. It then searches the
stack below a seal, an open and one row pass of `chacha20_avx512_xor`
over 229 bytes for the key's eight words side by side and for r^2 to r^16
as three digits 8, 24, 32 or 64 bytes apart, and reads zmm0 to zmm31 and
k1 to k7 back as zero after each of the three. On runners with AVX-512
IFMA the search found the key below both entries: under gcc 15 in an
array of a row pass's input rows, and under gcc 13 and clang 23 in a copy
of the key that `chacha20_avx512_xor` saved in its own frame. Decision 228
removed both. The model run
searches no stack, for the reason the IFMA Poly1305's model run gives.
On such a CPU the binary also paints the stack, calls each entry from a
frame of its own with no wipe after it, and requires the deepest byte it
wrote inside `AEAD_AVX512_BELOW_LEN`, the bytes `aead.c` wipes below the
pass (test/aead_equiv_depth.h, decision 288). `bin/aead_avx2_equiv_test`
does the same for the AVX2 one pass against `AEAD_AVX2_BELOW_LEN`.
`bin/aead_avx512_equiv_test_os` and `bin/aead_avx2_equiv_test_os` are the
same binaries at `-Os` (decision 377).
`bin/x86_kernels_test` counts the entries' calls at 2,085 bytes under
each of its `ch_cfg.cpu` values, and `test/chacha-builds.sh` requires the
seal to call `avx512_wipe_registers` and the open `chacha20_avx512_xor`,
which calls it, and `row_pass` and `pass_with_rows`, which read the input
words out of line. `make avx512-residue-clang-check` builds the binary,
`bin/gcm_avx512_equiv_test` and `bin/rsa_ifma_sign_residue_test` with the
pinned clang as well, and the nightly runs the three under SDE
(decision 228).

### The host object's AES key expansions

`aes_hw.c` expands an AES-128 or AES-256 key a round key at a time in
vector registers on both architectures (decisions 123 and 158), and stores
each round key to the schedule once. Each architecture supplies five
small helpers. On x86-64 they run AESENCLAST and SSE2's shifts, shuffle,
or and exclusive-or. On arm64 they run AESE with a zero key, TBL, EXT and
exclusive-or. CBMC cannot unwind an intrinsic, so no harness compiles
either, and `aes_hw.c` stays in
[the table of sources with no harness](#sources-with-no-launched-harness).
These hold both:

- `bin/aes_equiv_test`, in `make check`, holds every schedule to the one
  `quic_aes_soft.c`'s table writes, byte for byte, over fixed keys, every
  single-bit key and 200,000 random keys of each size, before it compares
  a block under it.
- The same binary searches the stack each expansion leaves
  (`test/aes_equiv_residue.h`). For 16 random keys of each size it clears
  the 4,096 bytes below its own frame, makes one expansion one frame
  deeper, copies the bytes, and looks at every byte offset for a 32-bit
  word the expansion computed: a word of the schedule, the SubWord,
  rotation or temporary of a step, or a sum `prefix_xor` forms. A byte
  the call did not write is zero, so a match is a word the call left. The
  extra frame matters: called straight from the frame that copies,
  gcc 13 made the call a jump, and a value an x86-64 leaf function keeps
  below its stack pointer lay above the copy.
- A machine's own compiler reads one of the two arms, so
  `test/aes-runtime-qemu.sh aes-equiv` builds the binary for x86-64 and
  for arm64 with the container's gcc 13 and runs each under qemu's max
  model. CI's mips job runs that part in the script's full run on every
  push.
- `bin/quic_test_hw` runs FIPS 197's, SP 800-38D's and RFC 9001's
  vectors on the instructions, the host Wycheproof binary runs the
  AES-GCM suites under each `ch_cfg.cpu` value `make check` passes it,
  and `bin/diff_quic_hw` runs the AES and GCM rows of the Lean
  differential. CI's x86-64 `check` job runs the first two on the x86-64
  helpers, and its arm64 job runs them on the arm64 helpers through
  `suite-check`, as a person does on a Mac. `make diff` runs the third, in CI's x86-64
  `slow` job.

Eight violations break the two expansions, and the qemu part catches each,
so each verdict is the same on every machine:
`aes-hw-diverges-from-soft` and
`aes-hw-registers-256-arm64-sub-word-takes-word-2` break arm64's
helpers, `aes-hw-registers-shuffle-takes-word-2` breaks x86-64's,
`aes-hw-registers-round-constant-one-round-late`,
`aes-hw-registers-256-last-round-key-unstored` and
`aes-hw-registers-256-second-step-takes-rot-word` break the shared
expansion, and `aes-hw-registers-round-key-on-stack` and
`aes-hw-registers-arm64-round-key-on-stack` leave a round key on the
stack, one on each architecture.

What none of this shows:

- **Every compiler's stack.** The search reads the stack the binary's own
  build leaves. It found nothing under gcc 13.3 and clang 23 for x86-64 at
  `-O2`, `-O3` and `-Os`, under Apple clang 21 for arm64 at `-O2`, under
  the qemu part's gcc 13 for both, and on six x86-64 runners under gcc
  13.3 and clang 23 at `-O2` (run 38001049465). Under gcc 13 at `-O3` an
  earlier form left the key in a stack slot, and at `-Os` another left a
  round key (decision 123). A compiler or a level not listed may differ.
- **The registers.** When an expansion returns, vector registers still
  hold its last round keys, as they hold the cipher's state after
  `aes_cipher_block` returns. C has no statement that clears a register.
- **Timing.** The register expansion's timing rests on
  `CH_CPU_CONSTANT_TIME_AES`, as the cipher's does.

### The vector NTT

`mlkem_vector.c` computes ML-KEM's forward and inverse NTT and the row
sums of its base multiplication with their reduction on eight 16-bit
lanes, NEON on arm64 and SSE2 on x86-64, through the lane operations in
`mlkem_lanes.h` (decision 101) and the 32-bit sums of
`mlkem_lanes_sums.h` (decision 344). The forward NTT loads each twiddle
factor and its twisted value from `mlkem_zetas_lanes.h`, already in the
lanes its butterfly pairs, which `tools/mlkem_zetas_lanes.py` writes from
FIPS 203's rule (decision 348). Every host object holds it, and
every host session runs it: in a host object `mlkem.c` calls it in place
of `mlkem_poly.c`'s loops, which a device object runs and the
`mlkem_ntt`, `mlkem_invntt_low`, `mlkem_invntt_high`,
`mlkem_mulcache`, `mlkem_basemul_first` and `mlkem_basemul` proofs cover
([mlkem](#mlkem)). CBMC cannot unwind an
intrinsic, so no harness compiles the file, and these hold it (INV-46):

- `bin/mlkem_vector_equiv_test`, in `make check` on a host target and in
  `make san-check`, runs each transform both ways on 7,029 polynomials and
  compares every coefficient: every coefficient at 0, 1, -1, the largest
  int16 and the smallest; one coefficient at each of the last four at
  each of the 256 positions; and 2,000 random polynomials drawn from all
  of int16, 2,000 from [0, q) and 2,000 from [-2, 2]. Each lane formula
  is exact for every int16 input, so the test requires the same
  coefficients, not coefficients equal modulo q. It runs the row sums
  both ways on 5,044 rows of MLKEM_K_MAX terms, each with b's cache from
  its own path. It compares every entry of each cache, which must lie
  within 3398, every sum after each term and every coefficient of the
  reduction: every pair of
  the edge values of a and b, one coefficient of a at an edge value at
  each position against b at another, and 4,000 random rows, with a
  drawn from [0, 4095] and from [0, q) and b from [-1664, 1664], the
  bounds of decision 344. Each sum is an exact integer on both paths, so
  the test requires the same sums. It runs the reduction alone on 512
  polynomials of sums whose low 16 bits take every value, at the bound
  of the sums, of either sign. It
  runs the noise step, `mlk_vector_noise`, against `mlk_sample_cbd` on
  the PRF streams of 100 random seeds under each of the 256 nonces, and
  requires that the streams held every byte value at every one of the
  128 positions: a pair of coefficients comes from one byte
  (decision 225). It runs the Barrett reduction, `mlk_vector_reduce`,
  against `mlk_poly_reduce` on every int16 value (decision 232).
- `test/aes-runtime-qemu.sh mlkem-vector`, in CI's mips job on every
  push, builds the same binary for x86-64 and for arm64 and runs both
  under qemu, so the arm a machine's own compiler does not read runs
  too.
- `bin/mlkem_test_host` runs the ML-KEM-768 known answers and the CCTV
  decapsulation anchors on the path, and the host Wycheproof test runs
  Wycheproof's ML-KEM-768 suites on it. `bin/mlkem_test_1024_host` and
  the host ML-KEM-1024 Wycheproof test do the same at ML-KEM-1024.
- `make lint-wide-multiply` compiles the file for arm64 and x86-64 under
  the pinned clang and holds its conditional branches at 14 on each: the
  test of a row's term index, and the back edges of loops whose count is
  a constant.
- `test/mlkem-builds.sh` compiles `mlkem.c` both ways. A host object's
  `mlkem.c`, for x86-64 and for arm64, and its x86-64 copy for the
  four-way Keccak must call the eight vector entries and none of the
  loops or `mlk_sample_cbd`, and a device object's must call the loops
  and `mlk_sample_cbd` and no vector entry.
- `make lint-trust-separation` requires `mlkem_vector.c` in every host
  object that carries ML-KEM and bans it from every device object.
- `make lint-mlkem-zetas-lanes`, in `make check`, requires
  `mlkem_zetas_lanes.h` to be what `tools/mlkem_zetas_lanes.py` prints.
  The script computes each factor and twisted value with Python's
  integers and reads no table of this tree, so the equivalence test above
  holds the header against `mlkem_zetas.h`, which the loops read.

What none of this shows: the timing of the vector multiplies. Decision
101 states what Arm's and Intel's lists say about them, and no test here
measures it.

### The ML-DSA-87 lanes

`mldsa_vector.c` computes ML-DSA-87's forward and inverse NTT and its two
products in the NTT domain on 32-bit lanes: four NEON lanes in an arm64
host object (decision 172) and eight AVX2 lanes in an x86-64 host object
(decision 174). On arm64 the two transforms sit in `mldsa_neon_ntt.h`,
which `mldsa_vector.c` alone includes, and each runs two passes of four
layers (decision 313). An arm64 host object also computes the entries
of RejBoundedPoly's half-bytes there, `mld_vector_eta_entries`, in every
session, because its lanes multiply nothing (decision 313). An x86-64
host object computes them on SSE2 in `mldsa_eta_sse2.h`, the same steps,
in a session without `CH_CPU_AVX2` (decision 317), and on AVX2 in
`mldsa_eta_avx2.h`, through `mld_vector_eta_entries_avx2`, in a session
with the bit. That entry takes 16 bytes of the stream a step and ends with
VZEROALL (decision 336). Under `CH_CPU_AVX2` an x86-64 host
object also runs RejBoundedPoly's passes and read-out on AVX2 in
`mldsa_eta_avx2.h`, through `mld_vector_eta_coefficients`, which ends
with VZEROALL (decision 319). An arm64 host object runs the same passes
and read-out on NEON in `mldsa_eta_neon.h`, for every value that holds
`CH_CPU_PROBED` (decision 321). Under the signer's bits a host object
also runs the round's coefficient loops on the lanes:
`mld_vector_center`, `mld_vector_freeze`, `mld_vector_low_check`,
`mld_vector_hints`, `mld_vector_w1` and `mld_vector_unpack_mask`
(`MLD_VECTOR_ROUND`). They run on AVX2 on x86-64 (decision 317), and on
NEON in `mldsa_round_neon.h` on arm64 (decision 322). On arm64 the center and the freeze
after an inverse NTT run in its last pass, through `mld_vector_invntt_center` and
`mld_vector_invntt_freeze`. `bin/mldsa_vector_equiv_test` holds both to the inverse NTT's
loop and then the round's, at random coefficients and at each bound of the two steps
(decision 352). Where the value also holds
`CH_CPU_AVX512`, an x86-64 host object runs the two transforms and the
product on sixteen 32-bit lanes in 512-bit registers:
`mldsa_avx512_lanes.h`, which `mldsa_vector.c` alone includes, defines
`mld_avx512_ntt`, `mld_avx512_invntt_tomont` and `mld_avx512_pointwise`,
and `mldsa_vector.h`'s `mld_lanes_` calls pick them (decision 318). Each
ends with `avx512_wipe_registers`. A row's sums of A times a vector and
the signer's fused product run in 64-bit sums with one reduction a
coefficient (decision 349): on NEON in `mldsa_row_neon.h`, on AVX2 in
`mldsa_row_avx2.h`, and on sixteen lanes in `mldsa_row_avx512.h`, which
`mldsa_vector.c` alone includes.
`mldsa.c` calls the file in place of
`mldsa_poly.c`'s loops on
arm64 in every session, and on x86-64 in a session whose `ch_cfg.cpu`
holds `CH_CPU_AVX2`. The signer calls it through `mldsa_sign_poly.h`'s
dispatchers for a session whose value holds
`CH_CPU_CONSTANT_TIME_MULTIPLY`, and on x86-64 `CH_CPU_AVX2` beside it.
It calls `mldsa_sign_poly.c`'s loops for every other session. A device
object runs the loops, which the `mldsa_ntt`, `mldsa_poly`,
`mldsa_sign_ntt` and `mldsa_sign_poly` proofs cover. CBMC cannot unwind
an intrinsic, so no harness compiles the file, and these hold it
(INV-67):

- `bin/mldsa_vector_equiv_test`, in `make check` on a host target and in
  `make san-check`, runs each function on the lanes, on the verifier's
  loop and on the signer's loop, and compares every coefficient. The
  inputs are every coefficient at 0 or at one of 14 edge values, among
  them the ends of int32, q, -q, the values around 2^22 where the
  reduction's rounding changes, and 2^23 - 1, -2^23, 2^23 and -2^23 - 1,
  the ends of the inverse NTT's bound and the values past them; one
  coefficient at an edge value at each of the 256 positions; and 2,000
  random polynomials from each of all of int32, [0, q), (-q/2, q/2],
  [-2^27, 2^27] and [-2^23, 2^23). The inverse NTT runs on each input in
  its bound alone (decision 353). The products run on
  every pair of the edge values, on one coefficient at an edge value at
  each position, on 2,000 random triples from all of int32 and 2,000
  from a matrix entry's range and an NTT's output range, and with the
  output written over an operand. The row sums run on `test/mldsa_row_cases.h`'s
  cases: every entry and vector at the edges of their bounds for each
  count from 1 to 8, or to 7 on the signer's loop, random rows in the
  bounds, the same rows in calls of
  one to four entries that keep their sums, and the row written over an
  operand. Each path's kept sums must equal `mld_poly_row`'s after each
  call. The fused product runs on all of int32 against a loop of
  `mlds_mul_plus`. The eta entries run on every stream of
  one byte value, on 2,000 random streams, on 6,000 streams whose
  half-bytes are 15 at a rate of one in two, one in four and every one,
  and on 8,000 streams that keep one half-byte in two, three, four and
  eight, against `mldsa_sign_pack.c`'s `mlds_eta_entries`, entry for entry
  and count for count. On x86-64 with AVX2 the AVX2 entries run on the
  same streams against the same loop (decision 336). The same streams run through
  `mlds_eta_from_stream_cpu`, on arm64 under `CH_CPU_PROBED` and on
  x86-64 under `CH_CPU_AVX2`, against
  `mlds_eta_from_stream`'s loops, coefficient for coefficient and verdict
  for verdict. The round's six entries run on every edge value, on
  random polynomials from the small ranges their callers give and from
  all of int32, and on a coefficient at plus and minus gamma2 at each
  position. Each is held to the scalar loop its caller runs, verdict,
  hint count and byte for byte. `mlds_pack` runs at each width and
  offset against the bit loop of FIPS 204 Algorithms 16 and 17. Each lane formula is exact for every
  int32 input, so the test requires the same coefficients. On x86-64 it
  runs the lanes on a CPU with AVX2 alone, and it reads ymm0 to ymm15 back
  as zero after each of the thirteen entries (`test/avx2_registers.h`). On
  a CPU with what `CH_CPU_AVX512` names it also runs the five sixteen-lane
  entries of the transforms, the product, the row sums and the fused
  product as a fourth path against the same inputs, and reads zmm0 to
  zmm31 and k1 to k7 back as zero after each (`test/avx512_registers.h`).
  `CH_REQUIRE_AVX512=1` makes a CPU without them a failure. On
  every architecture it computes each entry of `mldsa_zetas_halved.h`, the
  halves of the twisted values that the NEON transforms read, and of
  `mldsa_zetas_remainder.h`, the values `MLD_ZETAS[k] 2^32 -
  MLD_ZETAS_TWISTED[k] q` that the x86-64 lanes read, and compares.
- `Spec.MlDsaBarrett` proves the product by a twiddle factor on a model of
  `mld_barrett_mul` (decision 360). For every int32_t a, and a factor and
  a twisted value that meet `Twisted`, the result is `a z - t q` over the
  integers (`barrettMul_eq`), is congruent to `a z` modulo q
  (`barrettMul_modEq`) and is under q in absolute value
  (`barrettMul_lt`). `vpmuldq_lane_eq` proves that the AVX2 and AVX-512
  product gives the model's value for all integers, and `neon_lane_eq`
  that the NEON product does under the same hypotheses. The theorems speak
  of the model. `bin/mldsa_test` holds the C to it, on each factor of both
  transforms with edge and random operands, and checks that each factor
  and twisted value of `mldsa_zetas.h` meet `Twisted`. CBMC proves the
  product free of undefined behaviour for every operand, and that the
  signer's native form equals the verifier's. It proves no bound on the
  result. The stubs of the transforms' proofs take the bound from the
  theorem and assert its hypotheses at each call.
- `Spec.MlDsaLanes.reduce_lane_eq` proves that the reduction of a row's
  64-bit sum on AVX2 and AVX-512, a VPMULDQ of its low 32 bits by q^-1, a
  VPMULDQ of that product's low 32 bits by q and a VPSUBD of the high
  halves, writes `mld_row_reduce`'s value for every sum (decision 349).
- `Spec.MlDsaLanes.lane_eq` proves that the AVX2 Montgomery product, with
  `b q^-1 mod 2^32` from one VPMULLD, three VPMULDQ and
  a VPSUBD of the high halves, writes `mld_montgomery_reduce`'s value for
  all integers a and b. The model follows the C's casts and shifts, and
  the equivalence test above holds the C to the scalar function the model
  names (decision 314).
- `bin/mldsa_runtime_test` links a counting copy of the transforms, the
  product, the row sums and the fused product, which runs the loops. It
  counts one call of the row sums for each row of a signature's w. In a
  key generation and a verification it counts one for each group of a
  row's entries that the sampler of A gives: the whole row on x86-64,
  three entries on arm64, and one entry for a key generation whose
  session runs neither wide sampler. Under every `ch_cfg.cpu` value the defined bits
  make, it requires the exact count of calls each key generation,
  signature and verification makes into the lanes: none from a call
  without its bits, and all of them with the bits. On arm64 it requires
  15 calls into the eta entries from each key generation, under every
  value, and none from a signature or a verification. On x86-64 it
  requires the 15 calls into the AVX2 entries under a value with
  `CH_CPU_AVX2`, and into the SSE2 entries under every other value. It
  requires as many calls into `mld_vector_eta_coefficients`, on
  arm64 under every value and on x86-64 under a value with
  `CH_CPU_AVX2`, and none under any other value. It requires calls into
  the round's lanes from a signature under the signer's bits, and none
  under any other value or from a verification. On x86-64 it requires one call into the sixteen
  lanes for each call into the lanes under a value with `CH_CPU_AVX512`,
  and none under any other value. The test states the
  bits apart from `mldsa_vector.h`.
- `test/aes-runtime-qemu.sh mldsa-vector` builds both binaries for arm64
  and for x86-64 and runs them under qemu, so each machine runs the arm
  its own compiler does not read. The x86-64 equivalence runs on the max
  model, which has AVX2 and no AVX-512, so it skips the sixteen lanes.
  The violations `inv67-mldsa-eta-avx2-pass-skips-upper-range`,
  `inv67-mldsa-eta-avx2-empty-position-gives-minus-three` and
  `inv17-mldsa-eta-avx2-registers-kept` change the AVX2 eta passes, and
  `inv67-mldsa-eta-avx2-entries-count-skips-a-step`,
  `inv67-mldsa-eta-avx2-entries-high-half-count-dropped`,
  `inv17-mldsa-eta-entries-avx2-registers-kept` and
  `inv67-mldsa-eta-entries-avx2-without-bit` the AVX2 eta entries. The
  violations `inv67-mldsa-eta-neon-pass-skips-a-range`,
  `inv67-mldsa-eta-neon-pass-tests-the-next-bit` and
  `inv67-mldsa-eta-neon-empty-position-gives-minus-three` change the
  NEON eta passes, and `inv67-mldsa-round-neon-hint-bits-exchanged`,
  `inv67-mldsa-round-neon-sum-skips-a-fold` and
  `inv67-mldsa-round-neon-unpack-shifts-even-lanes` the NEON round
  lanes. The violations `inv67-mldsa-row-neon-high-sums-take-low-products`
  and `inv67-mldsa-row-neon-reduce-adds-tq` change the NEON row sums,
  `inv67-mldsa-row-avx2-store-halves-exchanged`,
  `inv67-mldsa-row-avx2-addend-sign-of-odd-lane` and
  `inv17-mldsa-avx2-registers-not-cleared` the AVX2 row sums and fused
  product, and `inv48-mldsa-signer-rows-on-sha3` and
  `inv48-mldsa-verifier-rows-without-avx2-bit` the samplers that give the
  row sums their groups. This part catches each.
- `test/avx512-run.sh bin/mldsa_vector_equiv_test` runs the sixteen lanes
  on a CPU with what `CH_CPU_AVX512` names, or under Intel SDE in the
  nightly's test-invariants job. The violations
  `inv67-mldsa-avx512-twiddle-order` and
  `inv17-mldsa-avx512-registers-kept` name it, and so does
  `inv67-mldsa-row-avx512-odd-sums-load-even-ones`. Rosetta runs no AVX-512
  instruction, so a Mac checks none of this.
- `bin/mldsa_signer_test_host`, the host library signer's Wycheproof
  test and `bin/cnsa2_server_test` sign under a value with the multiply
  bit and one without it, and the host Wycheproof test runs the
  ML-DSA-87 verification suites on the lanes. On x86-64 `make check`
  also runs `bin/mldsa_signer_test_host` under `X86_UNIT_CPU`, whose
  values hold `CH_CPU_AVX2` and the multiply bit.
- `make lint-wide-multiply` compiles the file for arm64 and x86-64 under
  the pinned clang and holds its divisions at zero and its conditional
  branches at their ceilings: every branch closes a loop whose count is a
  constant, or tests a width, a length or an address.
- `make lint-trust-separation` requires `mldsa_vector.c` in the
  PROFILE=cnsa2 server object and bans it from the device objects that
  verify ML-DSA-87.

What none of this shows: the timing of the 32-bit lane multiplies. The
signer runs them only under the caller's statement, the multiply bit, and
no test here measures it. No test reads the stack below an AVX2 entry
either. Decision 174 records that the two compilers it read write no
vector register there. Decision 314 records that each pass of the AVX2
transforms holds at most four registers of coefficients, and that the
pinned clang and gcc write no coefficient to the frame, by a read of their
assembly that no test repeats. Decision 318 records the same read of the
sixteen lanes: each pass keeps its 32 coefficients in eight registers,
and neither compiler writes a frame for an entry or a pass.

### The four-way Keccak

`keccak_avx2.c` runs Keccak-f[1600] on four states at once in AVX2, and
`mlkem_avx2.c`, `mlkem.c` compiled once more, samples each row of
ML-KEM's matrix on it for an x86-64 session whose `ch_cfg.cpu` holds
`CH_CPU_AVX2` (decision 107). Its round writes one row of the output at a
time, from the state to a second array, and computes the values of
`sha3.c`'s round (decision 320). The input of its matrix entries is public:
the matrix's seed and indices. Its one entry on secret input,
`keccak_avx2_shake256`, squeezes ML-DSA-87's streams of y, s1 and s2 four
at a time under the same bit, and the copy's noise source squeezes
ML-KEM's PRF streams on it up to four at a time (decision 312). The entry
then wipes its states,
`KECCAK_AVX2_BELOW_LEN` bytes of the stack below its body, and ymm0 to
ymm15 (decision 309). Where the value also holds `CH_CPU_AVX512`, every
caller runs the permutation on `keccak_avx512.c`, the same round on
AVX-512VL's VPTERNLOGQ and VPROLQ, and the entry for secret input ends
with `avx512_wipe_registers`, which writes zero to every vector register
and k1 to k7 (decision 311). Under the same bit `mldsa_avx2.c` samples
the seven entries of a row of ML-DSA-87's A on `keccak_avx512.c`'s
eight-way Keccak, the same round on the 512-bit registers, whose input is
public (decision 318). Under the same bit the signer squeezes its secret
streams of y, s1 and s2 eight at a time on `keccak_avx512_shake256_x8`,
which then wipes its eight states, `KECCAK_AVX512_BELOW_LEN` bytes of the
stack below its body, and every vector register and k1 to k7 (decision
337). CBMC cannot unwind an intrinsic, and the
three files have a body on x86-64 alone, so no harness compiles them. The copy runs
`mlk_sample_groups_avx2` on each block: eight groups a step on AVX2, then
`mlk_sample_groups`, the loop the `mlkem_poly` proof covers inside
`mlk_sample_ntt`, on the groups the steps leave (decision 225). It reads
an ek's t-hat and a dk's s-hat, ByteDecode12, by `mlk_poly_frombytes_avx2`,
and checks an ek's fields against q by `mlk_field_at_or_above_q_avx2`, 16
fields a step on the same shuffle. Under the multiply answer it compresses
u and v at rank 3 by `mlk_poly_compress_10_avx2` and
`mlk_poly_compress_4_avx2`, mlk_compress's formula on VPMULUDQ's 32x32
products (decision 232). These hold the rest (INV-48):

- `bin/mlkem_avx2_equiv_test`, in `make check` on an x86-64 host with
  AVX2 and in `make san-check`, compares ten blocks of each of the four
  streams with `sha3.c`'s SHAKE128 for 200 random seeds, each state with
  an index pair of its own. It compares the copy's key generation,
  encapsulation and decapsulation with `mlkem.c`'s for 200 random seeds
  under each of the two answers a compression runs under: the keys, the
  ciphertext, the shared secret, the secret a decapsulation recovers and
  the one it writes for a changed ciphertext. It runs the three session
  calls with `CH_CPU_AVX2` and without. It counts the sampled entries
  whose stream needs a fourth block, and fails if there are none. It
  compares `mlk_sample_groups_avx2` with `mlk_sample_groups`, the count
  and the coefficients below it, for each of the 256 patterns of kept and
  dropped candidates in each half of a step, with candidates at 0, 1,
  q - 2, q - 1, q, q + 1, 4094 and 4095, from 13 counts on both sides of
  240, the last count at which a step runs, on 11 counts of groups, and
  on 4,000 random blocks of 56 groups. It computes each entry of
  `mlkem_rejection_table.h` by the rule the header states and compares.
  It compares `mlk_poly_frombytes_avx2` with `mlk_poly_frombytes` on
  1,000 random blocks and on blocks of each of the 256 byte values. At
  each of the ek's fields in turn it sets the field to q - 1, q, q + 1
  and 4095, and requires the copy's encapsulation and `mlkem.c`'s to take
  the first and refuse the other three. It compares both compressions on
  AVX2 with the native copy's on every coefficient from -(q - 1) to q - 1
  at every lane position and on 2,000 random reduced polynomials. On an
  arm64 host it has nothing to run and says so.
- `test/aes-runtime-qemu.sh mlkem-avx2`, in CI's mips job on every push,
  builds the same binary for x86-64 and runs it under qemu with AVX2, so
  an arm64 machine runs it too. The lane's loops with one end stating
  `CH_CPU_AVX2` and the other not complete their handshakes, ML-KEM's
  share included.
- `bin/x86_kernels_test` counts the copy's calls under thirty-three
  `ch_cfg.cpu` values: a session call runs it exactly where the value
  holds `CH_CPU_AVX2`.
- `test/mlkem-builds.sh` requires the copy's rows to call the four-way
  Keccak and `mlk_sample_groups_avx2` and not `mlk_sample_ntt`, the copy
  to call `mlk_poly_frombytes_avx2`, `mlk_field_at_or_above_q_avx2` and
  the two compressions on AVX2 and not `mlk_poly_frombytes`, both files to
  hold nothing on arm64,
  and no other source in src/ to include `keccak_avx2.h` or call its
  entries.
- `bin/mldsa_avx2_equiv_test`, on an x86-64 host with AVX2 and under
  `test/aes-runtime-qemu.sh mldsa-avx2`, compares the four streams of
  `keccak_avx2_shake256` with `sha3.c`'s SHAKE256 for 100 random inputs
  of 0 to 135 bytes and 1 to 6 blocks, every fourth case with four equal
  inputs. It sets every bit of ymm0 to ymm15, calls the entry, and
  requires each register to read zero (`test/avx2_registers.h`). It runs
  the entry three times, with one secret input, a second one and the
  first again, and requires that no byte of the dead stack below the
  entry differs between the two inputs and agrees between the two runs of
  the first. It runs the body alone the same way, on a state in its
  caller's frame, and requires such bytes, so the search finds what
  exists. It runs the body on a state in static storage, as the entry
  keeps its state above the wipe, and requires each byte it writes within
  `KECCAK_AVX2_BELOW_LEN` (`test/keccak_secret_residue.h`). It also
  requires a run of zero bytes below the entry at least three quarters of
  that length long. Only the wipe below writes such a run, so the check
  fails where the wipe is dropped, under a compiler whose body leaves no
  byte that depends on the secret too (decision 309).
  `bin/residue_diff_host` holds a row of the entry, and
  `bin/mldsa_runtime_test` counts its calls and streams under each
  `ch_cfg.cpu` value. The same binary compares
  `mld_sample_groups_avx2`, the sampler's rejection step, with
  `mld_sample_groups`, the count and the coefficients below it, for each
  of the 256 patterns of kept and dropped candidates in a step, with bit
  23 of each candidate at random, from 13 counts on both sides of 248, the
  last count at which a step runs, on 11 counts of groups, and on 8,000
  random blocks of 56 groups. It computes each entry of
  `mldsa_rejection_table.h` by the rule the header states and compares
  (decision 314).
- Both equivalence tests run each comparison under each form of the
  permutation the CPU runs: with `CH_CPU_AVX512` on a CPU with
  AVX-512VL, and without it. After the AVX-512VL form
  `bin/mldsa_avx2_equiv_test` sets every bit of zmm0 to zmm31 and k1 to
  k7, calls the entry, and requires each to read zero
  (`test/avx512_registers.h`). The nightly runs both tests under Intel
  SDE, and its clang AVX-512 lane runs `bin/mldsa_avx2_equiv_test` built
  with clang (`test/platforms.mk`). SDE shows nothing of the timing.
  `bin/x86_kernels_test` counts the permutations of each form under each
  `ch_cfg.cpu` value, and `test/mlkem-builds.sh` requires `keccak_avx2.c`
  and `mlkem_avx2.c` to call `keccak_avx512_permute`, and `mldsa_avx2.c` to
  call the eight-way start and permutation. `bin/mldsa_avx2_equiv_test`
  holds each entry of A from the eight-way Keccak to `mld_sample_ntt`'s,
  for every first entry and count a call takes (decision 318).
- Under the same bit `bin/mldsa_avx2_equiv_test` compares the eight
  streams of `keccak_avx512_shake256_x8` with `sha3.c`'s SHAKE256 for
  every input length from 0 to 135 bytes and 100 random cases of 1 to 6
  blocks. It reads zmm0 to zmm31 and k1 to k7 back as zero after a call,
  and runs the entry and its body three times each, as for the four-way
  entry, with `KECCAK_AVX512_BELOW_LEN` (`test/mldsa_avx2_secret_avx512.h`).
  The wipe of the eight states writes a run of 1,600 zero bytes, so that
  length is 2,304 bytes, and three quarters of it is more than the run.
  `test/mlkem-builds.sh` requires `mldsa_avx2.c` to call the entry and
  `keccak_avx512.c` to define it, and `bin/residue_diff_host` holds a row
  of it (decision 337).
- Under each form, `bin/mlkem_avx2_equiv_test` also runs the copy's key
  generation, encapsulation and decapsulation over a painted stack, and
  searches every byte offset below them for each 8-byte word of every
  noise stream and of its seed. A control copies the streams into a frame
  first and requires the search to find them (`test/mlkem_noise_residue.h`).
  `test/mlkem-builds.sh` requires the copy to call `keccak_avx2_shake256`
  and a host object's `mlkem.c` for x86-64 not to.
- `make lint-wide-multiply` holds `keccak_avx2.c` at 12 conditional
  branches, `keccak_avx512.c` at 20, `mlkem_avx2.c` at 39 and
  `mldsa_avx2.c` at 41 on x86-64, each on a count, a byte count, a loop,
  the session's value, a nonce, an address or a public candidate, and `make
  lint-trust-separation` holds the three Keccak and ML-KEM files to the
  host object.

What none of this shows: the copy at the cap, where an entry's stream
gives `MLK_SAMPLE_GROUPS` groups without 256 coefficients. No seed reaches
it in practice, so no test runs it, and the copy stops at the cap's group
by the arithmetic its entry in `tools/proof-cover.py` reads. There a step
of `mlk_sample_groups_avx2` leaves zeros in up to 16 coefficients from the
count on, where `mlk_sample_groups` leaves what the entry held, and the
copy's callers held no value there.

### The two-way and three-way Keccak

`keccak_neon.c` runs Keccak-f[1600] on two states at once in 128-bit NEON
vectors, in two forms: plain NEON, and FEAT_SHA3's EOR3, RAX1, XAR and
BCAX where clang compiled the object (decision 198). `keccak_neon.c`
also runs three states in one loop: two in NEON on the SHA-3
instructions and one in general registers, from the round that
`keccak_neon_round_steps.h` writes once. Its SHA-3 form runs chi's 13
even lanes as BIC and EOR in place of BCAX, which gives the same value
(decision 358). Under the EOR3 bit and `CH_CPU_SVE2` the secret streams
run a third form, with rho on SVE2's XAR and chi's 12 odd lanes on its
BCAX, where clang or gcc 14 and later built the object (decision 359).
`mlkem_neon.c` samples the three
entries of a row of ML-KEM's matrix on it, and `mldsa_neon.c` three
entries of a row of ML-DSA-87's A, in every arm64 host object, under gcc
or clang, for a value that holds `CH_CPU_CONSTANT_TIME_SHA3` or
`CH_CPU_CONSTANT_TIME_EOR3`. Without either bit each matrix runs one
state at a time (decision 343). A takes its 56 entries three at a time in
row order, so a group may run on from one row into the next: 18 groups,
and the last two entries on one state each (decision 354). No harness
compiles that order in a host object's key generation or verifier, whose
rows hold a group's last entries for the next row:
`bin/keccak_neon_equiv_test` holds each call that runs on into the next
row to `mld_sample_ntt`, `bin/mldsa_runtime_test` holds the keys and the
verdicts to the call that takes no value and counts the 18 starts, and
the `mldsa_sign_expanded` harness proves that `mlds_expand` asks for
each group inside the matrix. CI runs that harness's x86-64 arm, where a
group is a whole row. Its arm64 arm, where groups run on into the next
row, runs through `proof/run.sh` on an arm64 machine, or on an x86-64 one
with `CBMC` naming `cbmc --arch arm64` and a `gcc` on the path that runs
aarch64-linux-gnu-gcc (decision 354). The input of the
matrix entries
is public: the matrix's seed and indices. `mldsa_neon.c` also squeezes ML-DSA-87's
streams of y, s1 and s2 three at a time on `keccak_neon_shake256` in the
same sessions, under gcc or clang (decision 347). That entry runs the
pair on the four SHA-3 instructions under the SHA-3 bit, and on EOR3 and
plain NEON under the EOR3 bit alone, which states the timing of EOR3 and
of no other SHA-3 instruction (decision 244). It then wipes its states,
`KECCAK_NEON_BELOW_LEN` bytes of the stack below its body, and v0 to v31.
`mlkem.c`'s noise source in an arm64 host object squeezes K-PKE's PRF
streams up to three at a time on the same entry, through `mlkem_neon.c`'s
`mlk_shake256_neon`, in the same sessions, and wipes its streams and
their inputs after the last draw (decision 357). No harness compiles that
source either: the `mlkem` harness proves `mlkem.c` as a device object
compiles it, with the source that draws one nonce at a time.
CBMC cannot unwind an intrinsic, and the three files
have a body on arm64 alone, so no harness compiles them. ML-DSA-87's
sampler runs `mld_sample_groups_neon` on each block, eight groups a step
on NEON, and then `mld_sample_groups`, the loop the `mldsa_poly` proof
covers, on the groups the steps leave. In an arm64 host object
`mld_sample_ntt_cpu` runs the same step (decision 346). ML-KEM's sampler runs
`mlk_sample_groups_neon` on each block, eight groups a step on NEON, and
then `mlk_sample_groups`, the loop the `mlkem_poly` proof covers, on the
groups the steps leave. In an arm64 host object `mlk_sample_ntt` runs the
same step on each block of its stream (decision 361). The `mlkem_poly`
harness compiles `mlkem_sample.c` without `CH_CPU_RUNTIME`, so it proves
the portable stream and not this one, and the `mldsa_poly` harness proves
`mldsa_poly.c`'s portable stream the same way. These hold the rest
(INV-69):

- `bin/keccak_neon_equiv_test`, in `make check` on an arm64 host, runs
  each check on the plain form and, where the object and the CPU have
  them, on the SHA-3 instructions. It compares ten blocks of each of the
  two streams with `sha3.c`'s SHAKE128 for 200 random seeds, each state
  with an index pair of its own, and the two forms with each other on 200
  pairs of random states. Where the CPU has FEAT_SHA3 it compares ten
  blocks of each of the three-way Keccak's streams with `sha3.c`'s, the
  loop's pair with the plain two-state permutation, and its third state
  with a pair that holds that state twice. It compares each entry
  `mlk_sample_x3_neon` samples with `mlk_sample_ntt`'s, and each entry
  and result of `mld_sample_ntt_neon` with `mld_sample_ntt`'s, for 40
  random seeds, every row, every first entry, ML-KEM's transpose and
  ranks 3 and 4, and ML-DSA-87's counts 1 to 3 under the EOR3 bit and
  under the SHA-3 bit. It counts the ML-KEM entries whose
  stream needs a fourth block, and fails if there are none. It compares
  each entry `mlk_sample_ntt` samples with the entry `mlk_sample_groups`
  gives from `sha3.c`'s stream one group at a time. It compares
  `mlk_sample_groups_neon` with `mlk_sample_groups`, the count and the
  coefficients below it, through `test/mlkem_rejection_cases.h`, the cases
  `bin/mlkem_avx2_equiv_test` runs on its AVX2 step: each of the 256
  patterns of kept and dropped candidates in each half of a step, from 13
  counts and on 11 counts of groups, and 4,000 random blocks of 56 groups.
  It computes each entry of `mlkem_rejection_table.h` by its rule, and
  holds `mlk_block_groups` to the ten blocks of the cap. It compares
  `mld_sample_groups_neon` with `mld_sample_groups` on the same kinds of
  cases, through `test/mldsa_rejection_cases.h`, and each entry
  `mld_sample_ntt` samples with the entry `mld_sample_groups` gives from
  `sha3.c`'s stream. Under the SHA-3 bit, under the EOR3 bit alone and,
  on a CPU with SVE2, under the EOR3 bit and `CH_CPU_SVE2`, it compares
  the three streams of `keccak_neon_shake256` with `sha3.c`'s SHAKE256
  for 100 random inputs of 0 to 135 bytes and 1 to 6 blocks, and holds
  each form of the three states to the plain pair on random states. It sets
  every bit of v0 to v31, calls the entry, and requires each register to read
  zero but the lower halves of v8 to v15, which the call restores to the
  caller's values (`test/neon_registers.h`). It searches the dead stack
  below the entry and its body as `bin/mldsa_avx2_equiv_test` does, with
  `KECCAK_NEON_BELOW_LEN` as the bound. On an x86-64 host it has nothing
  to run and says so.
- `bin/mlkem_hw_equiv_test` links a count in `keccak_neon.c`'s place. It
  requires each ML-KEM call under the SHA-3 bit or the EOR3 bit to start
  three streams for each row, with every permutation on the three-way
  loop and no pair, and each call under another value to start none
  (decisions 339 and 343). Under either bit it requires the calls of
  `keccak_neon_shake256` that the noise source makes, one for each three
  nonces of a call and one for a last two, each of one permutation, on
  EOR3 and plain NEON under the EOR3 bit alone, on the SVE2 form under
  the EOR3 bit and `CH_CPU_SVE2` where the object holds it, and on the
  SHA-3 form under the SHA-3 bit, and under another value none. It holds each key,
  ciphertext and secret under both bits to the calls under 0, and
  searches the stack below the three calls for the noise streams and
  their seed under both bits (decision 357). Its ML-KEM-1024 copy, which
  the qemu lane's `keccak` part builds with clang, does the same at rank
  4. `bin/hash_runtime_test` counts the same calls under the EOR3 bit,
  with and without `CH_CPU_SVE2`.
- `bin/mldsa_runtime_test` links the same count. Under the SHA-3 bit or
  the EOR3 bit it requires each row of A to start two threes of streams,
  every permutation of A on the three-way loop, and no pair of A. Under
  either bit it requires the counted calls of `keccak_neon_shake256`, no
  permutation on EOR3 and plain NEON or on SVE2 under the SHA-3 bit, one
  for each call at least on the SVE2 form under `CH_CPU_SVE2` without
  the SHA-3 bit where the object holds that form, and otherwise one for
  each call at least on EOR3 and plain NEON under the EOR3 bit. Under every other
  `ch_cfg.cpu` value and in the calls that take no value, it requires
  none of either.
- `test/aes-runtime-qemu.sh keccak-neon`, in CI's mips job, builds
  `bin/keccak_neon_equiv_test` and `bin/mldsa_runtime_test` for arm64
  with gcc and with clang, and runs them under qemu's `max` model, so an
  x86-64 machine runs both forms, the three-way loop and the secret
  streams too. It runs clang's `bin/keccak_neon_equiv_test` at SVE vector
  lengths of 16, 32, 64 and 256 bytes under `CH_REQUIRE_SVE2=1`, so the
  SVE2 form's streams, registers and stack hold at each (decision 359). Its `keccak` part
  builds `bin/mldsa_runtime_test` with clang, where the SHA-3 form runs.
- `test/mlkem-builds.sh` requires `mlkem.c` for arm64 to call both
  `mlk_sample_x3_neon` and `mlk_sample_ntt`, `mldsa.c` and
  `mldsa_sign_steps.c` to call `mld_sample_ntt_neon`,
  `mldsa_sign_steps.c` to call `mlds_shake256_neon`, `mlkem.c` to call
  `mlk_shake256_neon` and `mlkem_neon.c` to call `keccak_neon_shake256`
  (decision 357), the samplers to call
  the Keccak's entries, the three files to hold nothing on x86-64, and no
  other source in src/ but `mldsa_neon.h` to include `keccak_neon.h` or
  call its entries. It requires `mlkem_neon.c` for arm64 to call
  `mlk_sample_groups_neon`, and `mlkem_sample.c`'s `mlk_sample_ntt` to call
  it or hold its TBL, because a fallback to `mlk_sample_groups` writes the
  same coefficients, and requires the same of `mldsa_neon.c`,
  `mld_sample_groups_neon` and `mldsa_poly.c`'s `mld_sample_ntt_cpu`. It
  requires the body of `keccak_neon_shake256` to call both forms of the
  three states, and the form of EOR3 and plain NEON to hold EOR3 and no
  RAX1, XAR or BCAX in clang's assembly. It requires the SHA-3 form to
  hold 12 BCAX and 13 BIC of vectors there, so a compiler that joins a
  held BIC and its EOR into BCAX fails it, though every stream stays the
  same (decision 358). It requires the SVE2 form to hold 24 XAR and 12
  BCAX on SVE registers, 13 BIC of vectors, EOR3 on NEON, no RAX1, XAR
  or BCAX on NEON, no other SVE instruction and no SVE register in
  memory, so no slot of its frame grows with the vector length (decision
  359). The Semgrep rule
  `inv-69-keccak-neon-sha3-form-public` admits a call of the SHA-3 form
  in the choice of the form and in the three functions that hand it the
  streams of rho alone.
- `make lint-wide-multiply` holds `keccak_neon.c` at 13 conditional
  branches on arm64, `mlkem_neon.c` at 13 and `mldsa_neon.c` at 13, each
  on a count, a loop, a state's index, a sampler's verdict or a public
  candidate. The Makefile reads each one.

What none of this shows: a sampler at its cap, where a stream gives its
last group or block without 256 coefficients. No seed reaches it in
practice, so no test runs it. No test reads the bits above 128 of an SVE
register after the SVE2 form either: that they hold zero rests on the
architecture's rule that a write of a NEON register clears them, and on
XAR and BCAX of zero lanes writing zero. Valgrind runs no SVE2, so the
taint lane does not run that form (decision 242).

### The x86-64 kernels

`chacha20_avx2.c` computes ChaCha20 eight blocks a pass in 256-bit AVX2
vectors, and `gcm_vaes.c` runs `gcm_hw.c`'s three loops two blocks to a
256-bit register on VAES and VPCLMULQDQ (decision 90). `rsa_ifma.c` runs
RSA's public operation in digits of 52 bits on AVX-512 IFMA (decision
119), `chacha20_avx512.c` computes ChaCha20 sixteen blocks a pass in
512-bit vectors (decision 121), `rsa_avx2.c` runs RSA's public operation
in digits of 28 or 27 bits on AVX2 (decision 122), and `rsa_ifma_sign.c`
runs RSA signing's two exponentiations on `rsa_ifma.c`'s product
(decision 120). Every x86-64 host object carries the first five and the
AVX-512 IFMA Poly1305, which has a section of its own
([The AVX-512 IFMA Poly1305](#the-avx-512-ifma-poly1305)), and every one
that signs with RSA the sixth, each function turning its instructions on
through its own target attribute. Every one that carries AES also holds
the 512-bit AES-GCM kernel, which has a section of its own
([The 512-bit AES-GCM kernel](#the-512-bit-aes-gcm-kernel)). Seven
predicates read the caller's bits, and one branch per call picks a kernel
or the path under it (decision 89):

- `chacha20.c`'s `use_avx2` answers for `CH_CPU_AVX2`. `aead_seal_cpu`
  and `aead_open_cpu` hand it the session's `ch_cfg.cpu`, which a record
  direction holds and a QUIC packet call takes, through
  `chacha20_xor_cpu`. `chacha20_xor`, which takes no value, runs the
  128-bit path.
- `chacha20.c`'s `use_avx512` answers for `CH_CPU_AVX512_IFMA`, and
  `chacha20_xor_cpu` asks it before `use_avx2`, with the same value.
- `gcm_vaes.h`'s `gcm_use_vaes` answers for `CH_CPU_VAES` and
  `CH_CPU_CONSTANT_TIME_AES` together. It reads the byte each AES key
  schedule records from its session's `ch_cfg.cpu`, and `gcm.c` asks it
  only for a schedule the AES instructions run.
- `gcm_avx512.h`'s `gcm_use_avx512` answers for `CH_CPU_AVX512` beside
  those two. It reads the schedule's two bytes, and `gcm.c` asks it
  first, for the whole seal or open, only for a schedule the AES
  instructions run.
- `rsa_mont.c`'s `use_ifma` answers for `CH_CPU_AVX512_IFMA`.
  `rsa_vp1_cpu` asks it with the value `rsa_pss_verify_cpu` and
  `rsa_pkcs1_verify_cpu` hand on from a session, and takes the kernel
  only for an odd modulus whose bit length is a multiple of 64, at least
  2,048. `rsa_vp1`, which takes no value, runs `rsa_mont64.c`.
- `rsa_mont.c`'s `use_avx2` answers for `CH_CPU_AVX2`. `rsa_vp1_cpu`
  asks it for a call `use_ifma` does not take, and takes `rsa_avx2.c`
  for the same moduli.
- `rsa_sign64.c`'s `use_ifma` answers for `CH_CPU_AVX512_IFMA` and
  `CH_CPU_CONSTANT_TIME_MULTIPLY` together. `rsa_sign64_sp1` asks it with
  the value `widemul_rsa_pss_sign_cpu` hands on from a server's session,
  and under it runs the pair and the check through `rsa_vp1_cpu`, each
  followed by the wipe of the stack below and `avx512_wipe_registers`.

CBMC cannot unwind an intrinsic, so no harness compiles the kernels on
their instructions, and the [chacha20](#chacha20) and GCM proofs cover
the portable code they are held to. Two questions need tests: what a
kernel computes, and which calls run it. For `rsa_ifma.c`, `rsa_avx2.c`
and `rsa_ifma_sign.c` the first rests on a model of each kernel's
instructions, and each has a section of its own:
[The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation),
[The AVX2 public operation](#the-avx2-public-operation) and
[The AVX-512 IFMA signer](#the-avx-512-ifma-signer).

**What a kernel computes** rests on these, each in `make check` on an
x86-64 host. Each binary asks its CPU through `__builtin_cpu_supports`
and CPUID (`test/x86_kernels_cpu.h`), which only test code does, and
skips a kernel's cases on a CPU without its instructions:

- `bin/chacha20_equiv_test` runs its 73,787 cases on the AVX2 kernel
  and then on the AVX-512 kernel after the 128-bit path, from the same
  seed, with buffers at every offset past a 32-byte boundary, which
  covers every offset inside the AVX2 kernel's 32-byte rows, and every
  length that crosses the AVX-512 kernel's pass of sixteen blocks four
  times, with its row pass of four blocks alone and beside a pass.
  After the AVX2 kernel's cases it reads ymm0 to ymm15 after a call over
  512 bytes and one over 300, through `test/avx2_registers.h`'s block of
  assembly, as [SHA-512 on AVX2](#sha-512-on-avx2) describes it, and
  requires every word zero: the kernel ends with VZEROALL (decision 129).
  `test/aes-runtime-qemu.sh chacha20-avx2` runs the binary for x86-64
  under qemu-x86_64, so an arm64 machine runs it too.
- `bin/aes_equiv_test` runs its 2,258 counter-mode cases on
  `gcm_counter_blocks_vaes` after `gcm_counter_blocks_hw`: every block
  count to three passes and one, so each odd count's last block runs
  through half a register, and counters within two passes of 2^32.
- `bin/unit_host` runs once more under `ch_cfg.cpu` 0xd, which adds
  `CH_CPU_AVX2`: the unit suite with RFC 8439's vectors and every record
  it seals, on the AVX2 kernel. Under 0x10d, which adds
  `CH_CPU_AVX512_IFMA`, it runs them again on the AVX-512 kernel.
- `bin/ghash_equiv_test` runs its 3,213 AEAD cases and its stack checks
  a second time under a key whose schedule names the kernels
  (`test/ghash_equiv_vaes.h`). The stack checks look for H, its powers,
  a pass's sums and a pass's keystream below a seal and an open.
- A host object's stored powers of H (docs/decisions.md 234) are tested,
  and no harness reads the kernels that take them.
  `test/ghash_powers_soft.h` computes the stored form with bit arithmetic
  alone. `bin/ghash_equiv_test` runs each multiply and each data loop of
  `ghash_hw.c` on stored powers and a null subkey beside the computed
  path, and its stack checks once more on stored powers.
  `bin/aes_equiv_test` runs every case of `gcm_hw.c`'s and `gcm_vaes.c`'s
  passes and of `gcm_arm64.c`'s two copies a second time on stored
  powers, against the table. `bin/gcm_avx512_equiv_test` runs every case,
  the page ends and the stack and register checks a second time with the
  kernel's key on stored powers. `bin/aes_suite_test` and
  `bin/quic_suite_test` read a record direction's and a QUIC key set's
  bytes (`test/ghash_powers_tests.h`): the stored powers equal that
  reference under both key sizes, a KeyUpdate and a QUIC key update store
  the new key's, a direction keyed without the AES bit or under ChaCha20
  holds none, a seal and an open on stored powers agree with the ones
  that compute them at 49 lengths under each `ch_cfg.cpu` value that
  names a kernel the CPU has, one changed bit of a stored power changes
  the tag, and the stack below `gcm_traffic_key_store` holds no round
  key, no H and no power. `bin/webpki_loop_aes` and `bin/quic_loop_aes`
  read a connected session's bytes: each end's write powers are the other
  end's read powers, `ch_quic_key_update` stores the next key's, and a
  failure and a close leave zero bytes. Over QUIC, a 1-RTT receive set
  holds no powers, so `bin/quic_loop_aes` requires the other end's key
  there instead. The `record_suite`,
  `quic_keys_suite` and
  `quic_packet_suite` harnesses prove over contract stubs that the powers
  are stored with the schedule under the AES bit alone, that an owner
  that stores none holds zero bytes, and that the AEAD's key points at
  its owner's powers where the owner stored them and at none where it
  did not. On a CPU without VAES or AVX-512, the halves of these tests
  that need them print SKIP, and the nightly's SDE job runs the 512-bit
  one.
- `bin/quic_test_hw` runs FIPS 197's, SP 800-38D's and RFC 9001's
  vectors a second time on the kernels (`run_vectors_on_kernels`).
- The Wycheproof host binary runs three times more, under 0xf, 0x1f and
  0x11f: the ChaCha20-Poly1305 suite on the AVX2 kernel, then the AES-GCM
  suites on the VAES kernels, and the RSA-PSS and PKCS#1 v1.5 suites on
  `rsa_avx2.c` under the first two and, where the CPU has AVX-512 IFMA,
  on `rsa_ifma.c` under the third, beside the ChaCha20-Poly1305 suite on
  the AVX-512 kernel and the IFMA Poly1305.
- `bin/rsa_test_host` and `bin/rsa_pkcs1_test_host` run twice more: the
  openssl-minted vectors from RSA-2048 to RSA-4096, and every refusal,
  under 0xd on `rsa_avx2.c`, and under 0x10d on `rsa_ifma.c` where the
  CPU has AVX-512 IFMA.
- `bin/rsa_ifma_equiv_test` holds `rsa_ifma.c` on the instructions to the
  model of each instruction that `bin/rsa_ifma_model_test` runs on every
  machine
  ([The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation)),
  and `bin/rsa_avx2_equiv_test` holds `rsa_avx2.c` to the model that
  `bin/rsa_avx2_model_test` runs
  ([The AVX2 public operation](#the-avx2-public-operation)).

**Which calls run a kernel** rests on these:

- `bin/x86_kernels_test` counts the calls into each kernel under each of
  33 `ch_cfg.cpu` values: the 32 the five bits from 0x02 to 0x10 and
  0x100 make beside `CH_CPU_PROBED`, and 0, which a wiped record
  direction holds. Its rows are `chacha20_xor_cpu` and the two AEAD
  entries that take a value, a record under each of the three suites, a
  QUIC 1-RTT packet under each suite and a Handshake packet, an Initial
  packet, and a traffic key's schedule. The same rows count the AVX-512
  kernel's calls, and the two Poly1305 kernels'
  ([The AVX2 Poly1305](#the-avx2-poly1305),
  [The AVX-512 IFMA Poly1305](#the-avx-512-ifma-poly1305)). Its RSA
  rows run the two verifiers' entries that take a value and
  `rsa_vp1_cpu` over five moduli, three of which neither RSA kernel
  takes, and count the calls into each: `rsa_ifma_public` where the
  value holds `CH_CPU_AVX512_IFMA`, and else `rsa_avx2_public` where it
  holds `CH_CPU_AVX2`. One of the two moduli they take is RSA-3072, whose
  2^(104n) mod m starts at bit 32 of the top word, so a wrong start bit
  in `rsa_mont.c`'s `power_of_two_mod` changes its bytes. Its signer rows
  sign with `widemul_rsa_pss_sign_cpu` under an RSA-2048 key and count
  the calls into the pair, into `rsa_ifma_public` for the check, into the
  wipe below and into `avx512_wipe_registers`, which must run where the
  value holds `CH_CPU_AVX512_IFMA` and the multiply bit and nowhere else.
  Under each value a call must run a kernel exactly when the value names
  it, and must return the same bytes. The counting entries
  (`test/x86_kernels_count.c`, `test/rsa_ifma_count.c`,
  `test/rsa_avx2_count.c` and `test/rsa_ifma_sign_count.c`) forward to
  the 128-bit paths and to `rsa_mont64.c`, so the binary runs no kernel
  instruction and passes on every x86-64 CPU. An arm64 build of it has no
  row.
- `bin/tcp_blocking_loop_host` and `bin/webpki_auth_host` link
  `test/rsa_ifma_count.c` in place of `rsa_ifma.c`, as every binary the
  Makefile's `widemul_counted` builds does, beside
  `test/rsa_ifma_sign_count.c` and `test/aead_avx512_count.c`, which
  stand in for the signer's kernel, `avx512_wipe.c`, `chacha20_avx512.c`
  and the AVX-512 IFMA Poly1305, so each runs no AVX-512 instruction and
  passes on every x86-64 CPU. They count the RSA public
  operations each caller of the two verifiers sends to `rsa_ifma_public`
  over a handshake, with the bit and without it. A pinned client's
  CertificateVerify, through `ch_connect` and through the client's
  handlers, makes one call where the client's value holds
  `CH_CPU_AVX512_IFMA`, whatever the server's holds, and
  `ch_srv_check`'s check of the RSA identity makes one where the server's
  does (`test/tcp_blocking_loop_ifma.h`). Where the server's value holds
  the multiply bit too, `ch_srv_check`'s signature with that identity
  makes one call into the signer's pair and one more into
  `rsa_ifma_public` for its check. The aws chain's flight through
  `hsa_server_auth`, whose leaf, intermediate and anchor keys are each
  RSA-2048, makes three: the leaf's signature under the intermediate in
  `webpki.c`'s `read_issuer`, the intermediate's under the anchor in
  `anchor_verifies`, and the CertificateVerify in `handshake_auth.c`. The
  r2 chain, which holds no RSA key, makes none
  (`test/webpki_auth_ifma.h`). The blocking loop's handshakes also call
  `chacha20_avx512_xor` at least once where either end's value holds
  the bit. Without the bit every count is 0. An arm64
  object refuses the bit and makes no call, so there the rows run without
  it alone. The CA client's CertificateVerify under a pinned CA, which
  only a `ROLE=both TRUST=ca-rsa` host object compiles, has no such row,
  because no host binary builds that object.
- `test/aes-runtime-qemu.sh` runs whole handshakes on CPU models, in CI's
  mips job on every push. On `max,-aes,-pclmulqdq,-avx2` the loops with
  `CH_CPU_AVX2` on both ends must die of SIGILL, which shows the model
  traps AVX2, and so that the rows without the bit ran none of it. On
  `max,-avx2` the loops with the AES bit must pass on the 128-bit loops,
  and with `CH_CPU_VAES` added they must die of SIGILL. On `max`, where
  the qemu has a kernel's instructions, one end runs the kernel and the
  other the 128-bit path, in both orders, and a whole QUIC handshake and
  a whole TCP one must complete between them on the suite the two values
  share. A qemu without a kernel's instructions skips that kernel's mixed
  rows and says so. On `max,-avx512ifma` the webpki loop, whose server's
  `ch_srv_check` verifies an RSA-PSS signature before the handshake,
  must pass with both ends stating the probe's bit alone and die of
  SIGILL with both stating `CH_CPU_AVX512_IFMA`: QEMU implements no
  AVX-512 instruction, so no model there runs `rsa_ifma.c`, and the
  fault shows the check called it. The script also builds and runs
  `bin/x86_kernels_test`, which is the one way an arm64 development
  machine runs it; `test/docker-aes-runtime-qemu.sh x86-kernels` runs
  that binary alone, `test/docker-aes-runtime-qemu.sh
  rsa-ifma-callers` runs `bin/tcp_blocking_loop_host` and
  `bin/webpki_auth_host` alone, for x86-64, and
  `test/docker-aes-runtime-qemu.sh rsa-ifma` the webpki loop's two rows
  alone.
- `test/chacha-builds.sh` and `test/quic-builds.sh` compile the kernels
  for x86-64 with no instruction flag under the pinned clang. They
  require each kernel's 256-bit instructions there, the AVX-512 ChaCha20's
  512-bit ones and its call to `avx512_wipe_registers`, a zeroing
  instruction in `avx512_wipe.c` for each of zmm0 to zmm31 and k1 to k7,
  no 256-bit register in `chacha20.c`, `chacha20_vector.c`, `gcm.c` or
  `gcm_hw.c`, and no kernel on arm64. They also read which entries each
  source calls. `chacha20_xor_cpu`'s own body must call both kernels and
  the 128-bit path, and `chacha20_xor`'s the 128-bit path alone. `gcm.c`
  must call all six entries, the three kernels and `gcm_hw.c`'s three,
  and `gcm_hw.c` no kernel. A predicate that answers one value for every
  session leaves a call out.
- `make lint-wide-multiply` holds `chacha20_avx2.c`'s conditional
  branches at 31 on x86-64 and 0 on arm64, and `chacha20_avx512.c`'s at
  77 and 0, each a loop over a public count or a test of the byte count. `gcm_vaes.c` sits in
  `WIDEMUL_PUBLIC` beside `gcm_hw.c`.

CI's `x86-64-kernels` job runs the binaries above and the Wycheproof host
binary with `CH_REQUIRE_X86_KERNELS=1`, under which a CPU without AVX2,
VAES and VPCLMULQDQ fails them rather than skips them, after `make
x86-64-kernels-cpu` names the runner's CPU. A runner without AVX-512
IFMA still skips the runs under a value with `CH_CPU_AVX512_IFMA`, which
only `CH_REQUIRE_AVX512_IFMA=1` turns into failures. The nightly's
`rsa-ifma-sde` job sets it and runs `rsa_ifma.c`'s binaries, and
`bin/chacha20_equiv_test`, `bin/poly1305_equiv_test` and
`bin/avx512_wipe_test`, under Intel SDE, an emulator, on a CPU model that
has AVX-512 IFMA
([The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation)).

Thirty-six violations break these rules, and each is caught:

- `test/chacha-builds.sh` catches `chacha-avx2-runs-without-cpu-bit` and
  `chacha-avx2-ignores-cpu-bit`, a `use_avx2` that answers 1 or 0 for
  every value, and `chacha-avx2-without-target`, and the same three for
  `use_avx512`, `chacha-avx512-runs-without-cpu-bit`,
  `chacha-avx512-ignores-cpu-bit` and `chacha-avx512-without-target`, and
  `inv17-chacha-avx512-keeps-registers`, a kernel that returns without
  the wipe.
- `bin/rsa_ifma_model_test` catches `inv41-rsa-ifma-runs-without-cpu-bit`
  and `inv41-rsa-ifma-ignores-cpu-bit`, the same two for `rsa_mont.c`'s
  `use_ifma`, on every machine: it counts the calls `rsa_vp1_cpu` makes
  into the kernel over the lane model, under the bit and under
  `CH_CPU_PROBED` alone. `test/widemul-builds.sh` catches
  `inv41-rsa-ifma-without-target`.
- `bin/rsa_ifma_sign_model_test` catches
  `inv41-rsa-sign64-ifma-ignores-ifma-bit` and
  `inv41-rsa-sign64-ifma-ignores-multiply-bit`, a `use_ifma` in
  `rsa_sign64.c` that reads one of its two bits alone, on every machine,
  through its count of the calls into the pair. `test/widemul-builds.sh`
  catches `inv41-rsa-ifma-sign-without-target`.
- `test/quic-builds.sh` catches `inv26-vaes-runs-without-cpu-bits` and
  `inv26-vaes-ignores-cpu-bits`, the same two for `gcm_use_vaes`, and
  `inv26-vaes-without-target`.
- `bin/aes_runtime_test` catches `inv26-initial-key-drops-cpu`,
  `inv26-traffic-key-init-keeps-cpu` and
  `inv26-traffic-key-cpu-unwritten`, which break the byte a schedule
  records. That byte is written on every architecture, so the binary
  reads it on arm64 too.
- `bin/x86_kernels_test` catches the rest, which only an x86-64 binary
  compiles: `chacha-avx2-reads-vaes-bit`, `inv26-vaes-without-aes-bit`
  and `inv26-vaes-without-vaes-bit`, a predicate that reads the wrong
  bit or one bit of two, and `inv16-aead-seal-cpu-drops-avx2`,
  `inv16-aead-open-cpu-drops-avx2`, `inv26-record-seal-key-drops-cpu`,
  `inv26-record-open-key-drops-cpu`, `inv26-packet-seal-key-drops-cpu`
  and `inv26-packet-open-key-drops-cpu`, a call that hands on no value.
  Each names `test/docker-aes-runtime-qemu.sh x86-kernels` as its catch,
  so `test/violations.py` runs it in a container on an arm64 host. So do
  `inv41-rsa-sign64-ifma-skips-register-wipe` and
  `inv42-rsa-sign64-ifma-check-on-loops`, a signer that leaves out the
  wipe of the registers and a check that runs on `rsa_vp1`.
- `bin/tcp_blocking_loop_host` and `bin/webpki_auth_host` catch five
  callers that hand an RSA verifier 0 in place of the session's
  `ch_cfg.cpu`: `inv41-rsa-ifma-pinned-certificate-verify-drops-cpu`,
  `inv41-rsa-ifma-srv-check-drops-cpu`,
  `inv41-rsa-ifma-webpki-certificate-verify-drops-cpu`,
  `inv41-rsa-ifma-webpki-issuer-drops-cpu` and
  `inv41-rsa-ifma-webpki-anchor-drops-cpu`. Only an x86-64 object makes
  the call, so each names `test/docker-aes-runtime-qemu.sh
  rsa-ifma-callers` as its catch. `bin/tcp_blocking_loop_host` catches
  `inv41-rsa-ifma-srv-signs-without-cpu` the same way, a server that
  signs under 0.

A mutant of the ChaCha20 or GCM kernels' arithmetic is caught only on a
CPU with the kernel's instructions, and `test/violations.py` runs every
violation on the host that runs it, so on an arm64 host such a mutant
would pass as unguarded. None is in `test/violations/`. `rsa_ifma.c` and
`rsa_ifma_sign.c` are the exception: `bin/rsa_ifma_model_test` and
`bin/rsa_ifma_sign_model_test` run their own text over a model of each
instruction on every machine, and violations of their arithmetic, their
dispatch and their build are in `test/violations/`
([The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation)
and [The AVX-512 IFMA signer](#the-avx-512-ifma-signer)).
For the other two kernels, 27 such mutants were
run by hand once, built with gcc 13 and run under `qemu-x86_64 -cpu max`
from QEMU 8.2, with VPCLMULQDQ, which QEMU does not implement, replaced
by one PCLMULQDQ per 128-bit half. The binaries of decision 90's commit
caught 26:

- in the ChaCha20 kernel, the keystream of the upper four blocks, a
  counter lane, a rotation, the order of two rows, which the equivalence
  test and the RFC vectors each caught, the last rows of a pass and the
  last bytes;
- in the GCM kernels, a counter step, a carry into the IV, an odd block,
  the last round key, a pair of powers, a byte order, the accumulator's
  half, a sum's halves, the middle product, a seal or an open that hashes
  its plaintext, a pass left unhashed, an odd step that writes two passes,
  a counter offset in a seal or an open, and the wipe.

The one they missed reads the powers without `volatile`. Built with gcc,
it left no copy of a power on the stack, so the stack checks had nothing
to find. Built with clang 18, it left copies, and the GHASH equivalence
test's run on the kernels caught it. The reads stay volatile for the
reason `ghash_power_at` gives. Those runs used binaries that renamed the
128-bit entries to the kernels; `bin/unit_host`, `bin/ghash_equiv_test`
and `bin/quic_test_hw` run the same cases on the kernels now, and the 27
mutants have not been run against them.

None of this proves a kernel agrees with the portable code on an input no
case runs. QEMU's `max` model has AVX2 and VAES and no VPCLMULQDQ, in
8.2, 10.0 and 11.1 alike, so under qemu the AVX2 rows run and every row
on the VAES kernels skips: no handshake there runs those kernels against
the 128-bit loops. Those rows run where the CPU has the instructions,
which among the machines these checks use is the runner of CI's
`x86-64-kernels` job alone. They ran once by hand at decision 89's fifth
commit, under QEMU 10.0 and gcc 14, with each VPCLMULQDQ replaced by one
PCLMULQDQ per 128-bit half, as the 27 mutants did: the lane's handshakes
with one end on the VAES kernels and the other on the 128-bit loops, the
two equivalence tests' second pass, `bin/quic_test_hw`'s vectors and the
Wycheproof host binary under 0x1f, all with `CH_REQUIRE_X86_KERNELS=1`.
Each passed. That run holds the calls that pick the kernels and the
kernels' AES rounds, and not the 256-bit multiply itself. The
ChaCha20 kernel's timing rests on construction, as the portable loop's
does: adds, exclusive-ors, shifts and byte shuffles under constant
orders, with no table and no multiply, and so does the AVX-512 kernel's,
whose rotations are VPROLD's under constant counts. The GCM kernels' timing rests on
the caller's `CH_CPU_CONSTANT_TIME_AES` bit, which `gcm_use_vaes`
requires beside `CH_CPU_VAES` and whose statement covers the AES
instructions and the carry-less multiply at every width (decision 89).
`rsa_ifma.c`'s timing needs no statement for a verifier: its inputs are
public, and `CH_CPU_AVX512_IFMA` states presence alone (decision 119).
For a signature, `rsa_ifma_sign.c`'s timing, and `rsa_ifma.c`'s in the
signature's check, rest on the caller's
`CH_CPU_CONSTANT_TIME_MULTIPLY`, whose statement covers IFMA's 52-bit
products and which `rsa_sign64.c`'s `use_ifma` requires beside
`CH_CPU_AVX512_IFMA` (decision 120).

### The 512-bit AES-GCM kernel

`gcm_avx512_kernel.c` runs AES-GCM's whole seal and whole open for a
96-bit IV in one call each, four blocks to a 512-bit register on VAES and
VPCLMULQDQ with AVX-512F and AVX-512BW, and `gcm_avx512.c`'s two entries
call it, wipe `GCM_AVX512_BELOW_LEN` bytes of the stack below their
frames and call `avx512_wipe_registers` (decision 130). `gcm.c` calls an
entry in place of its own seal or open for a schedule on the AES
instructions whose two bytes of `ch_cfg.cpu` hold `CH_CPU_AVX512`,
`CH_CPU_VAES` and `CH_CPU_CONSTANT_TIME_AES`, and keeps the open's tag
comparison and the wipe on a mismatch.

No proof covers the kernel: CBMC cannot read an intrinsic, and no model
of its instructions exists, so no harness compiles it. The
[gcm_avx512_wipe](#gcm_avx512_wipe) harnesses prove the two entries over
stubs of it: each calls the kernel's function for its round count, then
wipes `GCM_AVX512_BELOW_LEN` bytes, then wipes the registers. What holds
the kernel are tests, and each needs a CPU with what the bit names, or
Intel SDE:

- `bin/gcm_avx512_equiv_test` holds every seal and open, at both key
  sizes, to `gcm.c` on `gcm_hw.c`'s 128-bit loops, which
  `bin/ghash_equiv_test` holds to the portable GHASH the
  [gcm](#gcm) harnesses prove: every payload length
  to 1,100 bytes under associated data of 0 to 40 bytes, the lengths
  each side of the ends of steps 1 to 3, 31 to 33, 127, 128 and 134 and
  of 16,385 bytes, 300 random lengths to 17,000 with associated data to
  299 bytes, and 69,000 bytes. Each case seals out of place and in place,
  opens out of place, in place, up to 2,048 bytes below its ciphertext,
  and in `record.c`'s layout, with the plaintext written from the start
  of the 5-byte record header that is its associated data. It requires
  the 64 bytes past each output to keep their value, and a wrong tag, a
  flipped ciphertext bit and a flipped associated-data bit refused with
  the output wiped to zero.
- In a second pass the same binary puts each text, output and
  associated data so that it ends on the last byte of a page whose next
  page has no access, for every length to 600 bytes and for 16,385 and
  16,884, so a byte read or written past any buffer faults (INV-52).
- It paints the stack below a direct call of each of the kernel's four
  functions and requires the lowest byte the call changed, and 64 bytes
  more, inside `GCM_AVX512_BELOW_LEN`. It then calls each entry and
  searches the 8,192 bytes below for these values the call computed from
  the key: each round key, H, H^k times x^-1 for k from 1 to 33,
  E(K, J0), GHASH after the associated data, after each whole step and
  with the lengths block, and the keystream E(K, counter block) of the
  first whole step's 32 blocks, of the last two whole steps' 64 and of
  the 32 blocks past them, which hold every block the call's last
  registers encrypt. It looks for each in SP 800-38D's byte order,
  reversed, and with its 8-byte halves exchanged in both, and it does
  not look for the keystream of the steps between. It requires zmm0 to
  zmm31 and k1 to k7 to read zero after the entry. The calls run 16,385
  bytes, whose 1-byte tail takes its keystream from the call's first
  register, and 16,884 bytes, whose 500-byte tail runs on eight
  registers of its own. The values are computed after the stack is
  copied, and an unoptimized or sanitized build makes no search
  (`test/stack_residue.c`).
- `bin/quic_test_hw` runs FIPS 197's, SP 800-38D's, RFC 9001's and RFC
  9369's vectors once more with every bit an x86-64 object defines, the
  kernel's among them, and the host Wycheproof binary runs its AES-GCM
  suites under `ch_cfg.cpu` 0x31f.

`bin/x86_kernels_test` counts on every x86-64 CPU, under 65 values, the
calls a record, a QUIC packet, an Initial packet and a traffic key send
to the kernel, and the call of `avx512_wipe_registers` after each,
through stand-ins in `test/x86_kernels_count.c` that compute the same
bytes on `gcm_hw.c`'s loops. `test/quic-builds.sh` compiles the files for
x86-64 with the pinned clang on every machine: the kernel must define its
four functions on 512-bit VAESENC and VPCLMULQDQ, define no other
function and make no call, with every frame under `lint-stack`'s ceiling
for the baseline target and for x86-64-v4; each entry must call the
kernel, the stack wipe and the register wipe; and no other GCM file may
hold a 512-bit register. `make lint-stack` holds the kernel's frames
under the wiped length less 512 bytes, and requires that its object
define no other function, where it compiles a host object for x86-64. A
kernel that calls no function writes no stack below its own frame, so
that ceiling bounds the depth the wipe covers. For a kernel,
`-fstack-usage` reported at most 1,152 bytes under gcc 13.3 at `-O2` and
2,112 at any level from `-Og` to `-O3` and `-Os`, and at most 952 under
clang 23; at `-O0` a frame passes the wiped length, and the search does
not run (decision 130).

Each of these binaries skips the kernel on a CPU without what the bit
names, and fails instead under `CH_REQUIRE_AVX512=1`, which CI's x86-64
kernels job leaves unset because some of its runners lack AVX-512 and
the nightly's `rsa-ifma-sde` job sets. SDE shows what the instructions
compute and nothing of their timing. The kernel's timing rests on the
caller's `CH_CPU_CONSTANT_TIME_AES` bit, as `gcm_vaes.c`'s does: no
branch and no address reads a value the key decides, and the byte
shuffles take constant orders. No test measures timing.

### SHA-512 in a host object

A host object hashes SHA-512 and SHA-384 on `sha512.c`'s first arm over
`sha512_compress_blocks.c`, plain C with no intrinsic, in every session
and for the calls that take no `ch_cfg.cpu` (decision 127). A device
object compiles the same file's second arm over `sha512_compress.c`,
which stays the reference. On arm64 a session whose value holds
`CH_CPU_CONSTANT_TIME_SHA512` runs `sha512_hw.c`
([The hash instructions](#the-hash-instructions)), and on x86-64 a
session whose value holds `CH_CPU_AVX2` runs that file over
`sha512_avx2.c` ([SHA-512 on AVX2](#sha-512-on-avx2)). The source picks its
arm on `CH_CPU_RUNTIME` alone, so the two arms never meet in one object,
and `test/sha512_portable.c` compiles the second arm under second names
for the binaries that compare them.

CBMC reads this path, which it cannot do for a file of intrinsics. The
[sha512_host and sha512_compress_blocks](#sha512_host-sha512_compress_blocks)
harnesses prove its memory accesses, and five of the compression
function's steps against FIPS 180-4's own form over every input: the
four sigma functions, Ch and Maj, the ring's next word, eight renamed
rounds, and eight rounds that each replace a ring word first. No harness
proves a value of the load of a block's words, of the sum that ends a
block or of the order of the calls. `load_word` with two shift counts
exchanged, and `end_block` with the wrong state word added to a, each
passed all three harnesses of the function. Three things rest on tests:
what the function computes from the five steps and those three; which
code a host object's calls run; and what a call leaves on the stack.

**What the path computes** rests on these:

- `bin/sha2_equiv_test`, in `make check`, runs 124,481 cases of the
  first arm against the second on every machine, whatever instructions
  its CPU has. Each hashes a message on the reference in one call, and a
  copy of it in three updates and a final, each on the first arm where
  its bit of the case's mask is set and on the reference where it is
  clear, so a context passes between the two arms at each call. It
  compares the two contexts before the final, then the digests, and the
  digest of the call that takes a whole message. The inputs are every
  length from 0 to 529 bytes cut at every offset below 258, messages of
  all 0x00 and all 0xff at every length next to a block boundary, 20,000
  random lengths up to 4,096 bytes with random cuts, alignments and
  masks, 16,385 bytes and 64 KiB, which hand the compression function
  up to 512 blocks in one call, and an update of no bytes from a NULL
  pointer with the empty message's two digests. Each case runs as
  SHA-384 or as SHA-512. The reference's compression function reads its
  own table of round constants, so a wrong word in
  `sha512_round_constants.h` fails here too.
- The same binary runs 84 more cases on each arm for the length a
  message ends with (`test/sha2_equiv_length512.h`). The length is 128
  bits, and each arm's `finalize` writes its upper word from the top
  three bits of a 64-bit byte count. That word is zero for every message
  under 2^61 bytes, so no case above and no published vector reads it. A
  case starts a context at a byte count of 2^61 - 1, 2^61 or one of five
  larger ones up to 2^64 - 4,096, absorbs 0, 1, 16, 17, 129 or 300
  bytes, and compares the digest with one the test computes on
  `sha512_compress` from a padding it writes itself, with the bit count
  a 128-bit product. From 2^61 - 1 the empty tail gives the last length
  whose upper word is zero, and one byte the first whose upper word is
  one. The cases run on the reference as well, whose `finalize` nothing
  else holds to that word, and on `sha512_hw.c` where the CPU runs it.
- `bin/sha512_test_host` and `bin/hkdf384_test_host` run under
  `ch_cfg.cpu` 0x5 and 0x1 on both architectures, neither of which names
  a SHA-512 instruction or AVX2: FIPS 180-4's SHA-384 and SHA-512 vectors, RFC
  6234's million-byte message, RFC 4231's HMAC-SHA-384 cases and a
  TLS_AES_256_GCM_SHA384 key schedule on this path.
- The Wycheproof host binary runs its HMAC-SHA-384 and HKDF-SHA-384
  suites on this path under each value it takes but arm64's 0x67 and
  x86-64's three with `CH_CPU_AVX2`, and the sanitizer lane's host
  binary runs them under AddressSanitizer and
  UndefinedBehaviorSanitizer.
- `bin/quic_loop_aes` and `bin/webpki_loop_aes` run whole handshakes
  under AES-256-GCM, whose transcript and key schedule hash with
  SHA-384: on this path at each end that states no SHA-512 bit on arm64
  and no `CH_CPU_AVX2` on x86-64. On an arm64 CPU with the SHA-512
  instructions they also run it against an end on `sha512_hw.c`, and
  `test/aes-runtime-qemu.sh` runs it against an end on the AVX2 kernel
  for x86-64.
- `make diff` keeps its SHA-384 rows on the reference, which is what the
  Lean model's oracle is compared with: the differential binary is a
  device object.

**Which code a host object's calls run** rests on these:

- `bin/hash_runtime_test` and `bin/hash_runtime_exporter_test`, in
  `make check`, count the calls into `sha512.c`'s five entries and into
  `sha512_hw.c`'s under 257 `ch_cfg.cpu` values
  ([The hash instructions](#the-hash-instructions)). They link
  `test/hash_runtime_compress_count.c` in place of both compression
  functions, which counts the calls into each, and require that
  `sha512_compress_blocks` took calls and `sha512_compress` none.
- `make lint-trust-separation` requires `sha512_compress_blocks.c` and
  no `sha512_compress.c` in each host object that holds `sha512.c`, and
  the reverse in a device object, and `make lint-zig-build` requires
  `build.zig` to package what the Makefile packages.
- `make lint-wide-multiply` holds the conditional branches of
  `sha512_compress_blocks.c` at 3 and of `sha512.c`'s first arm,
  `sha512.c@host`, at 9 under the pinned clang for arm64 and for x86-64,
  compiled hosted at `-O2` as a host object is. Each was read by the
  instruction that sets its flags, and the Makefile's comment above
  `WIDE64_SPECS` says what each reads: all test a length or a count. A
  host object compiles no `sha512_compress.c`, so that file has no
  `@host` entry in `WIDE64_HOST_COPIES`.

**What a call leaves on the stack.** `sha512_compress_blocks` keeps the
sixteen words of its message schedule in its frame and wipes nothing,
and a compiler may write a working variable to a slot of its own beside
them. So `sha512.c`'s first arm wipes
`SHA512_COMPRESS_BLOCKS_BELOW_LEN`, 512, bytes of the stack below each
call of it, in `p256_wide_wipe.c`'s form, and `sha512_of` and
`sha384_of` wipe the context they hash in.
`test/sha2_equiv_residue512_first_arm.h` holds that in three steps, each
on a copy of the 3,072 bytes of stack below the call after the test has
painted them:

- It calls `sha512_compress_blocks` by name with no wipe after it,
  requires the lowest byte the call wrote within 512 bytes of its
  caller, and requires the search to find a word of the schedule there,
  so a search that could find nothing fails.
- It makes six kinds of call under the library's own names, which
  between them run every call the arm makes to the compression
  function, and requires no 64-bit word in the copy, at any byte
  offset, that FIPS 180-4 computes from the message: a schedule word,
  either small sigma of one, a partial sum before one, a schedule word
  plus its constant, a round's two large sigmas, Ch, Maj, T1, T2 and
  a ^ b, a working variable after any round, or a state word. It
  requires the copy's lowest 64 bytes still painted, so the copy holds
  everything the calls wrote. A value computed from padding alone, such
  as the bit length a message ends with, is public and is not in the
  set.
- It makes one of those calls on the reference and prints how many of
  those words it finds, and fails nothing: the second arm and
  `sha512_compress.c` wipe nothing (INV-17).

The function wrote 184 bytes below its caller under Apple clang 21 for
arm64, 224 under gcc 13.3 and 192 under clang 18 for arm64, and 200
under gcc 13.3 and 264 under clang 18 for x86-64, the x86-64 binaries
under `qemu-x86_64`. Under all five the six calls left no word, and the
reference left 76 to 86 words after `sha384_of` of a 278-byte message.
Hosted runners gave the same under gcc 13.3 and under clang 23.1.2, the
pinned clang: 200 and 264 bytes on an EPYC 7763, an EPYC 9V45 and a
Xeon Platinum 8370C, where the reference left 86 and 84 words, and 224
and 192 bytes on a Neoverse-N2, where it left 77 (decision 127).
`make lint-stack` holds the function's frame under 384 bytes, so a
frame that grows toward the wiped length fails a compile before it
fails this search.

clang for x86-64 writes the deepest of those frames, and `build.zig`
builds the object with clang. `make check` builds the binary with the
machine's own compiler, and the qemu lane's `sha2-equiv` and
`sha512-avx2` parts build it with gcc, under which the function writes
at most 224 bytes. So the lane's `sha512-stack` part builds the binary
with clang for x86-64 and runs it under `qemu-x86_64`, where clang
18.1.3 measured the 264 bytes and the six calls left no word.
`-Wframe-larger-than` does not stand in for that run: clang addresses
slots of the function below the stack pointer, in the red zone, and
reports a frame of 152 bytes, where it reports 280 with
`-mno-red-zone`.

The checks hold the compilers they ran under and no other: gcc 13.3
and clang 18.1.3 for both architectures, Apple clang 21 for arm64, and
clang 23.1.2 on the runners. An unoptimized or sanitized binary skips
the search and says so (`test/stack_residue.c`), and the wiped length
is for an optimized object: at `-O0` gcc 13.3 and clang 18 report a
frame of 4,112 to 7,632 bytes for the function on the two
architectures, where at `-O1`, `-Os`, `-O2` and `-O3` they report 144
to 224. A register holds what the last instruction
left in it, as after every wipe written in C: under gcc 13.3 for arm64,
which reads a block's words two at a time into NEON registers, v0 and
v1 hold four message words of the last block when the function returns
(decision 127). The file reads its ring
and the caller's state through volatile pointers, which keeps the
compilers from holding a second copy of them in slots of their own; the
stack wipe clears such a slot either way, so no mutant shows what the
reads prevent.

One line of the first arm no proof and no violation holds: the early
return of `sha512_update` for an update of no bytes, which keeps a NULL
pointer out of `memcpy` (`sha512.h` states the contract). With the
return removed the `sha512_host` formula gave no verdict: it passed 8
GiB resident in 44 seconds, where the proof took 39 seconds and 2.5
GiB. What fails then is the sanitized `bin/sha2_equiv_test` of
`make san-check`, whose first-arm cases update from a NULL pointer:
built by gcc 13.3 with that target's flags it stops at "null pointer
passed as argument 2, which is declared to never be null".

Twenty-five violations break those rules, and each is caught. Eight
change a value `bin/sha2_equiv_test` compares: a round constant, the
ring index of `W[t - 7]`, a block's second word loaded twice, the
constants of a pass's two halves exchanged, b ^ c left stale for a
call's second block, the padding's second block taken one byte
early, and the upper word of the length written as zero, in the first
arm and in the reference. Three change a value the published vectors
catch:
Maj joined with OR, in `bin/sha512_test_host`; the bytes after an
update's whole blocks copied from its start, in
`bin/hkdf384_test_host`; and the length written in quarter bytes, in the
Wycheproof host binary. Four fail a proof: a sigma function's rotate
count, two roles exchanged in `eight_rounds_advancing`, a read one byte
past a block, and an update that counts one block too many. Five drop,
misplace or shorten a wipe and fail the stack search: the wipe before
the compression call, the wiped length at 64 bytes, each of the two
contexts kept, and the wiped length at 240 bytes, which every gcc build
passes and the lane's `sha512-stack` part, a clang build for x86-64,
fails. `inv50-sha512-host-falls-back-to-reference` compiles the
second arm into a host object and fails `bin/hash_runtime_test`'s count;
`inv50-device-object-holds-sha512-compress-blocks` and
`inv36-zig-host-object-keeps-sha512-compress` package the wrong file and
fail `make lint-trust-separation` and `make lint-zig-build`;
`inv19-sha512-compress-blocks-frame-past-wipe` grows the frame past the
budget; and `inv16-sha512-compress-blocks-store-branches-on-word` puts a
branch on a schedule word, which the branch count catches under both
64-bit specs.

What none of this shows: the time the path takes on a CPU. Its
operations are 64-bit adds, rotates, shifts and logic, which the two
architectures' cores run in the same time for every operand, it reads
no table at an index a word decides, and the branch count holds its
branches to lengths and counts. Nothing here measures it.

### SHA-512 on AVX2

No x86-64 CPU this tree targets has SHA-512 instructions. An x86-64
host object with `SUITE=aesgcm` holds `sha512_avx2.c`, whose one
function, `sha512_avx2_compress_blocks`, is FIPS 180-4 §6.4.2 over whole
blocks with the message schedule in 256-bit registers, four words a
step, and the rounds in general registers, a quarter of a step after
each round (decision 128). `sha512_hw.c`
is there `sha512.c`'s first arm compiled once more, under the `_hw`
names and over that function, and `sha512.h`'s entries call it for a
session whose `ch_cfg.cpu` holds `CH_CPU_AVX2`. Every other session and
every call that takes no value run
[the plain C](#sha-512-in-a-host-object), and so does a `TRUST=webpki`
object without the suite, which holds neither file.

CBMC cannot unwind an intrinsic, so no harness compiles `sha512_avx2.c`.
The [sha512_host](#sha512_host-sha512_compress_blocks) harness proves
the text `sha512_hw.c` compiles, under its own names and over
`sha512_compress_blocks.c`. Everything the kernel computes, leaves and
is called for rests on tests.

**What the kernel computes** rests on these. Each binary asks its CPU
(`test/x86_kernels_cpu.h`), and skips on one without AVX2, or fails
under `CH_REQUIRE_X86_KERNELS=1`:

- `bin/sha2_equiv_test`, in `make check`, runs 148,484 cases of
  `sha512_hw.c` against `sha512.c`'s second arm: the lengths, cuts,
  extremes, random cases and large messages of
  [SHA-512 in a host object](#sha-512-in-a-host-object), with a context
  passed between the two paths at each call, and 2,000 random inputs to
  each call of `hkdf_hw.c` and `keysched_hw.c` at SHA-384's hash length
  against the files under their own names.
- `bin/sha512_test_host` and `bin/hkdf384_test_host` run once more
  under 0xd, which names `CH_CPU_AVX2`: FIPS 180-4's SHA-384 and SHA-512
  vectors, RFC 6234's million-byte message, RFC 4231's HMAC-SHA-384
  cases and a TLS_AES_256_GCM_SHA384 key schedule on the kernel.
- The Wycheproof host binary runs its HMAC-SHA-384 and HKDF-SHA-384
  suites on the kernel under 0xf, 0x1f and 0x11f.
- `test/aes-runtime-qemu.sh` runs `bin/quic_loop_aes` and
  `bin/webpki_loop_aes` for x86-64 on qemu's `max` model: whole
  handshakes under AES-256-GCM with one end stating 0xf, which holds
  `CH_CPU_AVX2`, and the other 0x7, which does not, in both orders. The
  kernel and the plain C must compute one transcript hash and one set
  of keys. No run of `make check` on an x86-64 machine holds such a
  row: the loops' own rows there vary the SHA-256 bit alone.

**Which calls run the kernel** rests on these:

- `bin/hash_runtime_test` and `bin/hash_runtime_exporter_test` count
  the calls into `sha512.c`'s five entries and into `sha512_hw.c`'s
  under 257 `ch_cfg.cpu` values, on stand-ins that run no instruction of
  the kernel ([The hash instructions](#the-hash-instructions)). On
  x86-64 a row's SHA-512 calls must all run `sha512_hw.c` where the
  value holds `CH_CPU_AVX2` and `sha512.c` where it does not.
- `bin/x86_kernels_test` links `sha512_hw.c` itself and counts the
  compression calls under it, on a stand-in for the kernel that runs
  each on `sha512_compress_blocks`, so it runs on every x86-64 CPU. A
  row is `sha384_of_cpu`, `sha512_of_cpu`, the streamed calls,
  `hmac_cpu` and HKDF at each hash length, or a record direction keyed
  under each suite. Under each of 65 values every compression call the
  row makes under `CH_CPU_PROBED` alone must run the kernel where the
  value holds `CH_CPU_AVX2` and none anywhere else, a row at SHA-256's
  hash length must make none, and the calls that take no value must
  run none (`test/x86_kernels_sha512.h`).
- `test/hash-builds.sh` compiles both files for x86-64 with the pinned
  clang. It requires `sha512_hw.c` to define the five `_hw` calls, to
  call `sha512_avx2_compress_blocks` and not `sha512_compress_blocks`,
  and to hold no instruction on a 256-bit register; and
  `sha512_avx2.c` to hold such instructions and no BMI1 or BMI2
  instruction, which `CH_CPU_AVX2` does not state.
- `make lint-trust-separation` requires both files in each host object
  with the suite and neither in any other object, and
  `make lint-zig-build` requires `build.zig` to package what the
  Makefile packages.
- `make lint-wide-multiply` holds the kernel's conditional branches at 3
  and `sha512_hw.c`'s at 13 under the pinned clang for x86-64, compiled
  hosted at `-O2`. Each was read by the instruction that sets its flags:
  all test a length or a count. `sha512_hw.c` holds four more than
  `sha512.c`'s first arm, two each in `sha512_of_hw` and `sha384_of_hw`:
  the copy calls `sha512.c`'s two init functions, so clang keeps the
  tests of the count of buffered bytes that it drops in `sha512_of` and
  `sha384_of`.

**The order of its instructions** is the one thing here that a compiler
decides and no digest shows. The source runs a quarter of a schedule
step after each round, and the kernel took 1 to 8 percent longer over
16 KiB under gcc with each step whole after four rounds (decision 128).
`make lint-schedule-order` holds the order (INV-51).
`tools/schedule-order.py` reads the function's assembly, finds the
innermost loop that holds a vector shift, which is the loop of sixteen
rounds and four steps, and requires at least 100 vector instructions in
it and at most 40 instructions on general registers between two of
them. A round is 30 instructions under gcc 13.3 and 29 to 31 under
clang 18.1.3 and 23.1.3. The run after the loop's last vector
instruction and the run before its first are one run, from one pass to
the next, and the lint counts it as it counts the others: clang 23 wrote
all 145 vector instructions after the loop's last round for a source
that adds a round's terms in another order, and every run inside the
loop was short (decision 230). The lint reads three things:

- The pinned clang's code for x86-64 at `-O2`, on every machine: 145
  vector instructions in 24 runs, and at most 36 on general registers
  between two, 31 inside a pass and 36 from one pass to the next. Before
  the change clang's code left 106.
- The commands of the two rules that compile the file, as make prints
  them for a gcc build of a host object for x86-64 and for another
  build, on every machine: `make print-sha512-avx2-commands` with
  `GCC_X86_64_TARGET` set and empty. The first must carry
  `-fno-schedule-insns2` in the test binaries' rule and in the packaged
  object's and not in the command that compiles `sha512.c`, and the
  second in none.
- Where `$(CC)` is gcc for x86-64, the assembly those two commands
  write with `-S` in place of `-c` (`make lint-schedule-order-gcc`).
  Under gcc 13.3 each wrote 144 vector instructions in 16 runs with 30
  on general registers between each two inside a pass, and 36 from one
  pass to the next. Without the flag gcc 13.3
  wrote them in 92 runs and left 99 in a row with none.

The qemu lane's `sha512-avx2` part runs `make lint-schedule-order-gcc`
under its gcc for x86-64, so every machine with docker reads gcc's
order, and CI's check job reads it on every push. Every list of a test
binary in the Makefile names the object the test binaries' rule builds
and never the source (`hash_hw_of`), so the stack search, the read of
the registers and `make lint-stack` run the code the lint read: each is
built from one of the two rules, or in `lint-stack-run` from a compile
of the file alone under the same flag, which `bench/stack.py` adds to
its own compile of the file too. The lint reads no time, and no check
here does.

**What a call leaves.** The kernel wipes nothing. It leaves the last
sixteen schedule words of the last block, each plus its round constant,
in `sums`, an array in its frame, and its vector registers hold
schedule words when the last block ends. So `sha512_hw.c` wipes
`SHA512_AVX2_BELOW_LEN`, 512, bytes of the stack below each call of it,
as `sha512.c` does for the plain C, and the kernel ends with VZEROALL,
which writes zero to ymm0 to ymm15. `test/sha2_equiv_residue512_avx2.h`
holds that in four steps:

- One block of assembly, in `test/avx2_registers.h`, sets every bit of
  ymm0 to ymm15, calls the kernel and stores the sixteen registers, so
  no instruction a compiler picks runs between the three, and every
  stored word must be zero.
  The same block with the call left out runs first, and its stores
  must hold every bit set. `make san-check`'s binary makes that first
  read alone: under AddressSanitizer the kernel's return runs the
  sanitizer's code after VZEROALL, and under gcc 13.3 ymm0 then holds
  0xf5 in every byte, the sanitizer's marker of a returned frame.
- It calls the kernel by name with no wipe after it and requires the
  lowest byte the call wrote, and 16 bytes more, within 512 bytes of
  its caller: the function aligns its frame to 32 bytes, so the depth
  differs by 16 between callers. The search must find a word of the
  schedule there.
- It calls the kernel with the stack pointer at a multiple of 32 bytes
  and then 16 bytes past one, finds the sixteen sums in the stack the
  call leaves, and requires each four at a multiple of 32 bytes
  (INV-49).
- It makes the six kinds of call under the `_hw` names and requires no
  64-bit word that FIPS 180-4 computes from the message in the bytes
  they wrote, of the set
  [SHA-512 in a host object](#sha-512-in-a-host-object) lists.

With whole steps the kernel wrote 208 or 224 bytes below its caller
under gcc 13.3 and 248 or 264 under clang 23.1.2 on hosted runners, by
the runner's stack address, and 224 and 248 under gcc 13.3 and clang
18.1.3 on `qemu-x86_64`. Under all three the six calls left no word,
the sums lay at a multiple of 32 bytes and the registers read zero: on
EPYC 7763, EPYC 9V74, Xeon 6973P-C and Xeon Platinum 8573C runners in
run 38165815673, 32 runs of the binary, on EPYC 7763, EPYC 9V74 and
EPYC 9V45 runners in run 38168270311, 32 more, and on those three
models, a Xeon Platinum 8370C and a Xeon Platinum 8573C in run
38169325916, 48 more. With quarter steps it writes 208 or 224 bytes
under gcc 13.3 and 256 or 272 under clang 23.1.2 on the runners, and
224 and 256 under gcc 13.3 and clang 18.1.3 on `qemu-x86_64`, and the
same three things held in the 32 runs of the binary in each of runs
38182747184, 38184809651 and 38185545665, on EPYC 7763, EPYC 9V74,
EPYC 9V45 and Xeon Platinum 8573C runners, and in the 48 of run
38187801680, on those four models, a Xeon Platinum 8370C and a Xeon
6973P-C.

`make lint-stack` holds the kernel's frame under 384 bytes for an
object that packages it, one with `SUITE=aesgcm`. `make check` runs
that lint for the `TRUST=webpki` object with the suite
(`check-stack-suite`), which compiles the kernel where the compiler
targets x86-64: in CI's check job and in `test/docker-check.sh`'s
image. The qemu lane's `sha512-stack` part runs the same lint under
gcc for x86-64, so every machine with docker reads the ceiling. gcc
13.3 reports a frame of 192 bytes for the kernel and clang 18.1.3 one
of 248.

Every run of the four steps above in the lane's `sha512-avx2` part is a
gcc build, and clang's frame is the deeper. So the `sha512-stack` part
also builds `bin/sha2_equiv_test` with clang for x86-64 and runs it
under `qemu-x86_64`: under clang 18.1.3 the kernel wrote 272 bytes, the
six calls left no word, the sums lay at a multiple of 32 bytes and the
registers read zero. An unoptimized or sanitized binary skips the three
searches and still reads the registers, and the wiped length is for an
optimized object: at `-O0` gcc 13.3 reports a frame of 16,672 bytes for
the kernel and clang 18 one of 27,960, where at `-O1`, `-Os`, `-O2` and
`-O3` they report 192 to 248. The kernel clears no general register:
the ones the ABI lets a call change hold words of the state when it
returns (decision 128).

Seventeen violations break those rules, and each is caught. Two change a
value `bin/sha2_equiv_test` compares: the upper pair of a schedule step
computed from the two words before the step, and sigma0's shift count.
Three fail its checks of what a call leaves: the wipe after the kernel
dropped, the wiped length below the frame, and VZEROUPPER in VZEROALL's
place. `inv49-sha512-avx2-sums-alignment-dropped` removes the declared
alignment of `sums` and fails its check of where they lie. Those six
show on x86-64 alone, so the qemu lane's `sha512-avx2` part is their
catch, which builds the binary with gcc for x86-64 and runs it under
`qemu-x86_64`. Two more name the lane's `sha512-stack` part.
`inv17-sha512-avx2-below-len-under-clang-frame` wipes 240 bytes, which
covers gcc's frame with the 16 bytes more and not clang's, and the
binary clang builds fails. `inv19-sha512-avx2-frame-past-wipe` puts an
array of eighty words in the kernel's frame, which then passes the
wiped length, and the part's run of `make lint-stack-run` fails at the
file's budget. `inv16-sha512-avx2-entry-reads-sha512-bit` reads arm64's
bit on x86-64 and fails `bin/x86_kernels_test`'s count in the lane's
`x86-kernels` part. `inv50-sha512-avx2-copy-compresses-on-plain-c` and
`inv16-sha512-avx2-runs-bmi2` fail `test/hash-builds.sh` on every
machine, and `inv50-suite-host-object-lacks-sha512-avx2` and
`inv36-zig-suite-host-object-lacks-sha512-avx2` leave the kernel out of
the object and fail `make lint-trust-separation` and
`make lint-zig-build`. Four are about the order.
`inv51-sha512-avx2-step-after-four-rounds` writes one step whole after
its four rounds, and the lint's reading of clang's code fails on every
machine. `inv51-sha512-avx2-gcc-flag-dropped` empties the flag and
`inv51-sha512-avx2-flag-to-every-source` gives it to every source of
the packaged object, and the lint's reading of the commands fails for
each. `inv51-sha512-avx2-gcc-rules-take-no-flag` keeps the flag and
leaves it out of both rules, and the lane's `sha512-avx2` part fails on
gcc's 99 instructions.

What none of this shows: the time the kernel takes on a CPU. Its
instructions are adds, rotates, shifts, bitwise logic and byte shuffles
by constant masks on general and 256-bit registers, it reads the round
constants at indices the round number fixes, and the branch count holds
its branches to the block count and two loop counts. `CH_CPU_AVX2`
states that the CPU has AVX2 and no timing, and nothing here measures
one. The registers a call of `sha512_hw.c` leaves are the kernel's
alone to clear: the copies and the wipe that follow it run the C
library's `memcpy` and `memset`, which use vector registers of their
own.

Nor does the lane's gcc build show that the kernel reads no byte past
its last block. gcc 13.3 compiles each load of four words to a 16-byte
VMOVDQU and a VINSERTI128 whose second operand is 16 bytes of memory.
`qemu-x86_64` 8.2.2, the lane's, reads past those 16 bytes: given the
last 16 mapped bytes before an unmapped page, that VINSERTI128 takes
SIGSEGV there, where a 16-byte VMOVDQU of the same bytes does not and a
CPU reads 16. A call of the kernel on one block that ends where a
mapping ends takes that signal in the gcc build and passes in clang
18's, which loads a block in four 32-byte VMOVDQU. So no test under
that qemu can place a block at the end of a mapping in a gcc build, and
`bin/sha2_equiv_test` does not: each of its messages ends where its
heap buffer ends, which stops the sanitized binary of `make san-check`
at a read past one, on a CPU with AVX2.

### The hash instructions

`sha256_hw.c` computes SHA-256 on the CPU's SHA-256 instructions:
FEAT_SHA256 on arm64, and the SHA extensions with SSSE3 and SSE4.1 on
x86-64. `sha512_hw.c`'s arm64 arm computes SHA-384 and SHA-512 on
arm64's SHA-512 instructions, FEAT_SHA512 (decision 93). No x86-64 CPU
this tree targets has such instructions, and the file's x86-64 arm runs
`sha512_avx2.c`'s kernel ([SHA-512 on AVX2](#sha-512-on-avx2)).
Every host object carries the first beside `sha256.c`, and a host object
with `SUITE=aesgcm` the second beside `sha512.c`. Each function turns
its instructions on through its file's own target attribute. A host
object also carries `hkdf.c` and `keysched.c` a second time, as
`hkdf_hw.c` and `keysched_hw.c`: the same source text under the names
`hash_hw.h` gives, with its SHA-256 calls on `sha256_hw.c` and its
SHA-384 calls on `sha512_hw.c`. Three predicates read the
caller's bits, and one branch per call picks a path:

- `sha256.h`'s `sha256_on_instructions` answers for
  `CH_CPU_CONSTANT_TIME_SHA256`. The three entries that end `sha256.h`
  ask it.
- `sha512.h`'s `sha512_on_instructions` answers for
  `CH_CPU_CONSTANT_TIME_SHA512` on arm64, and for `CH_CPU_AVX2` on
  x86-64, where the path it picks runs no hash instruction. The five
  entries that end `sha512.h` ask it. `transcript.h`'s two entries call
  both headers', so each hash of a transcript follows its own bit.
- `hkdf.h`'s `hash_on_instructions` answers for a call that names its
  hash by `hash_len`: the SHA-256 bit where the hash is SHA-256, and
  what `sha512_on_instructions` answers where it is SHA-384. The entries that end `hkdf.h` and
  `keysched.h` ask it.

A call that takes no value runs no hash instruction. Its SHA-256 runs
`sha256.c`, and its SHA-384 `sha512.c`, which in a host object is the
first arm of [SHA-512 in a host object](#sha-512-in-a-host-object). The
DRBG, `rsa_pss_verify` and `p256_sign` make such
calls, and each starts and ends its context on that path. `p256_sign_cpu`, and `p256_sign_hedged_cpu`, which a server signs a
CertificateVerify through, take the session's value and hand it to
`sha256.h`'s entries for each SHA-256 of the nonce's HMACs (decisions
102, 147 and 153). A
server's `srv_hash_signed_content` takes the value as well, for the
SHA-256 of the CertificateVerify signed content (decision 145). So does
`srv_parse_client_hello`, for the SHA-256 of a ClientHello's frozen
bytes (decision 149). So do `srv_cookie_mint` and `srv_cookie_open`,
for the HMAC of a HelloRetryRequest cookie (decision 334). So do
`rsa_pss_verify_cpu` and the two RSA-PSS signers, for MGF1's hashes and
for H' or H (decision 334). So do `webpki_verify_signed` and `x509.c`'s
copies, for the hash of a certificate's signed bytes (decision 334). So
do `hsa_hash_signed_content` and `hsa_hash_client_signed_content`, for
the digest of a CertificateVerify's content in either direction
(decision 334). So do `webpki_spki_pinned`, `webpki_verify_client_chain`
and `x509_client_read_leaf`, for the SHA-256 of a key that a pin
compares (decision 334). So does `hspost_trust_hash`, for the SHA-256 of
a raw or ca ticket's trust in a host object of both roles (decision 334).

CBMC cannot unwind an intrinsic, so no harness compiles `sha256_hw.c` or
`sha512_hw.c`, and the [sha256](#sha256), [sha512](#sha512),
[hkdf](#hkdf), [hkdf384](#hkdf384) and [keysched](#keysched-keysched384)
proofs cover the portable code they are held to. `hkdf_hw.c` and
`keysched_hw.c` are the text those harnesses prove, under other names.
The twelve harnesses that compile the host object's define read the
entries, and the three whose code calls a copy, `aes_runtime`,
`record_suite` and `quic_keys_suite`, define it as the stub of the call
it copies. Two questions need tests: what the instructions compute, and
which calls run them.

**What the instructions compute** rests on these. Each binary asks its
CPU (`test/hash_instructions_cpu.h`), which only test code does, and
skips what the CPU has no instructions for, or fails under
`CH_REQUIRE_HASH_INSTRUCTIONS=1`:

- `bin/sha2_equiv_test`, in `make check`, runs 75,467 SHA-256 cases, and
  on arm64 148,479 more for SHA-384 and SHA-512, whose reference is
  `sha512.c`'s second arm, a device object's. Each hashes a message
  on the portable code in one call, and a copy of it in three updates
  and a final, each on the path one bit of the case's mask names, so a
  context passes between the two paths at each call. It compares the two
  contexts before the final, then the digests, and the digest of the
  call that takes a whole message. The SHA-256 inputs are every length
  from 0 to 273 bytes cut at every offset below 130, messages of all
  0x00 and all 0xff at every length next to a block boundary, 20,000
  random lengths, cuts, alignments and masks, 16,385 bytes and 64 KiB,
  an update of no bytes from a NULL pointer, and 2,000 random inputs to
  each call of the two copies against the file under its own names. The
  SHA-512 inputs are the same shapes at its 128-byte block, every length
  to 529 bytes cut below 258, with each case run as SHA-384 or as
  SHA-512, and the copies at SHA-384's hash length. On arm64 84 more
  cases start a context at a byte count of 2^61 - 1 or more on
  `sha512_hw.c`, for the upper word of the length that file's own
  `finalize` writes, which no message a test hashes reads
  ([SHA-512 in a host object](#sha-512-in-a-host-object)).
  `sha512-hw-length-high-word-zero` writes zero there, and the qemu
  lane's `sha2-equiv` part catches it under `qemu-aarch64`.
- The same binary copies the stack below five kinds of SHA-256 call and
  six kinds of SHA-512 call, which between them run every call each file
  makes to its compression function. In each copy it requires no four
  32-bit words in a row, or two 64-bit ones, that the call computed from
  its input: a schedule word, a partial sum before one, a schedule word
  plus its constant, a working variable after any round, a round's T1,
  or a state word (`test/sha2_equiv_residue.h`,
  `test/sha2_equiv_residue512.h`).
- `bin/unit_host` runs once more under `ch_cfg.cpu` 0x25, which adds the
  SHA-256 bit: FIPS 180-4's vectors, RFC 4231's and RFC 5869's on the
  instructions, and every record direction the suite keys.
- On arm64 `bin/sha512_test_host` and `bin/hkdf384_test_host` run once
  more under 0x65, which adds the SHA-512 bit: FIPS 180-4's SHA-384 and
  SHA-512 vectors, RFC 6234's million-byte message, RFC 4231's
  HMAC-SHA-384 cases and a TLS_AES_256_GCM_SHA384 key schedule on the
  instructions.
- The Wycheproof host binary runs once more under 0x27, its HMAC-SHA-256
  and HKDF-SHA-256 suites on the instructions, and on arm64 under 0x67,
  its HMAC-SHA-384 and HKDF-SHA-384 suites too.
- `bin/quic_test_hw` runs RFC 9001's and RFC 9369's Appendix A once more
  with the SHA-256 bit, whose keys HKDF then derives on the instructions.
- `bin/quic_loop_aes` and `bin/webpki_loop_aes` run whole handshakes
  with one end's hashes on the instructions and the other's on the
  portable code, in both orders, under ChaCha20 and under AES-256-GCM,
  whose key schedule runs SHA-384. The four host loop binaries run one
  with every bit the architecture defines.

**Which calls run the instructions** rests on these:

- `bin/hash_runtime_test` and `bin/hash_runtime_exporter_test`, in
  `make check`, count the calls into each path of each hash under 257
  `ch_cfg.cpu` values: the 256 the eight bits beside `CH_CPU_PROBED`
  make, and 0. One of the eight, `CH_CPU_AVX512_IFMA`, picks no hash.
  The counting entries (`test/hash_runtime_count.c`) run every path on
  `sha256.c`'s or `sha512.c`'s code, and the row that seals an Initial
  packet clears the value's AES, AVX2 and VAES bits, so its AES-GCM runs
  on the table. So the binaries run no instruction a bit names and give
  one verdict on every CPU of their architecture. A row is one call
  that takes a session's value: `sha256.h`'s three entries and
  `sha512.h`'s five, `hkdf.h`'s five and `keysched.h`'s eight at each
  hash length, `p256_sign_cpu`, whose RFC 6979 nonce runs sixteen
  HMAC-SHA-256 calls, the transcript, a record direction's keying and
  KeyUpdate under each suite, a QUIC level's keys, their update and an
  Initial packet. `bin/hash_runtime_test` is a `TRUST=webpki` object, so
  it also has rows for `webpki_ticket.h`'s configuration hash, binding
  and check of a presented ticket (docs/decisions.md 132). Under each
  value a row must make every SHA-256 call it makes under
  `CH_CPU_PROBED` alone on the instructions where the value holds the
  SHA-256 bit and on `sha256.c` where it does not, the same for its
  SHA-512 calls and the SHA-512 bit, and write the same bytes. An x86-64 binary requires every SHA-512 call on `sha512_hw.c`
  where the value holds `CH_CPU_AVX2` and on `sha512.c` where it does
  not.
- `bin/hash_runtime_handshake_test`, in `make check`, links the same
  stand-ins into the `ROLE=both` `TRUST=webpki` `SUITE=aesgcm` host
  object and runs whole handshakes between this tree's client and
  server: a full one and its resumption, a HelloRetryRequest, a client
  certificate, and pins alone. Each runs under the eight values that
  the AES bit, the SHA-256 bit and the SHA-512 path's bit make, at both
  ends. Every SHA-256 call must run on the path the SHA-256 bit names,
  and no SHA-512 call on the other path from the one its bit names. So
  a caller that hands a session's hash another value fails, which no
  row of the two binaries above shows (decision 334). An x86-64 CPU
  without AVX2 skips the values that hold it. The SHA-3 path's bits make
  eight values more, and every SHA-3 call of ML-KEM's hybrid must run on
  the path that they name (decision 339).
- `test/hash-builds.sh`, in `make check`, compiles the hash sources for
  x86-64 and arm64 with no instruction flag under the pinned clang. It
  requires SHA-256 instructions in `sha256_hw.c`, SHA-512 instructions
  in arm64's `sha512_hw.c`, and neither in any other hash source; none
  of FEAT_SHA3's four instructions in `sha512_hw.c`, whose target
  attribute turns them on beside FEAT_SHA512's; each file's entries
  defined, x86-64's `sha512_hw.c` among them; each copy's calls on the
  `_hw` names and the files' own on the portable ones;
  and no `_hw` symbol in a device object's sources.
- `test/aes-runtime-disasm.sh` disassembles three packaged host objects
  built with the host's compiler and requires every SHA-256 instruction
  in `sha256_hw.o`, every SHA-512 instruction in `sha512_hw.o`, and none
  of FEAT_SHA3's four in `sha512_hw.o`.
- `test/aes-runtime-qemu.sh` runs whole handshakes on CPU models, in
  CI's mips job on every push. On x86-64's `max,-sha-ni` the loops whose
  ends leave the SHA-256 bit clear must pass, and with the bit on both
  ends they must die of SIGILL, which shows the model traps the
  instructions, and so that the rows without the bit ran none.
  `bin/aes_runtime_test`, whose rows derive Initial keys and state no
  hash bit, must pass there too. On an x86-64 model without AES-NI,
  PCLMULQDQ, AVX2 and the SHA extensions the two counting binaries must
  pass. On arm64's `cortex-a72`, which has FEAT_SHA256 and no
  FEAT_SHA512, the same holds for the SHA-512 bit, and the two counting
  binaries run there as an arm64 object. On each `max` it runs
  `bin/sha2_equiv_test` and the handshakes with one end on the
  instructions, with `CH_REQUIRE_HASH_INSTRUCTIONS=1`.

The counting tests hold the entries and the calls their rows make. They
do not hold every call site of a session: a site that hands an entry
another value than its session's computes the same bytes. The qemu rows
hold the sites a whole handshake runs, and
`inv16-transcript-hashed-under-every-bit` is the mutant of one. The
ticket's sites have a count of their own (docs/decisions.md 132). In
four session binaries, `test/webpki_ticket_count.c` records the value of
each configuration hash and of each binding.

The stack checks ran clean under Apple clang 21 on arm64, and in a
container under gcc 13.3 and clang 18 for arm64 and for x86-64, the
x86-64 binaries under `qemu-x86_64`. Apple clang 21's x86-64 code was
read and not run, because Rosetta has no SHA extensions: every vector
store of `compress_blocks` lands inside the `block_state` it wipes. The
checks hold the compilers they ran under and no other. A binary built
without optimization keeps every temporary in a stack slot, and one
under AddressSanitizer has frames of the sanitizer's own layout, so
either skips the search and says so (`test/stack_residue.c`): the
sanitizer lane runs the cases and not the search. `sha512_hw.c` reads
the state a block began with through a volatile pointer, as
`sha256_hw.c` does. On arm64 neither compiler put that state in a stack
slot of its own without the read, so no mutant shows what the read
prevents there.

No QEMU arm64 model turns FEAT_SHA256 off, so on arm64 the claim that a
session without the SHA-256 bit runs no SHA-256 instruction rests on the
counts, on `test/hash-builds.sh` and on the disassembly. The timing of
either hash's instructions rests on the caller's bit alone: nothing here
measures it.

Keccak has the same arrangement in an arm64 object that clang compiled
(decision 99). `sha3_hw.c` computes SHA-3 and SHAKE with Keccak-f[1600]
on FEAT_SHA3's four instructions, under the names `keccak_hw.h` gives. A
session whose `ch_cfg.cpu` holds `CH_CPU_CONSTANT_TIME_SHA3` runs it,
through the entries that end `sha3.h`. ML-KEM hands the session's value
to those entries at each SHA-3 and SHAKE call (decision 339). Under any
other compiler the file holds nothing and every session runs `sha3.c`.

An x86-64 host object holds a copy of its own in `sha3_hw.c`: `sha3.c`
compiled once more under `target("bmi,bmi2")`, which runs `sha3_andn.h`'s
form of the permutation, for a session whose `ch_cfg.cpu` holds
`CH_CPU_BMI1` and `CH_CPU_BMI2_ADX` (decision 217). Its round is C, so
`sha3_round` proves it, and what the compiler wrote for it under the
target attribute is held by `bin/sha3_hw_equiv_test` in the qemu lane's
`sha3-bmi` part, by `test/hash-builds.sh`, which requires ANDN and RORX
and no NOT in the copy, and by ML-DSA-87's vectors under the two bits.
ML-KEM's hashes run there under the two bits too (decision 339).

What holds them:

- `bin/sha3_hw_equiv_test` compares `sha3_hw.c` with `sha3.c` over
  SHA3-256 and SHA3-512 of every length from 0 to 700 bytes and of two
  long messages, and over 400 SHAKE128 and SHAKE256 streams absorbed and
  squeezed in random pieces, once with every call on the instructions
  and once with each call on a path picked at random. At 17 lengths
  around a block's end it compares the instructions with FIPS 202 as
  `proof/sha3_reference.h` writes it.
- The same binary copies the stack below ten kinds of call, which
  between them run every way the file runs its permutation, and requires
  no 64-bit word there that the call computed: a lane of a state, a
  column's parity, a value theta adds, or a lane after theta, rho or chi
  of any round, or the complement of one (`test/sha3_residue.h`).
- `bin/mlkem_hw_equiv_test` and its rank-4 twin compare, over 100
  random seeds, the keys, ciphertexts and secrets that ML-KEM's calls
  write under each value with those under 0, and change one bit of every
  third ciphertext. They link `test/sha3_route_count.c` and
  `test/sha3_hw_route_count.c` and require each SHA-3 call on the path
  that the value names. They search the stack below the three calls for
  the noise streams (`test/mlkem_noise_residue.h`). The qemu lane's
  `sha3-bmi` part runs them for x86-64 (decision 339).
- The two loops, built with clang for arm64 and run under
  `qemu-aarch64`, complete each handshake, ML-KEM included, with one end
  on the instructions and the other on `sha3.c`, in both orders, on the
  `max` model. On cortex-a72, which has no FEAT_SHA3, a session without
  the bit completes and one with it dies of SIGILL
  (`test/aes-runtime-qemu.sh`).
- The host loops in `make check` give one end the SHA-3 bit beside the
  SHA-256 and SHA-512 bits where the object holds the path and the CPU
  has FEAT_SHA3 (`test/test_cpu.h`).
- `test/hash-builds.sh` requires FEAT_SHA3's instructions in
  `sha3_hw.c` alone, for arm64 under the pinned clang, and no body in it
  for a device object. In a host object for either architecture it
  requires `mlkem.c`, `mlkem_sample.c` and, on x86-64, `mlkem_avx2.c` to
  call each SHA-3 entry and its `_hw` name, and `mlkem_poly.c` to call
  none.
- `bin/hash_runtime_test` counts each SHA-3 and SHAKE call of its rows
  on each path under every value, ML-KEM-768's three calls among them
  (`test/hash_runtime_mlkem.h`). `bin/x86_kernels_test` does the same for
  x86-64, and requires ML-KEM's session calls to send calls to the copy
  exactly where the value holds both bits. `bin/hash_runtime_handshake_test`
  requires each SHA-3 call of whole handshakes on the path that the value
  names (decision 339).
- CI builds the two binaries with the pinned clang in the arm64 job,
  whose own compiler is gcc (`make keccak-instructions-check`), and runs
  them natively. On a Mac, `make suite-check` does so with Apple clang.

Four violations each break one of those rules, and each is caught:
`inv17-sha3-digest-state-kept` and `inv17-sha3-hw-lane-in-stack-slot`
by the stack check, `inv16-sha3-hw-absorb-not-renamed` by
`test/hash-builds.sh`, and `inv16-sha3-instructions-without-bit` by the
qemu lane's `arm64-loops` part on cortex-a72. For x86-64, `inv16-sha3-bmi-copy-without-bmi1`
and `inv16-sha3-bmi-copy-without-bmi2-adx` are caught by the qemu lane's
`sha3-bmi` part, and `inv45-keccak-bmi-copy-runs-the-inverted-lanes` by
`test/hash-builds.sh`. The `inv16-mlkem-*` violations hand one of
ML-KEM's SHA-3 calls 0, or a caller hands an ML-KEM call 0, and
`bin/hash_runtime_test`, `bin/hash_runtime_handshake_test` or the
`sha3-bmi` part catches each (decision 339).

None of this proves the two paths agree on an input no case runs. The
stack check reads the stack one compiler left on one call, and cannot
see a register. For arm64 it ran under Apple clang 21, clang 18 and
clang 23, and for x86-64 under gcc 13.3 and clang 18 on Linux, and
nothing holds the claim for another compiler. On macOS x86-64 clang
keeps rbp for the frame pointer, and the search finds two values of
theta that the x86-64 copy wrote to the red zone (decision 217). The
counts of ML-KEM's SHA-3 calls hold its call sites to the value, and say
nothing of their time (decision 339).

### The host object's two multiplies

A host object holds each operation built on the widening multiply
twice, and each session's `CH_CPU_CONSTANT_TIME_MULTIPLY` bit picks a
copy for each operation (decisions 87 and 89). Two files compile twice,
the second time as a native copy. X25519's second copy is the wide
field, P-256's is the wide files (decision 94) and RSA signing's is the
signer on 64-bit words (decision 95), and each has harnesses of its own
([x25519_wide](#x25519_wide), [p256_wide](#p256_wide),
[rsa_sign64](#rsa_sign64)).
`widemul_answer` turns the bit into
the answer every dispatcher in `widemul.h` takes. No harness compiles a
native copy, and neither copy needs a run of its own:

- The native copy is its file's text on the native multiply under other
  names. `proof/run.sh` passes `CH_NATIVE_WIDEMUL` to every harness of
  those files, so each proves that text, but for the arm of
  `poly1305.c`'s `whole_blocks` that hands whole groups of blocks to the
  vector path. Only `poly1305_native.c` compiles that arm: `size_t`
  arithmetic on the byte count, which `bin/poly1305_equiv_test` runs
  ([The vector Poly1305](#the-vector-poly1305)).
- The file under its own names compiles to the same assembly with the
  host object's define as without it, which `test/widemul-builds.sh`
  requires, so it is the `WIDEMUL=decomposed` build's file.
  [ctwidemul](#ctwidemul) carries the verdicts above to it, as it carries
  them to every target that runs the decomposition.
- The twelve harnesses that compile the host object's define get no
  `CH_NATIVE_WIDEMUL`, which `ct.h` refuses beside it. None of their
  formulas holds a widening product: each stubs the AEAD or calls none.
  The text of eight of them changed when the answer moved to the bit,
  because a record direction stores the answer there and `session.h`
  includes `widemul.h`, and each of the twelve was proved again on that
  commit.
- Every other harness preprocesses to the text it had before that
  commit, so no other verdict moved.

What no proof covers is the choice itself: which copy each operation
runs, and whether each session passes the answer its own `ch_cfg.cpu`
gives. Tests hold it:

- `bin/widemul_runtime_test`, in `make check`, compiles the files built
  on the multiply and the wide field
  again under counted names and runs the AEAD, X25519, ML-KEM, P-256, RSA
  signing and record operations under each answer. Under
  `WIDEMUL_CONSTANT_TIME` they call the native copies alone, X25519
  the wide field and P-256 the wide files, under
  `WIDEMUL_NOT_STATED` the decomposition alone and as many times, and
  under 0, 3, 0x80 and 0xff the decomposition, with the same bytes out of
  all of them. It also holds `widemul_answer` to the multiply bit alone:
  the constant-time answer for a `ch_cfg.cpu` that holds the bit, by
  itself or beside every other bit, and the other answer for a value
  without it.
- `bin/tcp_blocking_loop_host`, `bin/tcp_nonblocking_loop_host`,
  `bin/quic_loop_host` and `bin/webpki_session_host` run whole
  handshakes on the same counts for each value of the bit at each end.
  Where both ends are this tree's sessions,
  each end's calls are counted around its own calls, so a direction, a
  packet or a signature that runs under another answer than its session's
  shows.
- The unit, ML-KEM, P-256 and RSA signing vectors run once with the bit
  and once without it, and the Wycheproof suite once for each of the four
  values the AES bit and the multiply bit give.

A mutant that inverts a dispatcher, reads the answer from another bit,
or drops the answer at any of the places that pass it, computes the same
bytes, so only the counts catch it; those mutants are among the
fifty-eight `INV-16` violations that hold the host object's multiply
(docs/invariants.md). The counts say which copy ran, not what the native
multiply costs in time: that is the caller's statement, which nothing
here can check.

### The host object's RSA arithmetic

A host object computes `rsa_vp1`, the public operation of both RSA
verifiers, on `rsa_mont64.c`'s 64-bit words, and a device object on
`rsa_mont.c`'s 32-bit words, which stay the reference (decision 95).
`rsa_mont.c` compiles to one arm or the other, so no bit of `ch_cfg.cpu`
picks between them and no count is needed to say which ran. On x86-64
one bit picks a third path for `rsa_vp1_cpu`, `rsa_ifma.c`, which
[The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation)
covers. For a modulus whose top bit is set, the host arm computes no
R^2: a long division multiplies the base by R modulo n, and sixteen
squares and one product by the base follow (decisions 103 and 208). Any
other modulus takes `rsa_mont64_modulus_init` and `rsa_mont64_public`.
The proofs of [rsa_mont64](#rsa_mont64) and
[rsa_mont_host](#rsa_mont_host) hold the 64-bit arm's memory accesses
and its sums, over a contract of the multiply, and say nothing about a
value. `spec/lean/Spec/RsaDivision.lean` proves the value of the
division and of the public operation on a model of the C. Tests hold
the values:

- `bin/rsa_equiv_test`, in `make check`, compiles both arms into one
  binary, the device arm under a second name
  (`test/rsa_equiv_portable.c`), and requires the same bytes from each:
  over four random odd moduli with the top bit set at each of the 33
  lengths from 256 to 512 bytes; over moduli of all ones, of the top and
  bottom bits alone, with a low word of 1 and of all ones, and with zero
  words between the top and the bottom; over the modulus
  (B^(k + 1) + 1) / (B + 1), for B = 2^64 and an even word count k; and
  over moduli of 24 bit lengths below the top bit, down to 3 bits, and
  the moduli 3 and 1, at 256, 264 and 512 bytes.
  Under each it tries the signatures 0, 1, 2, n - 2, n - 1, the top bit
  alone and random values, and n, n + 1 and all ones, which are at or
  above n and which the division subtracts n from once. The signature
  n - 1 has n's top word, so its first division step takes the largest
  estimate, which no random signature does. Under the all-ones modulus
  one more signature makes that step add the modulus back with a carry
  through four words. That is 2,707 comparisons in all. It holds
  `rsa_mont64_from_bytes` and `rsa_mont64_to_bytes` to a loop of one
  byte at a time at every length from 0 to 8 times 1, 2, 3, 9 and 64
  words, 637 lengths (decision 209). It also holds
  `rsa_mont64_mont_square` to the multiplication of a number by itself,
  apart from its operand and on it, at every word count from 1 to 64, a
  prime's among them: 0, 1, n - 1, the top bit alone and random values
  below n, 1,024 squares (decision 106). The powers of 0, 1
  and n - 1 are known, so those rows check both arms against the answer
  and not only against each other. Its random values come from a seed
  the nightly can vary (`CH_RSA_EQUIV_SEED`). Under random moduli about
  a third of the division's steps add the modulus back once, and about
  one in sixty twice. It runs the form of `rsa_mont64.h`'s step its
  compiler picks, and `bin/rsa_equiv_test_compare` and
  `bin/rsa_equiv_test_sum` are the same binary on each form, so a machine
  of either compiler runs both (decision 117). Under clang for arm64 it
  runs `rsa_mont64_blocks.c`'s blocks at a word count that is a multiple
  of 4, and under gcc for x86-64 `rsa_mont64_addcarry.c`'s rows at every
  count, and the other two turn both off, so the loops run at every count
  (decisions 118 and 122). `bin/rsa_equiv_test_blocks` is the same binary
  with the blocks on under any compiler, so every machine runs the
  division's step in blocks at a multiple of 4 (decision 208).
- `bin/diff_rsa_division`, in `make diff`, holds `times_word_mod`,
  `times_word_mod_blocks` and `rsa_vp1` to
  `spec/lean/Spec/RsaDivision.lean`'s model. It compiles `rsa_mont.c`
  with the blocks on under any compiler. At 13 word counts from 2 to 64
  it runs three random odd moduli with the top bit set, the modulus of
  all ones, and two whose top word is 2^63, over ones and over zeros.
  Under each, a step takes the remainders 0, 1, m - 1, m's top word
  over zeros, m's top word less one over ones and seven random values,
  in the loops and, at a multiple of 4, in the blocks. The public
  operation takes the bases 0, 1, m - 1, m, all ones and three random
  values of k words: 2,136 rows (decision 208).
- `bin/rsa_blocks_equiv_test`, in `make check`, holds the blocks to the
  loops, word for word. It compiles with the blocks on under any
  compiler, and `test/rsa_mont64_loops.c` compiles `rsa_mont64.c` once
  more with them off, under second names. At every word count from 1 to
  64, under two random odd moduli with the top bit set and the five
  edge moduli above, it compares the modulus record each init writes;
  the multiplication of a from 0, 1, n - 1, the top bit alone, all ones
  and random values, which may be above n, by b from 0, 1, n - 1, the
  top bit alone and random values below n, with the output apart, on a
  and on b; and for each a below n the multiplication of a by itself
  and the square, each with the output apart from a and on it. The
  square also takes four operands at an edge of its doubling: all ones
  under a top word one below n's, words of all ones and of zero in turn,
  n with a low word of zero, and random words with every second word
  zero (decision 192). At a multiple of 4 it also
  holds `rsa_mont64_blocks_square` to
  `rsa_mont64_blocks_mul(o, a, a, mod)` before the last subtraction,
  since `rsa_mont64_mont_square` runs the square only above 16 words:
  66,304 multiplications and 11,088 squares in all. At a multiple of 4
  it also holds the blocks' last subtraction, `rsa_mont64_blocks_reduce`,
  to the loops', `rsa_mont64_reduce_once_with_top`: the values 0, 1,
  n - 1, n, n + 1, all ones and four random ones, each under a word
  above of 0 and of 1, 2,240 subtractions. The value n makes the second
  carry chain of every block carry (decision 209).
- `bin/diff_rsa_mont64_square`, in `make diff`, holds
  `rsa_mont64_blocks_square`'s words and the word above them to
  `spec/lean/Spec/RsaMont64Square.lean`'s model of its rows, at every
  multiple of 4 from 4 to 64 words, under ten random moduli and the
  modulus of all ones: 0, 1, n - 1, all ones under a top word one below
  n's and random values below n, 1,408 rows. The module proves that the
  rows give `RsaMont64Adx.montMul` of a by itself (decision 192).
- `bin/rsa_addcarry_equiv_test`, in `make check`, is the same two units
  compiled with the rows on and the blocks off, under any compiler, so
  `rsa_mont64_mont_mul` and `rsa_mont64_mont_square` run the rows at every
  word count. It makes the comparisons above, and at every word count it
  holds `rsa_mont64_addcarry_square` to
  `rsa_mont64_addcarry_mul(o, a, a, mod)` before the last subtraction:
  62,720 multiplications and 9,408 squares. The add with carry is the
  machine's form, `_addcarry_u64` on x86-64, where CI's gcc check job
  runs it, and the 128-bit sum on arm64.
- `test/docker-aes-runtime-qemu.sh rsa-addcarry` builds
  `bin/rsa_addcarry_equiv_test` and `bin/rsa_sign_equiv_test` for x86-64
  with gcc and the rows named, and runs them under qemu-x86_64, so a
  machine whose compiler is clang runs the rows on the intrinsic and the
  signer's search of the stack on them. It also compiles `rsa_mont64.c`
  with that gcc and requires calls to both row entries.
- `bin/rsa_test_host` and `bin/rsa_pkcs1_test_host` are the mains of
  `bin/rsa_test` and `bin/rsa_pkcs1_test` built as a host object builds
  their sources: the openssl-minted RSA-PSS vectors at 2047, 2048, 3072,
  4032 and 4096 bits, the PKCS#1 v1.5 ones at 2048, 3072, 4032 and 4096,
  and every refusal, on the 64-bit arm. Each verifies through the entry
  that takes the `ch_cfg.cpu` value it runs under, and check runs each
  under every value that changes a path, so on x86-64 its vectors run on
  `rsa_ifma.c` too ([The x86-64 kernels](#the-x86-64-kernels)).
- The Wycheproof host binary runs the RSA-PSS and PKCS#1 v1.5 suites on
  it, and every host loop, session and webpki test verifies its
  CertificateVerify and chain signatures on it.
- `test/widemul-builds.sh` requires `rsa_mont.c` to call `rsa_mont64.c`
  when it is compiled as a host object compiles it, and not otherwise.
  It requires `rsa_mont64.c` to call both row entries when the host's
  compiler is a gcc for x86-64 and neither otherwise, and neither under
  the pinned clang for x86-64 whatever the host.

Neither arm defines the result for an even modulus, which is no RSA
modulus, and the two write different bytes for one, so no row here is
even. `rsa_pkcs1_verify` and `rsa_pss_verify` each refuse an even
modulus before the operation runs. The `rsa` harness's stub of `rsa_vp1`
asserts an odd modulus, and `inv14-rsa-pss-even-modulus-admitted`
requires that proof to fail when `rsa_pss_verify` drops its check.

A host object signs on those words too, in a session that states its
multiply: `rsa_sign64.c`, by the Chinese remainder theorem from the
key's primes, beside `rsa_sign.c`'s ladder over n and d, which stays the
reference (decision 95). On x86-64 a session that also sets
`CH_CPU_AVX512_IFMA` computes the two exponentiations on
`rsa_ifma_sign.c`, which
[The AVX-512 IFMA signer](#the-avx-512-ifma-signer) covers. The proofs of [rsa_sign64](#rsa_sign64) hold
how it reads an exponent and its memory accesses. Tests hold the values:

- `bin/rsa_sign_equiv_test`, in `make check`, requires the ladder's
  bytes from the 64-bit signer under the four keys of
  `test/rsa_sign_vectors.h`, which openssl minted with their CRT
  integers: RSA-2048, RSA-2112, whose primes are 132 bytes, half a word
  past a whole number of 64-bit words, RSA-3072 and RSA-4096. Under each
  it signs the messages 0, 1 and n - 1, which are their own signatures,
  and random ones: 19 comparisons.
- The same binary holds the window, `rsa_sign64_power`, to the ladder
  under random moduli of 256 bytes, the longest prime the build takes:
  over the exponents 0, 1, 2, 15, 16 and 17, all ones, the top bit
  alone, every digit value in turn and zero high or low digits, and
  random moduli, exponents and messages. The powers 0 and 1 are known,
  so those rows check both against the answer. Under moduli of 8, 12,
  128 and 132 bytes and exponents of 1 byte, 5 bytes and the modulus's
  length it holds the window to a square-and-multiply over
  `rsa_mont64_mont_mul` that reads one bit a step and keeps no table,
  and requires that zero bytes ahead of an exponent change nothing: 110
  comparisons.
- It also copies the stack a call left, under three of the keys. Seven
  runs for a key look for what the call computed from the private key
  and require no two words of it side by side: a signature, a refused
  one, the key test on a key it admits and on one it refuses, and the
  reduction, the exponentiation and the recombination each on its own.
  Nine more make one call under two secrets that a caller cannot tell
  apart and require the two stacks equal in every byte, which holds a
  value shorter than a word (INV-17): 42 comparisons. A binary built
  without optimization or under AddressSanitizer makes none of the
  sixteen and says why (`test/stack_residue.c`), so the sanitizer lane
  runs the binary's other 129 comparisons and no run over the stack.
- `bin/rsa_sign_test_host` signs the four keys through
  `widemul_rsa_pss_sign_cpu` under each value of the multiply bit and
  requires OpenSSL's bytes. It changes one bit of each CRT integer and
  requires an error and no signature bytes from the 64-bit signer
  (INV-42). The Wycheproof host binary runs `widemul_rsa_sp1_cpu` over the
  PKCS#1 v1.5 generation vectors under each value too, with the CRT
  integers of Wycheproof's own keys.
- `bin/widemul_runtime_test` counts the calls into each signer and into
  the 64-bit signer's key test, and requires them for a session that
  states its multiply and for no other, and every host loop that
  authenticates with the RSA identity reads the same counts over a whole
  handshake.
- `bin/diff_rsa_sign64`, in `make diff`, has the Lean spec sign random
  digests under random salts with the four keys, from n and d, and
  requires its bytes from both signers: 21 comparisons. The spec states
  RSASP1 as m^d mod n over `Nat` and has no model of the CRT; the
  comparison is what holds the CRT to it.

Thirty violations hold the arm: twenty-two break a value, and
`bin/rsa_equiv_test` catches ten of them, two of them in the byte
moves, `bin/rsa_equiv_test_compare`
two, `bin/rsa_equiv_test_sum` one, `bin/rsa_equiv_test_blocks` three, in
the division's step in blocks, and `bin/rsa_blocks_equiv_test`
six, five in the blocks, two of them in the last subtraction, and one
that runs them at every even word
count; four break a sum, a bound or the no-wrap form and a proof
catches each; one writes the last subtraction
as a branch and `lint-wide-multiply`'s count catches it; two move the
file between the host and the device object and `lint-trust-separation`
catches each; and one keeps a host object on the 32-bit arm, which
`test/widemul-builds.sh` catches (INV-41 and INV-16 in
docs/invariants.md). Forty-one hold the signer: three break a value and
`bin/rsa_sign_equiv_test` catches each; twenty-one drop a wipe, one for
each wipe of the two files, and the same binary's copy of the stack
catches each; one keeps a digit of the exponent in a frame, which that
binary's two stacks catch; three break the check of a signature or the
key test, which `bin/rsa_sign_test_host` catches; two leave one byte or
one word out of a comparison, which the `rsa_sign64_crt` proof catches;
six change the read of the table, by its subscript, its scan, its masks
or the zeros it does not write, which `lint-invariants` catches; three
invert a dispatch, which `bin/widemul_runtime_test` catches; one adds a
difference's modulus back by a branch, which `lint-wide-multiply`'s
count catches; and one puts the signer in a device object, which
`lint-trust-separation` catches (INV-41, INV-42, INV-16 and INV-17).

Ten hold `rsa_mont64_addcarry.c`'s rows (decision 122): four break a
value and `bin/rsa_addcarry_equiv_test` catches each on every machine;
one hands `_addcarry_u64` a carry in of zero, two drop a wipe and one
turns the rows off under gcc for x86-64, and
`test/docker-aes-runtime-qemu.sh rsa-addcarry` catches each; one turns
them on under clang, which `test/widemul-builds.sh` catches; and one adds
a round's top word and carry word in a 64-bit sum, which
`rsa_mont64_addcarry_sums` catches. The square's wipe of its running sum
has no violation: under gcc 13 for x86-64 the bytes it leaves are written
over by a later call's frame before the search reads them, and the
search passes without the wipe. Neither has a read of the multiplied word
through a plain pointer, under which gcc 13 leaves nothing either.

### The AVX-512 IFMA public operation

`rsa_ifma.c` runs RSA's public operation in digits of 52 bits, eight to
a 512-bit register, on AVX-512 IFMA (decision 119). `rsa_mont.c`'s
`rsa_vp1_cpu` calls it on x86-64 for a session whose `ch_cfg.cpu` holds
`CH_CPU_AVX512_IFMA` and an odd modulus whose bit length is a multiple
of 64, at least 2,048, with 2^(104n) mod m from `power_of_two_mod`.
For every input it must write the bytes `rsa_vp1` writes.

CBMC and Lean prove parts of the arithmetic over the lane model below,
and nothing proves the instructions equal to that model. CBMC cannot
read an intrinsic, so the [rsa_ifma](#rsa_ifma) harnesses compile
`rsa_ifma.c`'s own text over `test/rsa_ifma_model_lanes.h`, with each
lane multiplication a contract that `rsa_ifma_lanes` discharges on the
model. They prove that `rsa_ifma_public` and each copy of the product
read and write inside their arrays at every register count, that no sum
in the product or in `normalize_digits` wraps at one and two registers,
and that `power_of_two_mod` reads and writes inside its arrays at the
exponents `rsa_vp1_cpu` passes. They prove no value.

[`spec/lean/Spec/RsaIfma.lean`](../spec/lean/Spec/RsaIfma.lean) models
the product round by round as the C runs it, and `normalize_digits`
register by register with the C's masks, on whole numbers. Its theorems
state that:

- a product of operands below 2m is below 2m, and is a b / 2^(52n)
  mod m, for an m0inv with m0inv × m + 1 a multiple of 2^52;
- every lane stays at or below 2^61, and `digit_zero` below 2^62, for up
  to 128 rounds;
- `normalize_digits` writes digits below 2^52 that hold the number it
  was given modulo 2^(52 × lanes);
- the steps of `power_of_two_mod` from its start bit give 2^e mod m,
  where each step computes rem × 2^64 mod m;
- the chain `rsa_ifma_public` runs, a product, sixteen squares, a
  product and one subtraction of m, writes base^65537 mod m for every
  base below 2^(64k).

`bin/diff_rsa_ifma`, in `make diff`, holds the C over the lane model to
the spec's operations in 3,626 comparisons: every lane of products at
every word count from 32 to 64, powers of two, public operations, each
product of the chain at 32, 48 and 64 words, `normalize_digits` on
lanes chosen for its carries, and the signer's exponentiations
([The AVX-512 IFMA signer](#the-avx-512-ifma-signer)). It checks on each row that the C's m0inv
meets the theorems' hypothesis, which no proof covers. No proof drives
`rsa_vp1_cpu`, and the spec states the division in each step of
`power_of_two_mod`, the conversions between words and digits and the
last subtraction on whole numbers. Every claim below about the
instructions rests on a test.

What the kernel computes rests on these:

- `bin/rsa_ifma_model_test` and `bin/rsa_ifma_model_test_384`, in `make
  check` and `make san-check` on every machine. The first builds at the
  512-byte bound, where the kernel has copies of the product for five to
  ten registers, and the second at the 384-byte bound, which every host
  object but a `TRUST=webpki` one compiles, with copies for five to
  eight. `test/rsa_ifma_model.c` compiles `rsa_mont.c` and
  `rsa_ifma.c` under `CH_RSA_IFMA_MODEL` and second names, so
  `rsa_ifma.c` includes `test/rsa_ifma_model_lanes.h`, each lane operation
  written in portable C from Intel's pseudocode, in place of the
  instructions. At every word count from 32 to the bound's 64 or 48, so
  at every register count the build has a copy for, under random odd
  moduli with the top bit set, 2^(64k) - 1, 2^(64k - 1) + 1 and, at an
  even count, (B^(k + 1) + 1) / (B + 1), it requires `rsa_vp1`'s bytes
  from `rsa_vp1_cpu` under the bit and under `CH_CPU_PROBED` alone for
  the signatures 0, 1, m - 1 and random ones, and the known answer for
  the first three. It counts the calls `rsa_vp1_cpu` makes into
  `rsa_ifma_public`, through `test/rsa_ifma_model.c`'s count, and
  requires one under the bit and none without it. It requires
  `rsa_mont64_public`'s bytes from `rsa_ifma_public` for bases at or
  above m, which no verifier passes, under a power of two it computes by
  doublings that share nothing with `rsa_mont.c`'s division. For each
  product along a public operation, and for products of operands up to
  2m, it requires every digit below 2^52, zeros from digit n up and a
  number below 2m. It hands an even modulus, one whose top bit is clear,
  one of 31 words and one of 260 bytes to `rsa_vp1_cpu` under the bit,
  and requires `rsa_vp1`'s bytes and no call into the kernel. It runs
  `normalize_digits` alone on 20,000 sets of lanes chosen for its
  carries, one to ten registers at the 512-byte bound and one to eight
  at the 384-byte bound, which random products almost never give it: the
  number must stay the same modulo 2^(52 × lanes), and every digit must
  end below 2^52. That is 31,340 checks at the 512-byte bound and 25,868
  at the 384-byte bound under the default seed, which
  `CH_RSA_EQUIV_SEED` replaces.
- `bin/rsa_ifma_equiv_test`, in `make check` and `make san-check`,
  holds the instructions to that model on an x86-64 CPU with AVX-512
  IFMA. It compares each lane operation over 2,000 sets of lanes that mix
  random words, words at and around 2^52 and lanes equal to the other
  operand's, under random mask bits; `normalize_digits` over 5,000 sets
  at every register count up to ten; and the conversions between words
  and digits at every word count. Under the moduli above, at every word
  count from 32 to 64, it compares products of operands below m and up
  to 2m in every lane, and `rsa_ifma_public`'s bytes for bases below and
  above m, and requires `rsa_vp1`'s bytes from `rsa_vp1_cpu` under the
  bit. On arm64 it says the kernel is x86-64 only. On an x86-64 CPU
  without AVX-512 IFMA it skips, and fails instead under
  `CH_REQUIRE_AVX512_IFMA=1`.
- CI's `check` job runs `make check` on an x86-64 runner. There the
  binary above, `bin/rsa_test_host` and `bin/rsa_pkcs1_test_host` under
  0x10d, the host Wycheproof binary under 0x11f and 0x31f and the `ch_srv_check`
  rows of `bin/tcp_blocking_loop_aes`, under every bit the architecture
  defines, run the kernel when the runner's CPU has AVX-512 IFMA, and
  skip it when it does not.
- The nightly's `rsa-ifma-sde` job runs `make rsa-ifma-sde-check` under
  Intel SDE, pinned and checked against its SHA-256 in
  `tools/toolchain.env`, on SDE's model of an Ice Lake server, which has
  AVX-512 IFMA. With `CH_REQUIRE_AVX512_IFMA=1` it runs
  `bin/rsa_ifma_equiv_test` and `bin/x86_kernels_test`; the two RSA
  vector binaries under 0x10d and the host Wycheproof binary under 0x31f,
  with `CH_REQUIRE_X86_KERNELS=1` too, so that a model without AVX2 or
  VAES fails them rather than skips the value; and `bin/webpki_loop_aes`
  with both ends stating 0x101 and then 0x33f, every x86-64 bit, whose
  server's `ch_srv_check` verifies an RSA-PSS signature on the kernel
  before a handshake. Each run must exit 0 and print the line its binary
  prints when every check passed, so an `sde64` that exits 0 without
  starting the program fails the job. SDE is an emulator: the job shows
  what the instructions compute, and nothing about how long they take on
  any CPU.

Which calls run it rests on `bin/x86_kernels_test`,
`bin/tcp_blocking_loop_host` and `bin/webpki_auth_host`, which count the
calls each value and each caller sends to it on a stand-in that runs
`rsa_mont64.c`, and on `test/aes-runtime-qemu.sh`'s two rows of the
webpki loop on a QEMU model without AVX-512 IFMA
([The x86-64 kernels](#the-x86-64-kernels)).

The build rests on these:

- `test/widemul-builds.sh`, in `make check`, compiles `rsa_ifma.c` and
  `rsa_mont.c` for x86-64 and arm64 under the pinned clang with no
  instruction flag. It requires the x86-64 object to define
  `rsa_ifma_public` on 512-bit registers with VPMADD52LUQ and
  VPMADD52HUQ, and the arm64 object to define nothing. It requires the
  x86-64 `rsa_vp1_cpu` to call the kernel, and neither the x86-64
  `rsa_vp1` nor the arm64 `rsa_vp1_cpu` to call it. It requires no
  512-bit register in `rsa.c`, `rsa_pkcs1.c`, `rsa_mont.c`,
  `rsa_mont64.c`, `rsa_mont64_blocks.c`, `rsa_sign.c` or `rsa_sign64.c`
  for x86-64. It requires no library source but `rsa_mont.c` that calls
  `rsa_ifma_public`, and none but it and `rsa_ifma_sign.c` that includes
  `rsa_ifma.h`, so the signer's check runs the kernel through
  `rsa_vp1_cpu` alone.
  It refuses a library source that defines `CH_RSA_IFMA_MODEL`, and a host
  object's defines from make or `build.zig` that name it.
- `make lint-wide-multiply` holds `rsa_ifma.c` at 41 conditional
  branches under clang for x86-64 at the 384-byte bound, and, as
  `rsa_ifma.c@512`, at 45 at the 512-byte bound, whose copies for nine
  and ten registers the first build does not compile. Each branch tests
  a count or an index. It holds both at 0 for arm64, where the file
  compiles to nothing, and at no division and no 128-bit runtime call.
  Both counts read clang alone. gcc's code for the file is held by the
  tests in this section, and its frames by the `lint-stack` of CI's
  x86-64 `check` job.
- `test/zig-build-check.sh`, in `make check`, builds colibri's HTTP/2
  object with `build.zig` for x86-64's baseline CPU, which has no
  AVX-512, on every machine. The file compiles there only because
  `build.zig` adds the evex512 feature to an x86-64 host object's
  target (decision 119).

Twenty-six violations break the kernel, its dispatch or its build, and
each is caught. `bin/rsa_ifma_model_test` catches fifteen on every
machine: `inv41-rsa-ifma-digit-zero-dropped`,
`inv41-rsa-ifma-high-pass-reads-a-for-m`,
`inv41-rsa-ifma-quotient-unmasked`, `inv41-rsa-ifma-power-skips-r2`,
`inv41-rsa-ifma-words-drop-third-digit`, the four that break a carry of
`normalize_digits`, `inv41-rsa-ifma-normalize-drops-generate-from-below`,
`inv41-rsa-ifma-normalize-drops-carry-between-registers`,
`inv41-rsa-ifma-normalize-carries-skip-propagate` and
`inv41-rsa-ifma-normalize-keeps-top-carry`, and the four in `rsa_mont.c`,
`inv41-rsa-mont-ifma-power-52n`,
`inv41-rsa-mont-ifma-power-one-step-short`,
`inv41-rsa-mont-ifma-power-starts-at-bit-zero` and
`inv41-rsa-mont-ifma-takes-even-modulus`, and the two whose `use_ifma`
answers 1 or 0 for every value, `inv41-rsa-ifma-runs-without-cpu-bit`
and `inv41-rsa-ifma-ignores-cpu-bit`, through its count of the calls
into the kernel. `bin/rsa_ifma_model_test_384` catches
`inv41-rsa-ifma-eight-register-copy-takes-a-for-b`, whose switch hands
the copy for eight registers a in place of b: it compiles with no
warning, because the other cases still read b. `test/widemul-builds.sh`
catches five: `inv41-rsa-ifma-model-in-library`, which writes
`CH_RSA_IFMA_MODEL` for every host object;
`inv41-rsa-ifma-without-target`, which drops the target attribute, so
the file no longer compiles with no instruction flag;
`inv41-rsa-sign64-includes-rsa-ifma` and
`inv41-rsa-sign64-checks-on-rsa-ifma`, whose signer includes
`rsa_ifma.h` or checks its signatures on the kernel through a
declaration of its own; and `inv16-device-object-holds-rsa-ifma`, which
lists the file in a device object. The proofs catch five:
`rsa_ifma_sums` catches `inv41-rsa-ifma-digit-zero-keeps-low-bits`,
whose round keeps the low bits of its scalar sum in `digit_zero`;
`rsa_ifma_public_5` catches `inv41-rsa-ifma-reads-word-past-count`,
whose `words_to_digits` reads one word past the count; `rsa_ifma_lanes`
catches `inv41-rsa-ifma-model-high-half-from-bit-51`, whose model of
VPMADD52HUQ adds the bits from 51 up; `rsa_mont_power` catches
`inv41-rsa-mont-power-start-past-top-word`, whose `power_of_two_mod`
writes its start bit one word above the top; and `bin/diff_rsa_ifma`
catches `inv41-rsa-ifma-normalize-generate-from-bit-six`, whose
`normalize_digits` hands each register bit 6 of the generate mask below
it in place of bit 7. Five more hand a verifier 0 in place
of a session's value, and `test/docker-aes-runtime-qemu.sh
rsa-ifma-callers` catches each ([The x86-64 kernels](#the-x86-64-kernels)).
`test/zig-build-check.sh` catches `inv36-zig-x86-64-host-drops-evex512`,
which takes evex512 off `build.zig`'s x86-64 target.

What none of this shows:

- That a model function equals its instruction for every input. The two
  are compared on the inputs `bin/rsa_ifma_equiv_test` runs, and only on
  a CPU with AVX-512 IFMA or under SDE. On any other machine the kernel's
  text runs over the model alone.
- That the C over the model computes what the Lean model computes for
  every input. `bin/diff_rsa_ifma` compares them on samples.
- That no sum wraps at five to ten registers in the C. CBMC proves it at
  one and two, and Lean proves the lanes' bound on its model of the
  rounds, for up to 128.
- Anything about time. None is claimed: the inputs are public, and the
  bit states presence alone.
- The CA client's CertificateVerify under `TRUST=ca-rsa`, which only a
  `ROLE=both TRUST=ca-rsa` host object compiles with the kernel: no host
  binary builds that object, so no row counts its call.

### The AVX-512 IFMA signer

`rsa_ifma_sign.c` runs RSA signing's two exponentiations, m1^dp mod p
and m2^dq mod q, in digits of 52 bits on AVX-512 IFMA, on the product
`rsa_ifma.c` runs (decision 120). `rsa_sign64.c` calls it on x86-64 for
a session whose `ch_cfg.cpu` holds `CH_CPU_AVX512_IFMA` and
`CH_CPU_CONSTANT_TIME_MULTIPLY`, checks each signature on `rsa_ifma.c`
through `rsa_vp1_cpu`, and after each of the two calls wipes the stack
below it and the vector registers. For every key and every message it
must write the bytes `rsa_sign64.c`'s window writes, and leave no word it
computed from the key on the stack below its caller or in a vector
register.

CBMC and Lean prove parts of it over the lane model, and nothing proves
the instructions equal to that model. The [rsa_ifma_sign](#rsa_ifma_sign)
harnesses compile the file's own text over `test/rsa_ifma_model_lanes.h`.
They prove the memory accesses of each copy of the pair at every register
count, of `state_setup` and `state_finish` at every prime word count and
of the whole exponentiation at the smallest and the largest, that
`table_select` writes the digit's entry to every lane, that the two
conversions between words and digits are inverse, and that the wipe below
the caller clears its whole array. [rsa_sign64](#rsa_sign64)'s
`rsa_sign64_ifma` proves that `rsa_sign64.c`'s arm hands the kernels the
key's integers and wipes after each call.

[`spec/lean/Spec/RsaIfma.lean`](../spec/lean/Spec/RsaIfma.lean) models
the exponentiation on its model of the product as the C runs it: the
doublings of `state_setup`, a table of sixteen entries each the one
before it times entry 1, four squares and a product by the digit's entry
for each digit, and the last product by R mod m. Its theorems state that:

- `windowPower_eq`: the window raises the base to the number the
  exponent's digits hold, on any product below 2m whose result is
  a b / w modulo m, which `product_lt` and `product_mul` show the
  kernel's product is;
- `windowValue_bytes`: the digits `table_select` reads, the high half of
  each byte and then the low half, hold the number the exponent's bytes
  hold;
- `signPower_eq`: for the base b R mod m in `rsa_mont64.c`'s domain,
  R = 2^(64k), and R mod m beside it, the exponentiation writes
  b^e R mod m, for an m below 2^(64k), m0inv the C's -m^-1 mod 2^52 and
  at most 128 digits.

`bin/diff_rsa_ifma`, in `make diff`, holds the C over the lane model to
that model: at every prime word count from 16 to 32 a call of the pair on
a random base and a random exponent of 4 bytes beside a random second
prime; at the word counts where the register count changes, at
RSA-3072's 24 and at the first and the last, the same under each other
kind of modulus, and the bases 0, 1 and m - 1 with the exponents of all
ones, all zeros and 1; and at RSA-2048's prime a random exponent of the
128 bytes `rsa_sign64.c` passes. Each call's two halves are a row each,
130 rows in all. The spec takes about 3 ms a product at 32 words, so most
rows use exponents of 4 bytes, eight digits, which run the table, the
squares and every kind of step. Every claim below about the instructions
rests on a test.

What the kernel computes rests on these:

- `bin/rsa_ifma_sign_model_test` and `bin/rsa_ifma_sign_model_test_384`,
  in `make check` on every machine, compile `rsa_ifma_sign.c`,
  `rsa_sign64.c`, `rsa_ifma.c` and `rsa_mont.c`'s dispatch under
  `CH_RSA_IFMA_MODEL`. They hold the pair to two calls of
  `rsa_sign64_power` at the first and the last prime word count of each
  register count, under moduli of four shapes, the bases 0, 1, m - 1 and
  random ones, and exponents of all zeros, all ones, 1, every digit value
  in turn and the top bit alone, with each output on a base of its own
  and written over its base. They hold `rsa_sign64_sp1` under the IFMA
  value to the same call under the multiply bit alone for the keys of
  `test/rsa_sign_vectors.h` the build takes, require one call into the
  pair and two wipes of the stack below from each signature under the
  IFMA value and none under any other, and require a key with one bit of
  dp changed refused with the signature untouched. They run
  `state_finish` on powers at or above 2^(64k), which only the word above
  the k words holds. That is 3,022 checks at the 512-byte bound and 1,744
  at the 384-byte bound.
- `bin/rsa_ifma_sign_equiv_test` and its `_384` twin run the same
  comparisons on the instructions at every prime word count, 7,022 and
  3,744 of them, on an x86-64 CPU with AVX-512 IFMA.
- `bin/rsa_sign_equiv_test`, on such a CPU, signs on the kernel beside
  the ladder and prints a line that says it did.
- `bin/rsa_ifma_sign_residue_test` and its `_384` twin, on such a CPU,
  measure how far below its caller the pair and the check write and
  require the wipe to cover it, and search the stack below each call and
  zmm0 to zmm31 after it for every word the call computed from the key:
  24 checks at the 512-byte bound and 16 at the 384-byte bound.
- Each of the four binaries above skips on an x86-64 CPU without AVX-512
  IFMA, and fails instead under `CH_REQUIRE_AVX512_IFMA=1`. The nightly's
  `rsa-ifma-sde` job runs each under SDE with that variable and requires
  its pass line, beside the RSA vector binaries, the Wycheproof host
  binary and the webpki loop, whose values hold the multiply bit and
  `CH_CPU_AVX512_IFMA`, so their signatures run the kernel too.
- Run 37999949864 ran the model, equivalence and residue binaries,
  `bin/rsa_sign_equiv_test` and `bin/x86_kernels_test` on three runners
  whose CPUs have AVX-512 IFMA, an EPYC 9V45, a Xeon Platinum 8573C and
  an EPYC 9V74, under gcc 13.3 and clang 23, and each passed. Run
  38004528544 ran the nightly's `rsa-ifma-sde` job on four runners of a
  throwaway branch, an EPYC 7763 without AVX-512 and a Xeon Platinum
  8370C and two EPYC 9V74s with it, and each run printed every binary's
  pass line.

Which calls run it rests on `bin/x86_kernels_test` and
`bin/tcp_blocking_loop_host`, which count the calls each value and each
caller makes into the pair, the check's kernel and the two wipes
([The x86-64 kernels](#the-x86-64-kernels)).

The build rests on these:

- `test/widemul-builds.sh`, in `make check`, requires the x86-64 object
  of `rsa_ifma_sign.c` to define `rsa_ifma_sign_power_pair` on 512-bit
  registers with VPMADD52LUQ and VPMADD52HUQ, and the arm64 object to
  define nothing. It requires `rsa_sign64.c` for x86-64 to call the
  pair, the wipe below, `avx512_wipe_registers` and `rsa_vp1_cpu`, and
  for arm64 none of them, and no library source but `rsa_sign64.c` that
  includes `rsa_ifma_sign.h` or calls into the file.
- `make lint-wide-multiply` holds `rsa_ifma_sign.c` at 62 conditional
  branches under clang for x86-64 at the 384-byte bound and 65 at the
  512-byte bound, and `rsa_sign64.c` at 39 and 41, each a test of a
  count, an index, a `CH_ASSERT` or a verdict the caller sees. It holds
  `rsa_ifma_sign.c` at 0 for arm64, where the file compiles to nothing.
  `inv-16-rsa-ifma-table-read` refuses a `table_select` that keeps an
  entry by any means but the mask it reads back through its volatile
  word.
- `make lint-stack` holds the file's frames under 21,504 bytes, which
  holds the wipe's array of 20,480.

Twenty violations break the kernel, its dispatch, its wipes or its
build, and each is caught (INV-41, INV-42 and INV-16 in
docs/invariants.md). `bin/rsa_ifma_sign_model_test` catches nine on
every machine: five that break a value, two that make `use_ifma` read
one bit, and two that leave out a wipe of the stack below.
`bin/x86_kernels_test` and `bin/tcp_blocking_loop_host` catch three,
under `test/docker-aes-runtime-qemu.sh`: a signer that leaves out the
wipe of the registers, a check on the loops, and a server that signs
under 0. `test/widemul-builds.sh` catches the file without its target
attribute, and `lint-invariants` two reads of the table that a compiler
may turn into a branch. The proofs catch four: `rsa_ifma_sign_select` a
read that stops one register short, `rsa_ifma_sign_setup` a finish whose
array has no word above the k words, `rsa_ifma_sign_power` a step past
the exponent's end, and `rsa_sign64_ifma` a second half raised to dp.
`bin/diff_rsa_ifma` catches a read of each byte's low half first.

What none of this shows:

- That a model function equals its instruction for every input, as for
  the public operation.
- That the C over the model computes what the Lean model computes for
  every input. `bin/diff_rsa_ifma` compares them on samples.
- That the wipes clear every copy. The residue test searches for the
  words it knows on the CPUs and compilers it ran on; a compiler that
  writes further below its caller than `RSA_IFMA_SIGN_BELOW_LEN` would
  leave words below the wipe's array, and the test's depth check would
  then fail.
- Anything about time. The kernel's timing rests on the caller's
  multiply bit, whose statement covers IFMA's 52-bit products, and on
  the code's shape: every branch and every memory index depends on a
  count, an index or the exponent's length. No test here measures it.

### The AVX2 public operation

`rsa_avx2.c` runs RSA's public operation in digits of 28 bits, or 27
above RSA-3072, four to a 256-bit register, on AVX2's VPMULUDQ (decision
122). `rsa_mont.c`'s `rsa_vp1_cpu` calls it on x86-64 for a session
whose `ch_cfg.cpu` holds `CH_CPU_AVX2` and not `CH_CPU_AVX512_IFMA`, and
an odd modulus whose bit length is a multiple of 64, at least 2,048,
with the signature times 2^(Dn) mod m from `base_times_power_of_two_mod`,
for n digits of D bits (decision 233). For every input it must write the
bytes `rsa_vp1` writes.

CBMC and Lean prove parts of the arithmetic over the lane model below,
and nothing proves the instructions equal to that model. CBMC cannot
read an intrinsic, so the [rsa_avx2](#rsa_avx2) harnesses compile
`rsa_avx2.c`'s own text over `test/rsa_avx2_model_lanes.h`, with the lane
multiplication a contract that `rsa_avx2_lanes` discharges on the model.
They prove that each step of `rsa_avx2_public`, made once, reads and
writes inside its arrays at the smallest and the largest word count of
each copy of the product, that the conversions between words and digits
do at every word count, that no sum in a product wraps at 2 and 3
groups, and that `base_times_power_of_two_mod` reads and writes inside
its arrays at the exponents `rsa_vp1_cpu` passes. No line calls
`rsa_avx2_public` itself, and they prove no value.

[`spec/lean/Spec/RsaAvx2.lean`](../spec/lean/Spec/RsaAvx2.lean) models
the product lane by lane: what the rows add to each lane, the triangles
in the order of the lanes, the sum after the last triangle and the last
pass of carries, on whole numbers. The C adds the same numbers to each
lane in another order, four rows at a time in a window of registers, and
the model states nothing about that order. Its theorems state that:

- a square's rows put in each lane what the multiplication of a by
  itself puts there, so the square is that multiplication;
- no triangle's sum and no sum of the last pass passes 2^64 at the C's
  digit widths and counts, 110 digits of 28 bits and 152 of 27, for any
  digits below 2^D;
- `RSA_AVX2_DIGIT_COUNT` leaves 4m < 2^(Dn) for every m below 2^(64k);
- a product of operands below 2m is below 2m, and is a b / 2^(Dn) mod m,
  for a k0 with k0 × m + 1 a multiple of 2^D;
- `rsa_mont.c`'s `base_times_power_of_two_mod`, the base less m once,
  ceil(Dn / 64) steps of the division and one division by
  2^(64 ceil(Dn / 64) - Dn) modulo m, writes base 2^(Dn) mod m, below m,
  for the C's -m^-1 mod 2^64. The model takes each step's value,
  rem 2^64 mod m, which `Spec.RsaDivision`'s `timesWord_eq` proves of the
  C's step;
- the chain `rsa_avx2_public` runs, sixteen squares, a product and one
  subtraction of m, writes base^65537 mod m for every base below 2^(64k),
  from any power below 2m that is base 2^(Dn) modulo m, and so from the
  one above (`vp1Avx2_eq`).

`bin/diff_rsa_avx2`, in `make diff`, holds the C over the lane model to
the spec's operations in 1,840 comparisons: every digit of
multiplications and squares at every word count from 32 to 64,
`rsa_vp1_cpu`'s bytes under `CH_CPU_AVX2` and the words of
`base_times_power_of_two_mod` where the group count or the digit width
changes, and each product of the chain at 32, 48 and 64 words. Its public
rows hold the C's `base_times_power_of_two_mod` to the spec's model of
it, `baseTimesPowerOfTwoMod`. It checks on each row that the C's k0 meets
the theorems' hypothesis, which no proof covers.

What the kernel computes rests on these too:

- `bin/rsa_avx2_model_test` and `bin/rsa_avx2_model_test_384`, in `make
  check` and `make san-check` on every machine. The first builds at the
  512-byte bound, where the kernel has copies of the product for digits
  of 28 and of 27 bits, and the second at the 384-byte bound, which every
  host object but a `TRUST=webpki` one compiles, with the copies for 28
  bits alone. `test/rsa_avx2_model.c` compiles `rsa_mont.c` and
  `rsa_avx2.c` under `CH_RSA_AVX2_MODEL` and second names, so
  `rsa_avx2.c` includes `test/rsa_avx2_model_lanes.h`, each lane
  operation written in portable C from Intel's pseudocode, in place of
  the instructions. At every word count from 32 to the bound's 64 or 48,
  under the moduli the IFMA kernel's tests draw, it requires `rsa_vp1`'s
  bytes from `rsa_vp1_cpu` under `CH_CPU_AVX2` and under `CH_CPU_PROBED`
  alone for the signatures 0, 1, m - 1 and random ones, and the known
  answer for the first three, and for m and 2^(64k) - 1, which the
  verifiers refuse and the call takes. It counts the calls into
  `rsa_avx2_public`: one under the bit and none without it. It requires
  `rsa_mont64_public`'s bytes from `rsa_avx2_public` for bases at or
  above m, under a power, base 2^(Dn) mod m, that it computes by
  doublings that share nothing with `rsa_mont.c`'s division. For each product along a public
  operation, and for products of operands up to 2m, it requires every
  digit below 2^D, zeros below digit 0 and from digit n up, and a number
  below 2m equal, less m, to `rsa_mont64.c`'s. It requires each square
  to write, lane for lane, the multiplication of its operand by itself,
  which the square computes from about half the products. It hands an
  even modulus, one whose top bit is clear, one of 31 words and one of
  260 bytes to `rsa_vp1_cpu` under the bit, and requires `rsa_vp1`'s
  bytes and no call into the kernel. That is 14,916 checks at the
  512-byte bound and 7,716 at the 384-byte bound under the default seed,
  which `CH_RSA_EQUIV_SEED` replaces.
- `bin/rsa_avx2_equiv_test`, in `make check` and `make san-check`,
  holds the instructions to that model on an x86-64 CPU with AVX2. It
  compares each lane operation over 4,000 sets of lanes that mix random
  words, words of 32 bits and less, and lanes equal to the other
  operand's; the conversions between words and digits at every word
  count; and, under the moduli above at every word count from 32 to 64,
  products and squares of operands below m and up to 2m in every lane,
  and `rsa_avx2_public`'s bytes for bases below and above m. It requires
  `rsa_vp1`'s bytes from `rsa_vp1_cpu` under the bit. That is 31,129
  comparisons. On arm64 it says the kernel is x86-64 only. On an x86-64
  CPU without AVX2 it skips, and fails instead under
  `CH_REQUIRE_X86_KERNELS=1`.
- `test/docker-aes-runtime-qemu.sh rsa-avx2` builds that binary with gcc
  for x86-64 at the 512-byte bound and runs it under qemu-x86_64 on
  QEMU's `max` model, which has AVX2, with `CH_REQUIRE_X86_KERNELS=1`, so
  any machine with docker runs the instructions.
- CI's `check` job runs `make check` on an x86-64 runner, all of which
  have AVX2. There the binary above, `bin/rsa_test_host` and
  `bin/rsa_pkcs1_test_host` under 0xd, and the host Wycheproof binary
  under 0xf and 0x1f run the kernel.

Which calls run it rests on `bin/x86_kernels_test`, which counts the
calls each value sends to it on a stand-in, `test/rsa_avx2_count.c`,
that runs `rsa_mont64.c` from the power the call passed
([The x86-64 kernels](#the-x86-64-kernels)).

The build rests on these:

- `test/widemul-builds.sh`, in `make check`, compiles `rsa_avx2.c` and
  `rsa_mont.c` for x86-64 and arm64 under the pinned clang with no
  instruction flag. It requires the x86-64 object to define
  `rsa_avx2_public` on 256-bit registers with VPMULUDQ, and the arm64
  object to define nothing. At both bounds it refuses an x86-64 object
  that shifts a lane left by 32, which is how clang writes a product of
  two whole 64-bit lanes on more than one VPMULUDQ. It requires the
  x86-64 `rsa_vp1_cpu` to call the kernel and the x86-64 `rsa_vp1` not
  to. It requires no 256-bit register in the other RSA sources for
  x86-64, and no library source but `rsa_mont.c` that includes `rsa_avx2.h`
  or calls into it, so the signer never calls the kernel. It refuses a
  library source that defines `CH_RSA_AVX2_MODEL`, a host object's defines
  from make or `build.zig` that name it, and a device object that lists
  the file.
- `make lint-wide-multiply` holds `rsa_avx2.c` at 52 conditional
  branches under clang for x86-64 at the 384-byte bound, and, as
  `rsa_avx2.c@512`, at 92 at the 512-byte bound, whose copies for 27-bit
  digits the first build does not compile. Each branch tests a count or
  an index. It holds both at 0 for arm64, where the file compiles to
  nothing, and at no division and no 128-bit runtime call.
- `lint-stack` holds the frames. The largest is `rsa_avx2_public`'s,
  2,080 bytes under gcc 13 at `-O2` at the 384-byte bound and 2,752 at
  the 512-byte bound, where each product's is at most 1,600 and 1,920.

Twenty-four violations break the kernel, its dispatch or its build, and
each is caught. `bin/rsa_avx2_model_test` catches thirteen on every machine:
`inv41-rsa-avx2-triangle-drops-carry`, whose triangle drops the carry
out of a lane; `inv41-rsa-avx2-row-past-n-takes-y`, which gives a row
past the digit count a y; `inv41-rsa-avx2-square-doubles-own-digit`,
whose square doubles a row's own digit;
`inv41-rsa-avx2-last-group-moves-down`, whose last group moves the
window down; `inv41-rsa-avx2-window-top-not-zeroed`, which leaves the
window's top register as the stack held it;
`inv41-rsa-avx2-last-triangle-lanes-dropped`, which drops
the last triangle's lanes; `inv41-rsa-avx2-digits-to-words-drops-spill`,
whose conversion to words drops the bits of a digit that run into the
next word; the four in `rsa_mont.c`, `inv41-rsa-mont-avx2-power-one-step-short`,
`inv41-rsa-mont-avx2-takes-even-modulus`,
`inv41-rsa-mont-avx2-divide-drops-top-word`, whose division by a power of
two drops the sum's top word, and `inv41-rsa-mont-avx2-base-not-below-m`,
whose power leaves out the subtraction of m, which only the signatures m
and 2^(64k) - 1 show; and the two whose
`use_avx2` answers 1 or 0 for every value,
`inv41-rsa-avx2-runs-without-cpu-bit` and `inv41-rsa-avx2-ignores-cpu-bit`,
through its count of the calls into the kernel. `test/widemul-builds.sh`
catches six: `inv41-rsa-avx2-model-in-library`,
`inv41-rsa-avx2-without-target`, `inv41-rsa-sign64-includes-rsa-avx2`
and `inv16-device-object-holds-rsa-avx2`, as for the IFMA kernel, and
`inv41-rsa-avx2-broadcast-without-and` and
`inv41-rsa-avx2-broadcast-read-not-volatile`, which leave every byte
right and make clang multiply on more than one VPMULUDQ.
`test/docker-aes-runtime-qemu.sh` catches three:
`inv41-rsa-avx2-first-from-takes-two-lanes`, whose blend takes two lanes
where it takes one, and `inv41-rsa-avx2-model-multiply-whole-lanes`,
whose model multiplies whole lanes, through `rsa-avx2`; and
`inv41-rsa-avx2-before-ifma`, which asks for AVX2 before AVX-512 IFMA,
through `x86-kernels`. The proofs catch two that leave every byte right:
`rsa_avx2_number` catches `inv41-rsa-avx2-reads-word-past-count`, whose
`words_to_digits` reads one word past the count, and
`rsa_avx2_sums_multiply_2` catches
`inv41-rsa-avx2-quotient-product-wraps`, whose triangle multiplies the
whole lane by k0, a product that wraps.

What none of this shows:

- That a model function equals its instruction for every input. The two
  are compared on the inputs `bin/rsa_avx2_equiv_test` runs, on a CPU
  with AVX2 or under QEMU.
- That the C over the model computes what the Lean model computes for
  every input. `bin/diff_rsa_avx2` compares them on samples.
- That no sum wraps at 19 to 38 groups in the C. CBMC proves it at 2 and
  3, and Lean proves the lanes' bound on its model of the product at
  every count the C takes.
- Anything about time. None is claimed: the inputs are public, and the
  bit states presence alone.
- The CA client's CertificateVerify under `TRUST=ca-rsa`, as for the
  IFMA kernel.

### The radix-2^64 X25519 field

`x25519_adx.c` keeps an element as four 64-bit words, a value below
2^256 that is not reduced modulo p, and adds what passes 2^256 back in at
word 0 times 38 (decision 165). Its five operations are assembly, and
`test/x25519_adx_model.h` writes the same words in portable C. The four
CBMC lines in [x25519_adx](#x25519_adx) prove that the model and the C
around it wrap no word and stay inside their arrays on any words. They
prove no value.

[`spec/lean/Spec/X25519Adx.lean`](../spec/lean/Spec/X25519Adx.lean)
models each operation from the C, one element in a natural number, and
proves that:

- the fold by 38 of four words below 2^256 and a carry c with
  38 (c + 1) ≤ 2^256 is below 2^256, and below 38 (c + 1) when the sum
  passes 2^256, so the add of 38 to word 0 carries out of no word;
- the fold keeps the value modulo p;
- the product, the sum, the difference and the product by 121666 take
  elements below 2^256 to an element below 2^256, with the right value
  modulo p;
- `adx_reduce` writes a mod p for every a below 2^256.

`bin/diff_x25519_adx`, in `make diff`, holds the C over the model to the
spec's operations in 101,721 comparisons: each operation and the final
reduction on every pair of elements built from the edge words, then on
20,000 random pairs, and 1,000 shared secrets against
`spec/lean/Spec/X25519.lean`'s ladder.

What none of this shows:

- That the assembly writes the model's words for every input.
  `bin/x25519_adx_equiv_test` compares the two on a CPU with BMI2 and
  ADX, or under QEMU.
- That the C over the model computes what the Lean model computes for
  every input. `bin/diff_x25519_adx` compares them on samples.
- Anything about time. INV-16's branch counts and the volatile read in
  `adx_cswap` hold the ladder to no jump on a secret (decision 125).

### The x86-64 P-256 field

`p256_adx_asm.h` computes the eight words of a product or a square and
reduces them in the same statement: four rounds, each of which adds a
multiple of p that clears one word, then one subtraction of p (decision
171). `test/p256_adx_model.h` writes the same words in portable C. The
three CBMC lines in [p256_adx](#p256_adx) prove that the model wraps no
word and stays inside its arrays on any words, and that its final
subtraction is `p256_wide_fe_reduce_once`'s.

[`spec/lean/Spec/P256Adx.lean`](../spec/lean/Spec/P256Adx.lean) models
the reduction from the C, the eight words in a natural number, and
proves that:

- a round adds u (p + 1) at its word and changes no word up to it;
- after the four rounds the value above word 3, times 2^256, is
  T + p L, where L is the number the four values of u spell;
- for T below p 2^256, which every product of two elements below p is,
  the result is below p and is T 2^(-256) modulo p.

`bin/diff_p256_adx`, in `make diff`, holds the C over the model to the
spec in 60,339 comparisons: the product and the square on every pair of
edge elements and on 20,000 random pairs below p, and the reduction
alone on 20,000 random eight-word values below p 2^256.

What none of this shows:

- That the assembly writes the model's words for every input.
  `bin/p256_adx_equiv_test` compares the two on a CPU with BMI2 and ADX,
  or under QEMU.
- That the C over the model computes what the Lean model computes for
  every input. `bin/diff_p256_adx` compares them on samples.
- Anything about time. No instruction of the assembly branches, its
  final choice is CMOVC on a borrow, and INV-16's branch counts hold the
  copy of the point files to the wide files' counts.

### The arm64 P-256 field

`p256_arm64_asm.h` computes the eight words of a product or a square and
reduces them in the same statement, with the rows of
`p256_wide_mul_row`, the products of `p256_wide_sqr_product` and the
rounds and subtraction of [the x86-64 P-256
field](#the-x86-64-p-256-field) (decision 215). The statements take
every word in a register and give every word in a register.
`test/p256_arm64_model.h` writes the same words in portable C: it calls
the two wide steps and `model_reduce` itself. The two CBMC lines in
[p256_arm64](#p256_arm64) prove that the model wraps no word and stays
inside its arrays on any words.

`model_reduce` is the reduction `spec/lean/Spec/P256Adx.lean` models, so
its theorems hold of this model: the result is below p and is
a b 2^(-256) modulo p for every pair of elements below p.
`bin/diff_p256_arm64`, in `make diff`, holds the C over the model to the
spec's `mulMont` in 40,339 comparisons: the product and the square on
every pair of edge elements and on 20,000 random pairs below p.

What none of this shows:

- That the assembly writes the model's words for every input.
  `bin/p256_arm64_equiv_test` compares the two on arm64, on edge elements
  and 200,000 random pairs, and under `qemu-aarch64` in the qemu lane.
- That the C over the model computes what the Lean model computes for
  every input. `bin/diff_p256_arm64` compares them on samples.
- Anything about time. No instruction of the assembly branches, its
  final choice is CSEL on a borrow, and INV-16's branch counts hold the
  copy of the point files to the wide files' counts, but for one more
  branch in the verifier's `p256_arm64_jacobian_double_mul`, which reads
  public digits (decision 215).

### The host object's description of the CPU

On arm64 and x86-64 a `TRUST=webpki` client, `ROLE=server` and
`ROLE=both` build a host object, `-DCH_CPU_RUNTIME`, whose sessions take
the caller's description of its CPU in `ch_cfg.cpu` (decision 89).
Twelve harnesses compile the define, each named in its own entry above.
One of them, `quic_config_webpki_suite`, proves that `ch_quic_init`'s
configuration check returns `CH_OK` only for a field `cpu_bits_ok`
admits ([quic_config_webpki](#quic_config_webpki)). No harness drives the
other init calls or `ch_srv_check`, so no proof covers the rule at those
calls. Tests hold it at every one:

- `bin/tcp_blocking_loop_host`, `bin/tcp_nonblocking_loop_host`,
  `bin/quic_loop_host` and `bin/webpki_session_host`, in `make check`,
  compile their loop or session as a host object and run every case with
  both ends' fields set. Their rows refuse 0, every defined bit but
  `CH_CPU_PROBED`, a bit no architecture defines and, on arm64, each
  x86-64 bit, at every init call and `ch_srv_check`, and take the probe's
  bit alone and every bit the architecture defines.
- `test/host-builds.sh` holds the host test in `cpu_cfg.h`, the Makefile
  and `build.zig` against this host's compiler and the pinned clang's
  cross targets, and `lint-trust-separation` holds which products build
  the host object.

### The subjectAltName walk against a full-length hostname

`webpki_name` proves the `TRUST=webpki` per-entry dNSName compare with
the host at its real 253-byte bound and the presented name at 1024
bytes. `webpki_san` proves the walk over a whole GeneralNames with a
host of at most 16 bytes. One formula holding both wrote a 7.9 GB CNF at
a 64-byte GeneralNames, because every entry of the walk repeats the
compare against the whole host. No proof covers the two together.

The argument that they compose is that the walk passes host and
host_len to the compare without change and reads no byte of host. That
is a fact about a twenty-line function, checked by reading, not by a
solver. `test/diff_webpki.h` adds evidence: it compares the walk with
the Lean model over hosts and presented names drawn from the seven-byte
alphabet that file names.

The clock packer's order, a later clock never packing lower, has the
same kind of evidence: `Spec.WebpkiTime.packSeconds_mono` and the same
differential, as the [webpki_time](#webpki_time) entry says.

### The extension walk over a full-size extensions field

The `TRUST=webpki` pieces that read one element are proved at the real
1024-byte bound. A proof that composes them unrolls every reader below
it, because a harness cannot replace the walk's statics with their
contracts: `webpki_ext_one` judges one Extension of at most 96 bytes,
and `webpki_ext_walk` walks a field of at most 48 bytes. The S3 leaf's
subjectAltName Extension alone is 653 bytes.

The argument for any length is induction over the per-element contracts
the pieces prove (the position moving forward and never past the end,
with err clear), checked by reading. `webpki_ext_walk` also starts its
reader at the buffer's first byte, where `webpki_parse_certificate`
hands it a reader in the middle of the TBS; the walk reads its bytes
only through rbuf, which reads at `p + off` either way. `webpki_cert`
stubs the walk to the contract `webpki_ext_walk` proves, so the
certificate parser inherits both gaps.

`test/webpki_cert_test.c` and `test/diff_webpki_cert.h` add evidence:
every corpus and captured certificate, boundary mutants at each cap,
single-byte changes and random extension lists, against the Lean model.

### Which chains the TRUST=webpki walk accepts

`webpki_chain` proves the walk memory-safe and UB-free over any entry
list and any anchors, and proves the shape of what it returns. But its
stubs for `webpki_verify` and `webpki_match_san` answer an unconstrained
verdict, so the formula says nothing about which chains end in
`CH_OK`. Putting the real verifiers in the formula would put an RSA and
two ECDSA verifications inside it, which no harness in this tree
converges on.

`Spec.Webpki.verifyChain_ok` states the property instead, and Lean's
kernel checks that proof. An accepted chain has a verified signature
path to an anchor, and its leaf matched the caller's hostname through a
dNSName of its own subjectAltName. Every step of the path is:

- parsed under the issuer arm;
- covering the clock;
- named by the certificate below it;
- inside its own pathLenConstraint.

`test/webpki_chain_test.c` and `test/diff_webpki_chain.h` add evidence
at the bytes: the 25 minted chains, the 5 captured ones, and their
clock, hostname, anchor, entry and byte mutations. No cap bounds the
anchor count (decision 131). So each row also runs under 40 anchors, its
own after decoys, and the anchor that verifies sits past index 12.

### The quality of the random bytes

This rests on nothing here at all. The source, `ch_rand_bytes` or
under `RAND=session` each session's `cfg.rand_bytes`, is the image's to
supply, and no check in a library can grade it: a weak generator
completes the handshake, sends a key share that looks uniform on the
wire, and returns `CH_OK`.

Two things narrow the gap, and neither closes it:

- The build makes the choice explicit instead of silent: `RAND=extern`,
  `RAND=drbg` or `RAND=session`, with no default.
- Every draw site INV-4 lists refuses an all-zero draw, which catches a
  source that returned without writing.

What the tests do show is where the bytes come from. Under
`RAND=session` the loop tests count every draw against the source its
session names, and replay a connection byte for byte from two seeds
(INV-4).

A weak generator passes both. [`docs/entropy.md`](entropy.md) covers the
rest.

### The OpenSSL API

The layer in `openssl/` is no part of the library object, and no proof
on this page covers it ([openssl.md](openssl.md), docs/decisions.md
256). It carries no CBMC harness and no Lean model. It holds no TLS
rule and parses no byte that a peer sent, but the ALPN list that
`SSL_select_next_proto` walks for a server's callback: it moves bytes between a
program's BIOs and chapulin's calls, and those calls keep their proofs.
What holds the layer is tests:

- `test/openssl_api_test.c` makes the calls a program makes, at both
  lines of the API, under a counting allocator that requires each block
  to come back. `make check` runs it.
- `test/openssl-api.sh` compiles the layer's headers beside OpenSSL's
  own, builds OpenSSL's demo programs against the layer with no edit,
  and runs them against OpenSSL's and Go's peers. `make check-slow`
  runs it.
- `make san-check` runs `san-openssl-api`: the first test again, with
  every source of the layer under the address and undefined-behavior
  sanitizers, at both lines.
- The 492 mutants of INV-82 each fail one of the first two, and the 7
  mutants of INV-96 each fail the first.

The layer's memory safety rests on those tests alone.

## More evidence on every push

Three more suites run on every push and add evidence rather than proof.

### Wycheproof

[Wycheproof](https://github.com/C2SP/wycheproof)'s attack-derived cases
(`make wycheproof`), 7,036 across:

- x25519, ECDH over P-256, and in the host binary ECDH over P-521
  (decision 261);
- ChaCha20-Poly1305, AES-128-GCM and AES-256-GCM;
- ChaCha20 at block counters next to 2^32 - 1: the 11 valid cases of
  `chacha20_counter_test.json`'s ChaCha20-IETF group, the keystream of
  the last blocks a 32-bit counter names. Its 3 other cases ask for a
  refusal before the counter wraps. `chacha20_xor` returns nothing: its
  callers bound the length, since a record or a packet is under 2^16
  bytes and its counter starts at 0 or 1. So those 3 do not run, and the
  28 XChaCha20 cases have no call here: `xchacha20.h` exports the AEADs
  alone (decision 362);
- HKDF-SHA256, HMAC-SHA256, HKDF-SHA384 and HMAC-SHA384;
- ECDSA over P-256 and P-384, at every digest length a certificate
  signature can pair with either curve;
- RSA-PSS and RSA PKCS#1 v1.5 verification, up to RSA-4096, and
  RSA-PSS signing;
- ML-KEM-768;
- ML-DSA-87 verification: the 241 cases of the verify suite, every one,
  and the 156 valid signatures of the two signing suites, 27 of them by
  mu alone (decision 154).

`bin/wycheproof_mldsa_sign_test` holds the test-only ML-DSA-87 signer,
`test/mldsa_sign.c`, to the 92 valid cases of the seeded signing suite:
for each one the signer's public key and signature match Wycheproof's
byte for byte, and `mldsa87_verify` accepts the signature. The mock
servers of the `PROFILE=cnsa2` tests sign with that signer, so their
CertificateVerify and their certificates carry FIPS 204's signatures
(decision 157). No library source calls the signer, and the 7,036 do
not count its cases.

`bin/wycheproof_mldsa_library_test` holds the library's ML-DSA-87
signer, `mldsa_signer.c`, to every case of both signing suites, 165 in
all: 156 valid ones and nine a signer must refuse. A seeded case expands
its seed with `mldsa87_keygen` and requires the suite's public key, and
an unseeded case takes the suite's expanded key. Every valid case signs
byte for byte: a hedged one through `mldsa87_sign`, a deterministic one
through the test entry `mldsa87_sign_any_rnd`, and one by mu through
`mldsa87_sign_mu`. Every invalid case returns 0 with sig zeroed: a
context of 256 bytes, a key of 4,895 or 4,897 bytes, and a key whose s1
or s2 is out of range. The seeded suite's seeds of 0, 31 and 33 bytes go
to `x509_pem_read_mldsa87_pkcs8` in a seed form of that length, which
refuses each. The binary runs again over ct.h's 16x16 decomposition in
`ct-widemul-check` (decision 159). These cases are not in the 7,036
either.

`bin/wycheproof_ed25519_test` holds the DNSSEC Ed25519 check,
algorithm 15, to every case of `ed25519_test.json`, 210 in all: 117
valid, 64 invalid, and 29 that Wycheproof leaves to the implementation.
Each case runs through the public calls a validator
makes, `ch_dnssec_hash_init` with the key and the signature, an update
with the message, `ch_dnssec_hash_final` and `ch_dnssec_verify`, in a
host object with `CH_DNSSEC`, under the portable cpu value and under the
host's hash bits (decision 330). Every valid case verifies and no invalid
one does (decision 169). The 29 are 8 signatures under a small-order key
and 21 under a key outside the subgroup of prime order, and the check
refuses each (decision 227). `test/gen_wycheproof_ed25519.py` stops on
such a case with any other flag, so a new kind of case gets a rule before
it gets a verdict. These cases are not in the 7,036 either.

`bin/wycheproof_jws_test` holds `ch_jws_verify` to five suites, in a
host object with `CH_JWS` (decision 221), under each cpu value that
picks another path on the CPU that runs it (decision 327). They are 1,248 signature
cases: `ecdsa_secp256r1_sha256_p1363_test.json` under ES256, 262 cases
with the signature as R then S; the three
`rsa_signature_*_sha256_test.json` suites under RS256, 776 cases; and
`ed25519_test.json` under EdDSA, 210 cases. 314 are valid and 902
invalid, and the call refuses the 32 that Wycheproof leaves to the
implementation. And they are 359 whole tokens of
`json_web_signature_test.json`, which the test checks as a caller does:
`test/gen_wycheproof_jws.py` checks the JWK and the token's header, and
the test splits the token, decodes its signature with
`ch_base64url_decode` and calls `ch_jws_verify`. 213 of the tokens carry
an RS256 signature whose PKCS #1 padding was changed, and none
verifies. The script refuses 78 tokens for the JWK or the header before
any C call: a key registered for encryption, a key registered for an
algorithm with no call, or a header that names another algorithm. 24
true signatures of PS256, PS384, PS512, RS384 or RS512 do not verify as
RS256. 42 tokens under an HMAC secret or a P-521 key have no form the
call takes, and do not run. None of these cases is in the 7,036.

`bin/wycheproof_jws_sign_test` holds `ch_jws_sign` to the suites that
carry private keys, in a host object with `CH_JWS` and a server role
(decision 223). The SHA-256 groups of the five
`rsa_pkcs1_*_sig_gen_test.json` suites give 44 cases. The call writes the
24 signatures of the 2048-, 3072- and 4096-bit keys byte for byte. It
refuses the other 20 and writes no byte: 17 under a key of 1024 or 1536
bits, and 3 under a longer key with the public exponent 3. The valid
tokens of `json_web_signature_test.json` under a private JWK that a
caller signs RS256 or ES256 with give 9 more. The call writes the 7 RS256
signatures byte for byte, and its 2 ES256 signatures verify under the
JWK's public key. 37 valid tokens under any other JWK do not run. The
test runs once under each `ch_cfg.cpu` value that picks another signer.
`ed25519_test.json` holds public keys alone, so the EdDSA signer rests on
RFC 8032's vectors in `bin/jws_sign_test`. None of these cases is in the
7,036.

`bin/wycheproof_scram_test` holds `ch_pbkdf2_hmac_sha256` to the 60
keys of `pbkdf2_hmacsha256_test.json`, of up to 80,000 iterations, in a
host object with `CH_SCRAM` and `CH_HASH` (decisions 222 and 330). It
runs each under `CH_CPU_PROBED` and under the bits the CPU has.
`ch_ct_compare` makes each compare. The Wycheproof hash test, below,
holds SCRAM's HMAC to `hmac_sha256_test.json`. Wycheproof has no suite
for SHA-256 alone, for base64 or for the tls-server-end-point value.
None of these cases is in the 7,036.

The Wycheproof hash test holds `ch_hmac` to every case of
`hmac_sha256_test.json`, `hmac_sha384_test.json` and
`hmac_sha512_test.json`, 174 each, 66 valid and 108 invalid, and
`ch_hkdf_extract` with `ch_hkdf_expand` to the 252 cases of the three
`hkdf_` suites, of which 9 ask for more than 255 blocks and must be
refused (decision 246). It runs each under `CH_CPU_PROBED` and under the
bits the CPU has, in a host object with `CH_HASH`. None of these cases is
in the 7,036.

The Wycheproof XChaCha20-Poly1305 test holds two calls of `xchacha20.h` to
the 306 cases of `xchacha20_poly1305_test.json` whose nonce is 24 bytes
(decision 362). A valid case must open and seal to the suite's bytes, and
an invalid one must do neither. The suite's 9 other cases have a nonce of
another length, which the calls cannot be given. It runs each under
`CH_CPU_PROBED` and under the bits the CPU has. None of these cases is in
the 7,036.

ML-KEM-1024's three suites, 511 cases, run in a binary of their own,
`bin/wycheproof_mlkem1024_test`, built under `-DCH_MLKEM_1024` with the
same runners (decision 150), and once more on an object that runs both
ranks, `bin/wycheproof_mlkem1024_two_ranks_test` (decision 177). The
7,036 do not count them. They run in each lane that
builds `test/wycheproof_test.c`: the device object, the host object under
both values of the multiply bit, the decomposed multiply, the sanitizers
on both objects, and the cross-compiled lane.

`make check` fails when that total differs from the sum of the vectors
`make wycheproof` generates (`tools/wycheproof-total.py`).

The x25519 suite's 518 cases run a second time over the wide X25519
field, in the host Wycheproof test's runs with the multiply bit. The
ChaCha20-Poly1305 suite's 316 cases run over the vector ChaCha20 in
every run of that test, and over the vector Poly1305 in its runs with the
multiply bit.

The HMAC-SHA256 suite calls `hmac_sha256` directly. So the MAC that
Finished, the binders, the QUIC Retry token, the HelloRetryRequest
cookie and the webpki ticket binding compute is tested on its own and
not only through HKDF.

The same lane signs every P-256 message in that corpus with `p256_sign`
and hands the result to `p256_ecdsa_verify`, which shares no arithmetic
with the signer. Wycheproof publishes no ECDSA signing vectors, so the
signer's known answers are RFC 6979 A.2.5 and Python's integers in
`test/p256_sign_test.c`.

Wycheproof tests no plain hash, so SHA-384 and SHA-512 rest on the
FIPS 180-4 examples and RFC 6234 §8.5 in `test/sha512_test.c`, with the
padding and block boundaries of the 128-byte block checked either side.

### Sanitizers

AddressSanitizer and UndefinedBehaviorSanitizer run over the
deterministic suites that `make san-check` lists, with a committed
canary proving the sanitizer is armed. The lane compiles each suite from
the variable the suite's own rule reads, which `make check` builds, so a
source the suite comes to need fails check before it fails the lane
(INV-40).

The lane ends with `make san-tcp-nonblocking`: the `tcp-nonblocking`
loops, whose sessions open and seal each record in the caller's storage
(docs/decisions.md 247 and 248). It runs seven binaries:

- `tcp_nonblocking_loop_test`, every call of the transport on both
  roles;
- `tcp_nonblocking_loop_session`, the `KEX=pq` client under
  `RAND=session`;
- `srv_tcp_nonblocking_test`, the `ROLE=server` object alone;
- `webpki_loop_tx_record`, the `TRUST=webpki` loop with records of
  16 KiB;
- `tcp_nonblocking_loop_host`, the loop on a host object's vector paths;
- `record_in_place_test`, every AEAD path that opens a record in place
  under each `ch_cfg.cpu` value the CPU holds;
- `webpki_loop_aes`, the `TRUST=webpki` loop under the AES-GCM suites.

The last three run where the compiler passes the host test.
`test/tcp_nonblocking_exact_fit_tests.h` gives each in-place call heap
buffers of the exact length of its bytes: a whole record, each prefix of
a record, a message in parts, a failed record, a write of one to three
records with its side, and the three alert records. AddressSanitizer
then stops the binary at the first byte a call reads or writes past
them. A canary after a longer buffer, which the other tests use, shows a
write alone. The lane does not run the QUIC loops or the blocking loops.

### Line coverage

Line coverage is measured in CI, and the job fails below the Makefile's
`COVERAGE_FLOOR`.

## The differential oracle

[`spec/lean/`](../spec/lean/) is an executable
[Lean 4](https://lean-lang.org/) specification of everything chapulin
computes:

- SHA-256, SHA-384 and SHA-512, SHA-3 and both SHAKE XOFs;
- ML-KEM-768 and ML-KEM-1024;
- HKDF and the key schedule;
- ChaCha20, Poly1305 and the AEAD;
- the DRBG;
- record framing;
- x25519;
- the AES-128 and AES-256 forward cipher of FIPS 197, AEAD_AES_128_GCM,
  AEAD_AES_256_GCM and the GHASH under them (NIST SP 800-38D);
- the QUIC packet protection keys of a `TRANSPORT=quic-nonblocking`
  build in QUIC version 1 and version 2 (RFC 9001, RFC 9369): the
  Initial keys, the keys a traffic secret derives, the key update, and
  the Retry integrity tag;
- P-256 and RSA-PSS, and the doubling and the incomplete addition a host
  object's P-256 runs;
- the grammar of the four handshake messages a server sends;
- the content a server's CertificateVerify signs (RFC 9846 §4.5.2),
  which the driver hashes under the signature scheme and compares with
  the digest `hsa_hash_signed_content` writes;
- the provisioning path: RFC 7468 armour with RFC 4648 base64, and the
  certificate walk that turns one PEM block into the key bytes a pin
  slot takes;
- the ca modes' revocation epoch;
- for `TRUST=webpki`, the public-key and signature-algorithm readers,
  the certificate signature verify over RSA PKCS#1 v1.5, P-256 and
  P-384, the one-certificate parser with its extension walk, the Time
  reader, hostname matching, the chain walk, and SPKI pins with RFC 7250
  raw public keys;
- the plaintext `ch_writable_len` lets one `ch_write` seal into `cap`
  bytes of records.

It follows the RFC text and never the C, because a differential oracle
only works when a shared misreading cannot make both sides agree. There
are five exceptions. `Spec/TlsWrite.lean` models `ch_writable_len` from
`tls_write.c` line by line: its theorems bound that code's own
intermediate values, which no RFC states. `Spec/P256WidePoint.lean`
models `p256_wide_point_add_affine_incomplete`, the Jacobian doubling,
the incomplete Jacobian addition and the two conversions the same way:
its theorems say what that code's steps compute, and no standard states
those steps. `Spec/P256WideInverse.lean` models the rounds of
`p256_wide_inverse.c`, whose bound no standard states either.
`Spec/RsaIfma.lean` and `Spec/Poly1305Ifma.lean` model the AVX-512 IFMA
kernels of `rsa_ifma.c` and `poly1305_ifma.c` the same way.
[`spec/lean/CONTRACT.md`](../spec/lean/CONTRACT.md) says why that is
safe.

### What `make diff` runs

`make diff` builds the spec, runs its selftests, and then drives
comparisons between the C and the spec over a pipe, from a fixed seed:

1. 22,034 random-input comparisons, the SHA-384 rows of HMAC, HKDF,
   `expand_label` and the key schedule included, 406 rows of the
   CertificateVerify signed content, and 791 rows of `ch_writable_len`'s
   arithmetic.
2. The `TRANSPORT=quic-nonblocking` rows, 1,095 over the AES-128 and
   AES-256 blocks, AES-128-GCM, AES-256-GCM and GHASH, and in both QUIC
   versions the Initial keys at every connection ID length for both
   endpoints, 40 traffic secrets' packet keys, 40 key updates and the
   Retry tag at every pseudo-packet length up to 80 bytes, three times:
   - under the build's `AES` value;
   - in a QUIC host object, on the instructions and the carry-less
     multiply, where the compiler passes the host test;
   - under `AES=extern`, through the stand-in hook
     `test/aes_extern_hook.c`.
3. The x25519 rows, ten times over the wide X25519 field, 1,501
   comparisons, where the compiler passes the host test. The spec
   computes over natural numbers mod p, so one model serves both fields.
4. The wide P-256 rows, 4,427 comparisons, where the compiler
   passes the host test: 25 key generations, signatures and key
   exchanges through `p256_ecdh_keygen`, `p256_sign` and `p256_ecdh`
   under each answer, so the wide P-256 files and the 32-bit files each
   answer the spec. The key generation must write the spec's public
   key. The spec's verifier must accept the signature and refuse it for
   a hash with one byte changed. r and s from `p256_sign` and from
   `p256_sign_hedged` must be the spec's, from the nonces
   `spec/lean/Spec/P256Nonce.lean` derives (decision 153). The key
   exchange with the spec's point
   b G must give the X coordinate of the spec's (a b) G. Then 75
   incomplete mixed additions through
   `p256_wide_point_add_affine_incomplete` against
   `Spec/P256WidePoint.lean`'s `addAffineIncomplete`, coordinate for
   coordinate: 25 on random coordinates, 25 at Z = 0, and 25 at Z = 1
   with the two x equal. Then the key exchange's routines against the
   model's: 50 conversions to Jacobian coordinates, 25 on random
   coordinates and 25 at Z = 0; 75 conversions back, the same and 25 at
   Z = 0 with Y = 0; 125 doublings, 25 on random coordinates and 25 each
   where Z, Y, X - Z^2 and X + Z^2 is zero; and 125 incomplete
   additions, 25 on random coordinates, 25 each at Z1 = 0 and at Z2 = 0,
   25 with the same x and Z, and 25 on one point twice; and 75 incomplete
   mixed Jacobian additions through
   `p256_wide_point_add_jacobian_affine_incomplete` against
   `addJacobianAffineIncomplete`: 25 on random coordinates, 25 at Z1 = 0,
   and 25 at Z1 = 1 with the two x equal. Then 1,838
   inverses through `p256_wide_inverse` against `Spec/P256WideInverse.lean`'s
   `inverse`, 919 at the field prime and 919 at the group order: 0 to 3
   and m - 1 to m - 3, every power of two and every power of two less one
   below 2^256, and 200 random values below m, each whole and cut to a
   random length. Each runs with the answer apart from y and over it.
   Then the same 1,838 through `p256_wide_inverse_public` against
   `inversePublic`. Then `bin/diff_p521`'s 159 comparisons of
   secp521r1's key exchange against `spec/lean/Spec/P521.lean`, under
   each answer (docs/decisions.md 261): 12 key generations and 12 key
   exchanges, each exchange again with a point off the curve and with a
   compressed point's tag, then the scalars 1, n − 1, 0, n and 15 with one
   bit set, and X + p, which both sides must refuse.
5. The PEM rows, 6,918 comparisons from the fixed seed, of which 1,810
   are acceptances. `bin/diff_pem_files` holds `pem.c`'s five labels,
   `pem_blocks.c`'s two text rules, `x509_pem.c`'s readers and
   `pem_files.c`'s chain, key and bundle calls to `Spec/PemBlocks.lean`
   and `Spec/PemFiles.lean`. `ch_crls_from_pem` has no row: it reads its
   blocks with `pem_blocks_next`, which the rows hold, and each CRL with
   `webpki_crl.c`, which no Lean module models
   ([webpki_crl](#webpki_crl)). It runs them over random parts, each broken one
   rule at a time and at random, under random buffers. Each limit runs at
   its last admitted value and one past it. The limits are the caller's
   DER buffer and entries, a chain's 255 certificates, and the key file's
   text cap.
   Half of the key files carry an EC PARAMETERS block, whole or broken.
   A bundle's anchors reply with each Name and key apart. The key rows
   take their point from `p256_ecdh_keygen`, and the spec takes its own
   from `Spec.P256.pubKey?`. Each key row runs again with a NULL leaf,
   which the spec reads with `keyAlone?` (docs/decisions.md 275).
6. The AVX-512 IFMA rows, where the compiler passes the host test, on
   each kernel's text compiled over its lane model: `bin/diff_rsa_ifma`'s
   ([The AVX-512 IFMA public operation](#the-avx-512-ifma-public-operation)),
   and `bin/diff_poly1305_ifma`'s 4,001, which hold `compute_powers` and
   a group step to `Spec/Poly1305Ifma.lean` digit for digit
   ([The AVX-512 IFMA Poly1305](#the-avx-512-ifma-poly1305)).
7. The ML-KEM-1024 rows, 149 comparisons a run: `bin/diff_mlkem1024`
   runs `test/diff_mlkem.h`'s keygen, encaps and decaps rows over
   `mlkem.c` under `-DCH_MLKEM_1024` against `Spec/MlKem.lean` at its
   `ml1024` parameter set, the tampered ciphertext and the refused key
   among them (decision 150).
8. The ML-DSA-87 rows, 32 comparisons a run: `bin/diff_mldsa` holds
   `mldsa87_challenge` to `Spec/MlDsa.lean` on random keys, mu and
   signatures with well-formed hints, then with one hint encoding or one
   z coefficient out of range, and `mldsa87_verify` on signatures valid
   by construction, with one bit flipped, and at contexts of 255 and 256
   bytes (decision 154). Nine rows hold the signer to the model of
   signing: sk and pk from three random seeds, a signature under each,
   one with rnd of zero bytes, one from mu, and a context of 256 bytes
   and a key out of range, which both sides refuse (decision 159).
9. The ML-DSA-87 certificate rows, 27 comparisons a run:
   `bin/diff_x509_mldsa` holds `x509_verify_leaf` under
   `-DCH_PIN_MLDSA -DCH_TRUST_CA` to `Spec.X509`'s `parse .mldsa`, whose
   signature check is `Spec.MlDsa.verify` under the empty context. The C
   test signer makes every certificate with fresh keys a run, because the
   spec signs no ML-DSA-87 certificate. The rows are a leaf alone and a
   leaf under an intermediate, each under the root and under a stranger;
   a third entry; an intermediate with the leaf's extensions; ML-DSA-65's
   identifier and NULL parameters in each identifier; a key and a
   signature one byte short and long; a certificate at `CH_X509_MAX` and
   one byte over; and eight random byte flips. Two more rows hold
   `hsa_signed_content` to `verifyContent` at both transcript hash
   lengths (decision 157). `inv61-mldsa-signed-span-short` fails it.
10. The rows of a server's client authentication under a CA key or
    pins, 5,433 comparisons from the fixed seed (decision 257).
    `bin/diff_x509_client` holds three calls to `Spec/X509Client.lean`:
    `x509_client_read_leaf` to `readLeaf` in 2,116 rows,
    `x509_client_read_key` to `readKey` in 1,216, and
    `srv_client_device_verify_chain` to `verify` in 2,100, of which a
    pin passes 931 and the CA key 92. A row frames one to three of the
    16 certificates of `test/x509_client_vectors.h` as a list. Half of
    the rows then break the list: a bit changed, the list cut, bytes
    after it, an entry with extensions, or an entry with no certificate.
    A verdict row draws up to three pins and one of four CA keys or
    none, and 600 of them change one bit of a leaf's
    SubjectPublicKeyInfo and pin the result. An accepted row compares
    which of the two matched, the pin's index or the count of entries,
    the key, and the hash the session reports. A refused row takes the
    refusal's name from the spec and holds the C's code and alert to it,
    because the verifier under the CA key chooses among several alerts
    and `Spec.X509.parse` gives none. The run fails when a verdict or a
    refusal of the spec's has no row.
11. The rows of the device arm in the server of `PROFILE=cnsa2`, 241
    comparisons from the fixed seed (decision 257).
    `bin/diff_srv_client_mldsa` holds `srv_client_device_verify_chain`,
    over the real readers and the real verifier, to
    `Spec/X509Client.lean`'s `verifyMldsa` through the oracle's
    `x509client_verify_mldsa`. A pin passes 41 rows, the CA key 14, and
    185 are refused. The test-only signer makes each certificate with
    fresh keys a run. A row is one of eight shapes: a client's leaf
    alone, a leaf under an intermediate, a server's leaf, a key one byte
    short and one byte long, ML-DSA-65's identifier, a second entry that
    is no certificate, and three entries. One row in four changes a bit
    of the list. A row draws up to three pins and the root, the
    intermediate, a stranger or no CA key. An accepted row compares
    which of the two matched, the pin's index or the count of entries,
    and the key. A refused row holds the C's code and alert to the
    refusal's name. `inv86-mldsa-ca-key-asked-before-pins` fails it.
12. The rows of the device arm in a host server under a client's
    ML-DSA-87 key, 421 comparisons from the fixed seed (decision 297).
    `bin/diff_srv_client_mldsa_host` holds
    `srv_client_device_verify_chain`, over the real readers and the real
    verifiers of a host server object, to `Spec/X509Client.lean`'s
    `verifyHost` through the oracle's `x509client_verify_host`. A pin
    passes 187 rows, the CA key 41, and 192 are refused. The rows draw
    the eight shapes of item 11 from `test/diff_srv_client_mldsa_shapes.h`.
    A pin here is the SHA-256 of a SubjectPublicKeyInfo. A row draws up
    to three pins and the root, the intermediate, a stranger, 64 random
    bytes as a P-256 key, or no CA key. One row in eight cuts the list.
    A second set of rows names the root's key alone over the shapes of a
    chain, and a third changes one bit of the leaf's
    SubjectPublicKeyInfo and pins the result. An accepted row compares
    which of the two matched, the pin's index or the count of entries,
    the key, its algorithm and the hash the session reports. A refused
    row holds the C's code and alert to the refusal's name. The run fails
    when a verdict or a refusal of the spec's has no row, except
    unsupported_extension. `inv05-client-key-mldsa-unread-in-host` fails
    it.

`make diff-ecdsa`, `make diff-pq` and `make diff-webpki` rebuild the
same driver under `TRUST=raw-ecdsa`, `KEX=pq` and `TRUST=webpki`, whose
parsers take other arms, and the nightly runs them. `make diff-webpki`
builds a second binary under `-DCH_SUITE_AES_GCM` at `CH_TX_PT=16384`,
where the AES instructions exist, and only there do the
`ch_writable_len` rows take limits up to 2^14 and cross an AES-GCM
key's KeyUpdate record. Each binary takes about half an hour on a hosted
runner, most of it in the spec's ECDSA checks of the chain rows. So the
nightly runs them as two jobs, `make diff-webpki-portable` and `make
diff-webpki-host`.

The spec depends on Mathlib, so run `lake exe cache get` inside
`spec/lean/` once after clone to download Mathlib's compiled files.
Until then, every spec target stops and names that command.

### Rows where the C answers first

Some rows are signatures the spec mints and the C must accept. The spec
holds the private keys and signs, and the C, which can only verify,
must accept every genuine signature and reject every mutated one.

About 730 rows feed the certificate parser generated DER: uniform
bytes, edits at random TLV sites, and leaves the spec re-signs. Nobody
knows those answers in advance, so the C answers first and the spec
must reproduce it. The provisioning rows work the same way, on
certificates the spec mints and the driver armours at every line width
the decoder admits.

Under `make diff`, 6,898 rows feed the `TRUST=webpki` certificate
parser: 4,282 from every corpus and captured certificate under both
arms and single-byte changes of them, and 2,616 random extension lists
inside one corpus certificate. Each reply
carries every field's offset into the certificate, so the C's pointers
are compared, not only its verdict.

### Theorems about the spec

The spec also carries theorems about itself, so an agreement between C
and spec transfers a proven fact rather than a matching answer. The
theorems constrain the model, not the C: they stop a spec regression
from quietly weakening the oracle.
[`spec/lean/CONTRACT.md`](../spec/lean/CONTRACT.md) lists them.

## Message sequences

The state machine gets the same treatment one level up.
[`spec/lean/Spec/Handshake.lean`](../spec/lean/Spec/Handshake.lean)
models the message-ordering rules as a step function, and
[`test/handshake_sequence_test.c`](../test/handshake_sequence_test.c)
enumerates every server message sequence the model admits: all eleven
letters to depth 5 in both modes, and the seven handshake letters to
depth 7 under a pinned key and to depth 6 under a PSK, 1,452,369 in all.
A pinned flight holds at most seven messages since the client took the
CertificateRequest, so depth 7 reaches every one (docs/decisions.md 257).
It renders each as real records over a mock transport, runs the real
client, and requires its verdict to match the model's. The run took 377 s
on 4 shards, where the six letters to depth 6 in both modes took 119 s.
[`test/handshake_sequence_shards.sh`](../test/handshake_sequence_shards.sh)
splits the run across N processes, one per core, where process K checks
every sequence whose index is K mod N, and it fails unless the N counts
add up to the whole enumeration.

The worst TLS bugs on record were ordering bugs of exactly this kind:
early-CCS, skipped Finished, the SMACK/FREAK class. Memory-safety proofs
and golden-path end-to-end tests both miss them.

## End-to-end runs

[`test/e2e.sh`](../test/e2e.sh) runs the real thing against real peers:
PSK, ticket resumption, and pinned handshakes on both pinned algorithms,
against OpenSSL 3 and Go, moving application data both ways. The
ca-mode clients run chain handshakes against OpenSSL, including CA slot
rotation.
