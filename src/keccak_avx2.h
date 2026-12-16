// A host object's four-way Keccak on x86-64: Keccak-f[1600] on four states
// at once in 256-bit vectors, lane i of every state in vector i, and the
// start of the four SHAKE128 streams that the entries of ML-KEM's and
// ML-DSA-87's matrices come from. Every x86-64 host object that holds
// either algorithm carries it beside sha3.c. mlkem_avx2.c samples each row
// of ML-KEM's matrix on it, and mldsa_avx2.c up to four entries of a row
// of ML-DSA-87's, for a session whose ch_cfg.cpu holds CH_CPU_AVX2
// (mlkem.h, mldsa_avx2.h, docs/decisions.md 107 and 178). sha3.c stays the
// reference: bin/mlkem_avx2_equiv_test and bin/mldsa_avx2_equiv_test hold
// the streams to it on a CPU that has AVX2, under each form.
//
// The permutation has two forms, and keccak_avx2_permute_cpu below is the
// one branch between them, on the session's ch_cfg.cpu:
//
//   - keccak_avx2_permute, in this file's .c, on AVX2, which every session
//     of the callers above runs where the value does not hold CH_CPU_AVX512;
//   - keccak_avx512_permute, in keccak_avx512.c, the same round on the
//     forms of AVX-512F's VPTERNLOGQ and VPROLQ that AVX-512VL gives the
//     256-bit registers, where the value holds CH_CPU_AVX512, which states
//     AVX-512F, AVX-512BW and AVX-512VL (docs/decisions.md 311).
//
// Its three matrix entries take public input alone. Each matrix comes from
// the seed rho, which the encapsulation key or the ML-DSA-87 public key
// carries in the clear, and from two indices. The 25 lanes of a state and
// the values a round computes from them do not fit in AVX2's 16 vector
// registers, so the compilers keep some in stack slots of their own, which
// no wipe written in C names (docs/decisions.md 99 and 107).
//
// keccak_avx2_shake256 takes secret input: ML-DSA-87's signer squeezes the
// streams of y, s1 and s2 on it, four at a time (mldsa_avx2.h), and
// mlkem_avx2.c the PRF streams of ML-KEM's noise, up to four at a time
// (docs/decisions.md 312). Where the value holds CH_CPU_AVX512 the signer
// squeezes its streams eight at a time on keccak_avx512_shake256_x8, which
// wipes as this entry does (docs/decisions.md 337). After its
// body it wipes the four states, KECCAK_AVX2_BELOW_LEN bytes of the stack
// below the body, and the vector registers: ymm0 to ymm15 with VZEROALL
// after the AVX2 form, and every vector register and k1 to k7 with
// avx512_wipe_registers after the AVX-512VL form, which writes ymm16 to
// ymm31. So no lane stays where the body put it (docs/decisions.md 309 and
// 311). Its instructions are exclusive ORs, AND-NOTs, shifts, rotations and
// byte shuffles by constant masks, the kinds chacha20_avx2.c runs on a key
// under the same bit. ML-KEM's hashes and ML-DSA-87's other hashes stay on
// sha3.c.
//
// Every function in keccak_avx2.c that computes on vectors carries the
// target attribute that turns AVX2 on, as chacha20_avx2.c's do, and every
// function in keccak_avx512.c the one that turns AVX-512F and AVX-512VL on.
// So the object needs no compiler flag and the rest of it runs on any
// x86-64 CPU. chapulin probes no CPU: the caller's bits decide whether
// this runs, and which form.
#ifndef CH_KECCAK_AVX2_H
#define CH_KECCAK_AVX2_H

#include <stddef.h>
#include <stdint.h>

#include "sha3.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include "cpu_cfg.h"

// Four Keccak-f[1600] states: lane i of state k is lane[i][k], so the four
// lanes i sit in one 32-byte vector.
typedef struct {
    _Alignas(32) uint64_t lane[25][4];
} keccak_x4;

// The two forms of Keccak-f[1600] on all four states, after which each
// holds the next SHAKE128_RATE bytes of its stream. The first requires a
// CPU with AVX2, and the second a CPU with AVX-512F and AVX-512VL: on a CPU
// without them the first instruction faults.
void keccak_avx2_permute(keccak_x4 *s);
void keccak_avx512_permute(keccak_x4 *s);

// Eight Keccak-f[1600] states: lane i of state k is lane[i][k], so the eight lanes i sit in one
// 64-byte vector. keccak_avx512.c's eight-way form runs on them, on the 512-bit registers, for
// the entries of ML-DSA-87's matrix A (mldsa_avx2.c, docs/decisions.md 318), whose input is
// public, so no call of theirs wipes them. keccak_avx512_shake256_x8 runs it on the signer's
// secret streams and wipes after it (docs/decisions.md 337).
typedef struct {
    _Alignas(64) uint64_t lane[25][8];
} keccak_x8;

// Keccak-f[1600] on all eight states, the round of keccak_avx512_permute on the 512-bit forms
// of the same instructions.
//
// Requires: a CPU with AVX-512F, which a value with CH_CPU_AVX512 states; on a CPU without it
// the first instruction faults.
void keccak_avx512_permute_x8(keccak_x8 *s);

// keccak_avx2_shake128_start for eight streams: state k absorbs seed || x0[k] || x1[k], and
// keccak_avx512_permute_x8 runs once. The seed and the indices are public.
//
// Requires: a CPU with AVX-512F, as above.
void keccak_avx512_shake128_start_x8(keccak_x8 *s, const uint8_t seed[32], const uint8_t x0[8],
                                     const uint8_t x1[8]);

// keccak_avx2_block for the eight states: the SHAKE128_RATE bytes state k holds, for k from 0
// to 7.
void keccak_avx512_block_x8(uint8_t out[SHAKE128_RATE], const keccak_x8 *s, unsigned k);

// The bytes of stack keccak_avx512_shake256_x8 writes zero over below its frame after its body
// returns: the frames of the body and of every call the body makes lie there
// (docs/decisions.md 337). bin/mldsa_avx2_equiv_test measures their depth and requires it
// inside this length. It also requires a run of zero bytes three quarters of this length long,
// and the wipe of the eight states gives a run of 1,600 bytes. So the length is more than 2,133
// bytes, and a wipe below that did not run shows.
#define KECCAK_AVX512_BELOW_LEN 2304

// keccak_avx2_shake256 for eight streams on the eight-way Keccak: state k absorbs the n bytes
// in[k], for n below SHAKE256_RATE, and out[k] takes the first blocks * SHAKE256_RATE bytes of
// its stream. The input is secret: ML-DSA-87's signer squeezes the streams of y, s1 and s2 on it
// (mldsa_avx2.h, docs/decisions.md 337). Before it returns, the call writes zero over its copy
// of the eight states, over KECCAK_AVX512_BELOW_LEN bytes of the stack below its frame, and over
// every vector register and k1 to k7 (avx512_wipe_registers). The eight inputs may be equal.
//
// Requires: a CPU with AVX-512F, which a value with CH_CPU_AVX512 states; n below
// SHAKE256_RATE; blocks of 1 or more.
void keccak_avx512_shake256_x8(uint8_t *const out[8], size_t blocks, const uint8_t *const in[8],
                               size_t n);

// The body of keccak_avx512_shake256_x8, never inlined, as keccak_avx2_shake256_squeeze is for
// the four-way entry. It wipes nothing. Only keccak_avx512_shake256_x8 calls it in the
// library; test binaries call it by its name.
void keccak_avx512_shake256_squeeze_x8(keccak_x8 *s, uint8_t *const out[8], size_t blocks,
                                       const uint8_t *const in[8], size_t n);

// Whether a session of this value runs the AVX-512VL form: where cpu, the
// session's ch_cfg.cpu, holds CH_CPU_AVX512. The bit states presence alone
// and no timing, as CH_CPU_AVX2 does (cpu_cfg.h).
static inline int keccak_avx2_runs_avx512(uint32_t cpu) {
    return (cpu & CH_CPU_AVX512) != 0;
}

// Keccak-f[1600] on all four states, in the form keccak_avx2_runs_avx512
// picks for cpu: one branch and no function pointer, as keccak_neon.h's
// keccak_neon_permute_cpu does.
//
// Requires: a value that holds CH_CPU_AVX2, which the callers test first.
static inline void keccak_avx2_permute_cpu(keccak_x4 *s, uint32_t cpu) {
    if (keccak_avx2_runs_avx512(cpu)) {
        keccak_avx512_permute(s);
        return;
    }
    keccak_avx2_permute(s);
}

// Starts four SHAKE128 streams (FIPS 202 §6.2): state k absorbs the 34
// bytes seed || x0[k] || x1[k], which one block holds with its padding, and
// the permutation runs in the form cpu picks, so state k holds the first
// SHAKE128_RATE bytes of its stream (keccak_avx2_block). The seed and the
// indices are public.
//
// Requires: a value that holds CH_CPU_AVX2. mlkem.h's and mldsa_avx2.h's
// entries test that bit first; on a CPU without AVX2 the first instruction
// faults.
void keccak_avx2_shake128_start(keccak_x4 *s, const uint8_t seed[32], const uint8_t x0[4],
                                const uint8_t x1[4], uint32_t cpu);

// The SHAKE128_RATE bytes state k holds, lanes 0 to 20, each lane's least
// significant byte first (FIPS 202 §3.1.2), as sha3.c squeezes them. It
// runs no vector instruction, for k from 0 to 3.
void keccak_avx2_block(uint8_t out[SHAKE128_RATE], const keccak_x4 *s, unsigned k);

// The bytes of stack keccak_avx2_shake256 writes zero over below its frame
// after its body returns: the frames of the body and of every call the body
// makes lie there (docs/decisions.md 309). bin/mldsa_avx2_equiv_test
// measures their depth under each form and requires it inside this length.
#define KECCAK_AVX2_BELOW_LEN 2048

// Four SHAKE256 streams (FIPS 202 §6.2) on secret input: state k absorbs
// the n bytes in[k], for n below SHAKE256_RATE, and out[k] takes the first
// blocks * SHAKE256_RATE bytes of its stream, on the form cpu picks. Before
// it returns, the call writes zero over its copy of the four states, over
// KECCAK_AVX2_BELOW_LEN bytes of the stack below its frame, and over the
// vector registers the form wrote: ymm0 to ymm15 (VZEROALL) after the AVX2
// form, and every vector register and k1 to k7 (avx512_wipe_registers)
// after the AVX-512VL form. So no lane, no value of a round and no byte of
// in[k] stays in the stack or in a vector register (docs/decisions.md 309
// and 311). The four inputs may be equal.
//
// Requires: a value that holds CH_CPU_AVX2, as keccak_avx2_shake128_start
// does; n below SHAKE256_RATE; blocks of 1 or more.
void keccak_avx2_shake256(uint8_t *const out[4], size_t blocks, const uint8_t *const in[4],
                          size_t n, uint32_t cpu);

// The body of keccak_avx2_shake256, never inlined, so that its frame and
// the frames of its calls lie under the entry's frame: it writes the four
// absorbed blocks to s, runs the permutation in the form cpu picks and
// writes each block of each stream to out[k]. It wipes nothing. Only
// keccak_avx2_shake256 calls it in the library; test binaries call it by
// its name to measure the depth of its frames and to find what it leaves
// there.
void keccak_avx2_shake256_squeeze(keccak_x4 *s, uint8_t *const out[4], size_t blocks,
                                  const uint8_t *const in[4], size_t n, uint32_t cpu);

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
