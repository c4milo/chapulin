// A host object's multi-state Keccak on arm64: Keccak-f[1600] on two states at once in 128-bit
// NEON vectors, lane i of both states in vector i, and on three states, the pair beside one in
// general registers, with the start of the SHAKE128 streams that three entries of ML-KEM's and
// ML-DSA-87's matrices come from. Every arm64 host object that holds either algorithm carries
// it beside sha3.c, as an x86-64 one carries keccak_avx2.c (docs/decisions.md 107, 178, 198
// and 343). sha3.c stays the reference: bin/keccak_neon_equiv_test holds each stream to it.
//
// Its matrix entries take public input alone. Each matrix comes from the seed rho, which the
// encapsulation key or the ML-DSA-87 public key carries in the clear, and from two indices.
// The 25 lanes of a state and the values a round computes from them fill arm64's 32 vector
// registers, and a compiler may keep some in stack slots of its own, which no wipe written in
// C names (docs/decisions.md 99).
//
// keccak_neon_shake256 takes secret input: ML-DSA-87's signer squeezes the streams of y, s1
// and s2 on it, two at a time, on the SHA-3 instructions alone (mldsa_neon.h). After its body it
// wipes the two states, KECCAK_NEON_BELOW_LEN bytes of the stack below the body, and v0 to v31, so
// no lane stays where the body put it (docs/decisions.md 309). ML-KEM's noise and its hashes, and
// ML-DSA-87's other hashes, stay on sha3.c and sha3_hw.c.
//
// The file holds two forms of the permutation:
//
//   - keccak_neon_permute: plain NEON, which every arm64 CPU has, under any compiler. No
//     caller runs it since docs/decisions.md 309, and it stays the form that
//     bin/keccak_neon_equiv_test holds the other to.
//   - keccak_neon_permute_sha3: the same round on FEAT_SHA3's EOR3, RAX1, XAR and BCAX, where
//     clang compiled the object (CH_KECCAK_INSTRUCTIONS, cpu_cfg.h), for a session whose
//     ch_cfg.cpu holds CH_CPU_CONSTANT_TIME_SHA3. For the matrix entries the input is public,
//     and the bit states only that the CPU has the instructions. For keccak_neon_shake256 the
//     bit also states their timing, as it does for sha3_hw.c.
//
// The two matrices run on keccak_neon_permute_x3, and the pair on the SHA-3 instructions runs
// the signer's secret streams alone. No library call runs the plain form: on plain NEON a state
// takes more time than one state in general registers, 339 ns against 254 ns on an Arm Neoverse
// N2 (docs/decisions.md 309).
//
// keccak_neon_runs_sha3 is the one test that picks between the two forms of the pair, and
// keccak_neon_permute_cpu below the one branch on it, which the tests call. chapulin probes no
// CPU: the caller's bit decides.
#ifndef CH_KECCAK_NEON_H
#define CH_KECCAK_NEON_H

#include <stddef.h>
#include <stdint.h>

#include "sha3.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

#include "cpu_cfg.h"

// Two Keccak-f[1600] states: lane i of state k is lane[i][k], so the two lanes i sit in one
// 16-byte vector.
typedef struct {
    _Alignas(16) uint64_t lane[25][2];
} keccak_x2;

// The two forms of Keccak-f[1600] on both states, after which each holds the next
// SHAKE128_RATE bytes of its stream. The first runs on any arm64 CPU. The second exists only
// where CH_KECCAK_INSTRUCTIONS is defined, and requires a CPU with FEAT_SHA3: on a CPU without
// it the first instruction faults.
void keccak_neon_permute(keccak_x2 *s);
#ifdef CH_KECCAK_INSTRUCTIONS
void keccak_neon_permute_sha3(keccak_x2 *s);
#endif

// Whether a session of this value runs the permutation on the SHA-3 instructions: where clang
// compiled the object and the value holds CH_CPU_CONSTANT_TIME_SHA3, as sha3.h's
// sha3_on_instructions decides for sha3_hw.c.
static inline int keccak_neon_runs_sha3(uint32_t cpu) {
#ifdef CH_KECCAK_INSTRUCTIONS
    return (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0;
#else
    (void)cpu;
    return 0;
#endif
}

// Keccak-f[1600] on both states, in the form keccak_neon_runs_sha3 picks for cpu, the
// session's ch_cfg.cpu: one branch and no function pointer, as sha3.h's entries do.
static inline void keccak_neon_permute_cpu(keccak_x2 *s, uint32_t cpu) {
#ifdef CH_KECCAK_INSTRUCTIONS
    if (keccak_neon_runs_sha3(cpu)) {
        keccak_neon_permute_sha3(s);
        return;
    }
#else
    (void)cpu;
#endif
    keccak_neon_permute(s);
}

// Writes into state k the one block of a SHAKE128 stream (FIPS 202 §6.2) whose input is the
// 34 bytes seed || x0[k] || x1[k], with its padding: the state before the stream's first
// permutation. The seed and the indices are public.
void keccak_neon_shake128_absorb(keccak_x2 *s, const uint8_t seed[32], const uint8_t x0[2],
                                 const uint8_t x1[2]);

// Starts the two streams: keccak_neon_shake128_absorb, then the first permutation in the form
// cpu picks, so state k holds the first SHAKE128_RATE bytes of its stream
// (keccak_neon_block).
static inline void keccak_neon_shake128_start(keccak_x2 *s, const uint8_t seed[32],
                                              const uint8_t x0[2], const uint8_t x1[2],
                                              uint32_t cpu) {
    keccak_neon_shake128_absorb(s, seed, x0, x1);
    keccak_neon_permute_cpu(s, cpu);
}

// The SHAKE128_RATE bytes state k holds, lanes 0 to 20, each lane's least significant byte
// first (FIPS 202 §3.1.2), as sha3.c squeezes them, for k 0 or 1.
void keccak_neon_block(uint8_t out[SHAKE128_RATE], const keccak_x2 *s, unsigned k);

// Three Keccak-f[1600] states for ML-KEM's matrix and ML-DSA-87's A: states 0 and 1 side by
// side in NEON vectors, as keccak_x2 holds them, and state 2 in general registers
// (docs/decisions.md 343).
typedef struct {
    keccak_x2 pair;
    uint64_t lane[25];
} keccak_x3;

// Keccak-f[1600] on the three states, after which each holds the next SHAKE128_RATE bytes of
// its stream: the pair on FEAT_SHA3's instructions, as keccak_neon_permute_sha3 runs them, and
// the third state in general registers, a round of each in one pass of one loop. Every arm64
// host object holds it, as clang or gcc compiled it. It requires a CPU with FEAT_SHA3: on a CPU
// without it the first instruction faults.
void keccak_neon_permute_x3(keccak_x3 *s);

// Whether a session of this value samples ML-KEM's matrix and ML-DSA-87's A on
// keccak_neon_permute_x3: where the value holds CH_CPU_CONSTANT_TIME_SHA3 or
// CH_CPU_CONSTANT_TIME_EOR3. Either bit states that the CPU has FEAT_SHA3. The matrices are
// public, so what the bits state about timing plays no part, and an Arm Neoverse N2, whose
// caller sets the EOR3 bit alone, takes the three states too (docs/decisions.md 343).
static inline int keccak_neon_runs_x3(uint32_t cpu) {
    return (cpu & (CH_CPU_CONSTANT_TIME_SHA3 | CH_CPU_CONSTANT_TIME_EOR3)) != 0;
}

// Writes into state k the block keccak_neon_shake128_absorb writes for the 34 bytes
// seed || x0[k] || x1[k], for k 0 to 2. The seed and the indices are public.
void keccak_neon_shake128_absorb_x3(keccak_x3 *s, const uint8_t seed[32], const uint8_t x0[3],
                                    const uint8_t x1[3]);

// Starts the three streams: keccak_neon_shake128_absorb_x3, then the first permutation, so
// state k holds the first SHAKE128_RATE bytes of its stream (keccak_neon_block_x3).
static inline void keccak_neon_shake128_start_x3(keccak_x3 *s, const uint8_t seed[32],
                                                 const uint8_t x0[3], const uint8_t x1[3]) {
    keccak_neon_shake128_absorb_x3(s, seed, x0, x1);
    keccak_neon_permute_x3(s);
}

// The SHAKE128_RATE bytes state k of the three holds, as keccak_neon_block gives them, for k 0
// to 2.
void keccak_neon_block_x3(uint8_t out[SHAKE128_RATE], const keccak_x3 *s, unsigned k);

#ifdef CH_KECCAK_INSTRUCTIONS

// The bytes of stack keccak_neon_shake256 writes zero over below its frame after its body
// returns: the frames of the body and of every call the body makes lie there (docs/decisions.md
// 309). bin/keccak_neon_equiv_test measures their depth and requires it inside this length.
#define KECCAK_NEON_BELOW_LEN 1024

// Two SHAKE256 streams (FIPS 202 §6.2) on secret input, on the SHA-3 instructions alone: state
// k absorbs the n bytes in[k], for n below SHAKE256_RATE, and out[k] takes the first
// blocks * SHAKE256_RATE bytes of its stream. Before it returns, the call writes zero over its
// copy of the two states, over KECCAK_NEON_BELOW_LEN bytes of the stack below its frame, and
// over the vector registers: v0 to v7 and v16 to v31 whole, and the upper 64 bits of v8 to v15,
// whose lower 64 bits the procedure call standard has each function restore to its caller's
// values (docs/decisions.md 309). So no lane, no value of a round and no byte of in[k] stays in
// the stack or in a vector register. The two inputs may be equal.
//
// The entry exists only where CH_KECCAK_INSTRUCTIONS is defined. The plain form takes more time
// than one state in general registers, and gcc compiles it with frames 7 KiB deep, so no secret
// runs on it.
//
// Requires: a session whose ch_cfg.cpu holds CH_CPU_CONSTANT_TIME_SHA3, which states that the
// CPU has FEAT_SHA3 and runs it in constant time; n below SHAKE256_RATE; blocks of 1 or more.
void keccak_neon_shake256(uint8_t *const out[2], size_t blocks, const uint8_t *const in[2],
                          size_t n);

// The body of keccak_neon_shake256, never inlined, so that its frame and the frames of its calls
// lie under the entry's frame: it writes the two absorbed blocks to s, runs the permutation on
// the SHA-3 instructions and writes each block of each stream to out[k]. It wipes nothing. Only
// keccak_neon_shake256 calls it in the library; test binaries call it by its name to measure the
// depth of its frames and to find what it leaves there.
void keccak_neon_shake256_squeeze(keccak_x2 *s, uint8_t *const out[2], size_t blocks,
                                  const uint8_t *const in[2], size_t n);

#endif // CH_KECCAK_INSTRUCTIONS

#endif // CH_CPU_RUNTIME && __aarch64__

#endif
