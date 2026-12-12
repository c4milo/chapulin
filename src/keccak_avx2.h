// A host object's four-way Keccak on x86-64: Keccak-f[1600] on four states
// at once in 256-bit vectors, lane i of every state in vector i, and the
// start of the four SHAKE128 streams that the entries of ML-KEM's and
// ML-DSA-87's matrices come from. Every x86-64 host object that holds
// either algorithm carries it beside sha3.c. mlkem_avx2.c samples each row
// of ML-KEM's matrix on it, and mldsa_avx2.c up to four entries of a row
// of ML-DSA-87's, for a session whose ch_cfg.cpu holds CH_CPU_AVX2
// (mlkem.h, mldsa_avx2.h, docs/decisions.md 107 and 178). sha3.c stays the
// reference: bin/mlkem_avx2_equiv_test holds the four streams to it on a
// CPU that has AVX2.
//
// Its three matrix entries take public input alone. Each matrix comes from
// the seed rho, which the encapsulation key or the ML-DSA-87 public key
// carries in the clear, and from two indices. The 25 lanes of a state and
// the values a round computes from them do not fit in AVX2's 16 vector
// registers, so the compilers keep some in stack slots of their own, which
// no wipe written in C names (docs/decisions.md 99 and 107).
//
// keccak_avx2_shake256 takes secret input: ML-DSA-87's signer squeezes the
// streams of y, s1 and s2 on it, four at a time (mldsa_avx2.h). After its
// body it wipes the four states, KECCAK_AVX2_BELOW_LEN bytes of the stack
// below the body, and ymm0 to ymm15 with VZEROALL, so no lane stays where
// the body put it (docs/decisions.md 309). Its instructions are exclusive
// ORs, AND-NOTs, shifts and byte shuffles by constant masks, the kinds
// chacha20_avx2.c runs on a key under the same bit. ML-KEM's noise and its
// hashes, and ML-DSA-87's other hashes, stay on sha3.c.
//
// Every function in keccak_avx2.c that computes on vectors carries the
// target attribute that turns AVX2 on, as chacha20_avx2.c's do, so the
// object needs no compiler flag and the rest of it runs on any x86-64 CPU.
// chapulin probes no CPU: the caller's bit decides whether this runs.
#ifndef CH_KECCAK_AVX2_H
#define CH_KECCAK_AVX2_H

#include <stddef.h>
#include <stdint.h>

#include "sha3.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

// Four Keccak-f[1600] states: lane i of state k is lane[i][k], so the four
// lanes i sit in one 32-byte vector.
typedef struct {
    _Alignas(32) uint64_t lane[25][4];
} keccak_x4;

// Starts four SHAKE128 streams (FIPS 202 §6.2): state k absorbs the 34
// bytes seed || x0[k] || x1[k], which one block holds with its padding, and
// the permutation runs, so state k holds the first SHAKE128_RATE bytes of
// its stream (keccak_avx2_block). The seed and the indices are public.
//
// Requires: a CPU with AVX2. mlkem.h's entries decide that from the
// session's CH_CPU_AVX2 bit; on a CPU without AVX2 the first instruction
// faults.
void keccak_avx2_shake128_start(keccak_x4 *s, const uint8_t seed[32], const uint8_t x0[4],
                                const uint8_t x1[4]);

// Keccak-f[1600] on all four states, after which each holds the next
// SHAKE128_RATE bytes of its stream. Requires a CPU with AVX2, as above.
void keccak_avx2_permute(keccak_x4 *s);

// The SHAKE128_RATE bytes state k holds, lanes 0 to 20, each lane's least
// significant byte first (FIPS 202 §3.1.2), as sha3.c squeezes them. It
// runs no vector instruction, for k from 0 to 3.
void keccak_avx2_block(uint8_t out[SHAKE128_RATE], const keccak_x4 *s, unsigned k);

// The bytes of stack keccak_avx2_shake256 writes zero over below its frame
// after its body returns: the frames of the body and of every call the body
// makes lie there (docs/decisions.md 309). bin/mldsa_avx2_equiv_test
// measures their depth and requires it inside this length.
#define KECCAK_AVX2_BELOW_LEN 2048

// Four SHAKE256 streams (FIPS 202 §6.2) on secret input: state k absorbs
// the n bytes in[k], for n below SHAKE256_RATE, and out[k] takes the first
// blocks * SHAKE256_RATE bytes of its stream. Before it returns, the call
// writes zero over its copy of the four states, over KECCAK_AVX2_BELOW_LEN
// bytes of the stack below its frame, and over ymm0 to ymm15 (VZEROALL), so
// no lane, no value of a round and no byte of in[k] stays in the stack or in
// a vector register (docs/decisions.md 309). The four inputs may be equal.
//
// Requires: a CPU with AVX2, as keccak_avx2_shake128_start does; n below
// SHAKE256_RATE; blocks of 1 or more.
void keccak_avx2_shake256(uint8_t *const out[4], size_t blocks, const uint8_t *const in[4],
                          size_t n);

// The body of keccak_avx2_shake256, never inlined, so that its frame and
// the frames of its calls lie under the entry's frame: it writes the four
// absorbed blocks to s, runs the permutation and writes each block of each
// stream to out[k]. It wipes nothing. Only keccak_avx2_shake256 calls it in
// the library; test binaries call it by its name to measure the depth of
// its frames and to find what it leaves there.
void keccak_avx2_shake256_squeeze(keccak_x4 *s, uint8_t *const out[4], size_t blocks,
                                  const uint8_t *const in[4], size_t n);

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
