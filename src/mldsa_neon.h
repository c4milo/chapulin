// FIPS 204 Algorithm 30, RejNTTPoly, for two entries of a row of ML-DSA-87's matrix A at once,
// on two Keccak states side by side in NEON (keccak_neon.c). An arm64 host object holds it,
// and mldsa.c's verification and mldsa_sign_steps.c's rows of signing and key generation
// sample A on it in a session that runs the form on the SHA-3 instructions (docs/decisions.md
// 198 and 309). On any other target the header declares nothing. mld_sample_ntt stays the
// reference: bin/keccak_neon_equiv_test holds each entry to it.
//
// A comes from rho, which pk carries in the clear, and from two indices, so the two streams
// are public. The header also declares the entry for the signer's secret streams, y, s1 and
// s2, two at a time, whose kernel wipes what the secret leaves (keccak_neon.h).
#ifndef CH_MLDSA_NEON_H
#define CH_MLDSA_NEON_H

#include <stddef.h>
#include <stdint.h>

#include "keccak_neon.h"
#include "mldsa_poly.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

// The entries of a row that one call samples at most: one to a Keccak state.
#define MLD_NEON_ENTRIES 2

// Entries A[i][first] to A[i][first + count - 1] into e[0] to e[count - 1], each the entry
// mld_sample_ntt samples, for count 1 or 2 and first + count at most MLD_L. Returns 1 when
// each holds 256 coefficients, and 0 when one stops at MLD_SAMPLE_BLOCKS blocks, as
// mld_sample_ntt does. Two entries run on the two-way Keccak, in the form cpu picks
// (keccak_neon_runs_sha3). One entry runs mld_sample_ntt_cpu, which takes less time than two
// states with one unread.
int mld_sample_ntt_neon(uint32_t cpu, mld_poly e[MLD_NEON_ENTRIES],
                        const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                        unsigned count);

// The names the callers of a sampler of several entries read, as mldsa_avx2.h gives them for
// x86-64: the entries one call samples at most, whether a session runs the sampler, and the
// call. A session runs it where the two-way Keccak runs on the SHA-3 instructions. On plain
// NEON a state takes more time than one state in general registers takes: 339 ns against 254
// ns on an Arm Neoverse N2, whose caller leaves CH_CPU_CONSTANT_TIME_SHA3 clear
// (docs/decisions.md 244 and 309).
#define MLD_WIDE_ENTRIES MLD_NEON_ENTRIES

static inline int mld_wide_runs(uint32_t cpu) {
    return keccak_neon_runs_sha3(cpu);
}

static inline int mld_sample_ntt_wide(uint32_t cpu, mld_poly e[MLD_WIDE_ENTRIES],
                                      const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                                      unsigned count) {
    return mld_sample_ntt_neon(cpu, e, rho, i, first, count);
}

#ifdef CH_KECCAK_INSTRUCTIONS

// The SHAKE256 streams of ML-DSA-87's signer that one call squeezes at most: one to a Keccak
// state. They are ExpandMask's streams of y and ExpandS's of s1 and s2, whose inputs are secret
// (docs/decisions.md 309).
#define MLDS_NEON_STREAMS 2

// keccak_neon_shake256, which wipes the states, the stack below it and the vector registers
// before it returns, for mldsa_sign_steps.c: this file and mlkem_neon.c alone call the two-way
// Keccak. Its contract is keccak_neon.h's, with n the bytes of each input.
void mlds_shake256_neon(uint8_t *const out[MLDS_NEON_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_NEON_STREAMS], size_t n);

// The names the signer reads for its secret streams, as mldsa_avx2.h gives them for x86-64. A
// session runs them where it samples A on the two-way Keccak, on the SHA-3 instructions. An
// object that gcc compiled defines none of these names, and its signer runs each stream on one
// state, as keccak_neon.h states.
#define MLDS_WIDE_STREAMS MLDS_NEON_STREAMS

static inline int mlds_wide_streams_run(uint32_t cpu) {
    return keccak_neon_runs_sha3(cpu);
}

static inline void mlds_shake256_wide(uint32_t cpu, uint8_t *const out[MLDS_WIDE_STREAMS],
                                      size_t blocks, const uint8_t *const in[MLDS_WIDE_STREAMS],
                                      size_t n, unsigned count) {
    (void)cpu;
    (void)count;
    mlds_shake256_neon(out, blocks, in, n);
}

#endif // CH_KECCAK_INSTRUCTIONS

#endif // CH_CPU_RUNTIME && __aarch64__

#endif
