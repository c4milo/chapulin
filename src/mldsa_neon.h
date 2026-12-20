// FIPS 204 Algorithm 30, RejNTTPoly, for four or three entries of a row of ML-DSA-87's matrix A
// at once, on keccak_neon.c's four or three Keccak states: two in NEON on the SHA-3
// instructions and the others in general registers. An arm64 host object holds it, and
// mldsa.c's verification and mldsa_sign_steps.c's rows of signing and key generation sample A
// on it in a session where keccak_neon_runs_x3 holds (docs/decisions.md 198, 343 and 352). On any
// other target the header declares nothing. mld_sample_ntt stays the reference:
// bin/keccak_neon_equiv_test holds each entry to it. Each block's candidates go through
// mld_sample_groups_neon (mldsa_poly.h).
//
// A comes from rho, which pk carries in the clear, and from two indices, so the streams
// are public. The header also declares the entry for the signer's secret streams, y, s1 and
// s2, four or three at a time, whose kernels wipe what the secret leaves (keccak_neon.h).
#ifndef CH_MLDSA_NEON_H
#define CH_MLDSA_NEON_H

#include <stddef.h>
#include <stdint.h>

#include "keccak_neon.h"
#include "mldsa_poly.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

// The entries of a row that one call samples at most: one to a Keccak state.
#define MLD_NEON_ENTRIES 4

// Entries A[i][first] to A[i][first + count - 1] into e[0] to e[count - 1], each the entry
// mld_sample_ntt samples, for count 1 to 4 and first + count at most MLD_L. Returns 1 when
// each holds 256 coefficients, and 0 when one stops at MLD_SAMPLE_BLOCKS blocks, as
// mld_sample_ntt does. Four entries run on keccak_neon_permute_x4 and three on
// keccak_neon_permute_x3, each of which requires a session where keccak_neon_runs_x3 holds. One
// or two entries run mld_sample_ntt_cpu each. A row of MLD_L entries takes four and three
// (docs/decisions.md 352).
int mld_sample_ntt_neon(uint32_t cpu, mld_poly e[MLD_NEON_ENTRIES],
                        const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                        unsigned count);

// The names the callers of a sampler of several entries read, as mldsa_avx2.h gives them for
// x86-64: the entries one call samples at most, whether a session runs the sampler, and the
// call. A session runs it where its value holds CH_CPU_CONSTANT_TIME_SHA3 or
// CH_CPU_CONSTANT_TIME_EOR3, which state that the CPU has FEAT_SHA3, in an object that gcc or
// clang compiled. A is public, so the bits' statements of timing play no part, and an Arm
// Neoverse N2, whose caller sets the EOR3 bit alone, takes the three states too
// (docs/decisions.md 343).
#define MLD_WIDE_ENTRIES MLD_NEON_ENTRIES

static inline int mld_wide_runs(uint32_t cpu) {
    return keccak_neon_runs_x3(cpu);
}

static inline int mld_sample_ntt_wide(uint32_t cpu, mld_poly e[MLD_WIDE_ENTRIES],
                                      const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                                      unsigned count) {
    return mld_sample_ntt_neon(cpu, e, rho, i, first, count);
}

// The SHAKE256 streams of ML-DSA-87's signer that one call squeezes at most: one to a Keccak
// state. They are ExpandMask's streams of y and ExpandS's of s1 and s2, whose inputs are secret
// (docs/decisions.md 309).
#define MLDS_NEON_STREAMS KECCAK_NEON_STREAMS_X4

// keccak_neon_shake256_x4 for a count of 4 and keccak_neon_shake256 on out[0] to out[2] for a
// count of 2 or 3, each of which wipes the states, the stack below it and the vector registers
// before it returns, for mldsa_sign_steps.c: this file alone calls them. Their contract is
// keccak_neon.h's, with n the bytes of each input. A count of 2 squeezes the third stream too,
// and its caller reads no stream past count (docs/decisions.md 352).
void mlds_shake256_neon(uint32_t cpu, uint8_t *const out[MLDS_NEON_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_NEON_STREAMS], size_t n, unsigned count);

// The names the signer reads for its secret streams, as mldsa_avx2.h gives them for x86-64. A
// session runs them on the four or three states where keccak_neon_runs_x3 holds, in an object
// that gcc or clang compiled, as A runs. Under CH_CPU_CONSTANT_TIME_SHA3 the pair runs on the four
// SHA-3 instructions, and under CH_CPU_CONSTANT_TIME_EOR3 alone on EOR3 and plain NEON, so each bit
// states the timing of every instruction a secret meets (docs/decisions.md 347).
#define MLDS_WIDE_STREAMS MLDS_NEON_STREAMS

static inline int mlds_wide_streams_run(uint32_t cpu) {
    return keccak_neon_runs_x3(cpu);
}

static inline void mlds_shake256_wide(uint32_t cpu, uint8_t *const out[MLDS_WIDE_STREAMS],
                                      size_t blocks, const uint8_t *const in[MLDS_WIDE_STREAMS],
                                      size_t n, unsigned count) {
    mlds_shake256_neon(cpu, out, blocks, in, n, count);
}

#endif // CH_CPU_RUNTIME && __aarch64__

#endif
