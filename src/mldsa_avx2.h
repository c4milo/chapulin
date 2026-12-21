// FIPS 204 Algorithm 30, RejNTTPoly, for the seven entries of a row of
// ML-DSA-87's matrix A at once: on eight Keccak states side by side in the
// 512-bit registers (keccak_avx512.c) for a session whose ch_cfg.cpu holds
// CH_CPU_AVX512, and otherwise on four states side by side in AVX2
// (keccak_avx2.c), four entries and then three. An x86-64 host object holds
// it, and mldsa.c's verification and mldsa_sign_steps.c's rows of signing
// and key generation sample A on it for a session whose ch_cfg.cpu holds
// CH_CPU_AVX2 (docs/decisions.md 178 and 318). On any other target the
// header declares nothing. mld_sample_ntt stays the reference:
// bin/mldsa_avx2_equiv_test holds each entry to it on a CPU that has AVX2,
// under each form the CPU runs.
//
// A comes from rho, which pk carries in the clear, and from two indices,
// so the streams are public. keccak_avx2.h names the matrix entries of the
// four-way and the eight-way Keccak, which take public input alone, and
// keccak_avx2_shake256, which takes secret input and wipes after it
// (docs/decisions.md 309 and 318).
#ifndef CH_MLDSA_AVX2_H
#define CH_MLDSA_AVX2_H

#include <stddef.h>
#include <stdint.h>

#include "mldsa_poly.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

// The entries of a row that one call samples at most: the whole row. The
// eight-way Keccak runs them in one group, and the four-way Keccak in two.
// A row is one such group, so the callers, which take A in groups of
// MLD_WIDE_ENTRIES in row order, never ask for entries of two rows in one
// call (docs/decisions.md 354).
#define MLD_AVX2_ENTRIES MLD_L

// The states of the two forms of the Keccak.
#define MLD_AVX2_X4_ENTRIES 4
#define MLD_AVX2_X8_ENTRIES 8

// Entries A[i][first] to A[i][first + count - 1] into e[0] to
// e[count - 1], each the entry mld_sample_ntt samples, for count from 1 to
// MLD_AVX2_ENTRIES and first + count at most MLD_L. Returns 1 when each
// holds 256 coefficients, and 0 when one stops at MLD_SAMPLE_BLOCKS
// blocks, as mld_sample_ntt does. cpu, the session's ch_cfg.cpu, picks the
// eight-way Keccak where it holds CH_CPU_AVX512 (keccak_avx2.h's
// keccak_avx2_runs_avx512), and the four-way Keccak in its AVX2 form
// otherwise.
//
// Requires: a value that holds CH_CPU_AVX2. The callers test that bit
// first; on a CPU without AVX2 the first instruction faults.
int mld_sample_ntt_avx2(mld_poly e[MLD_AVX2_ENTRIES], const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                        unsigned first, unsigned count, uint32_t cpu);

// mld_sample_groups on AVX2, eight groups a step, which the sampler above
// runs on each block (docs/decisions.md 314). It keeps the candidates
// mld_sample_groups keeps and returns the same count, for a j from 0 to 256
// on entry. Where the count it returns is below 256, the coefficients from
// the count on may differ from the ones mld_sample_groups leaves.
//
// Requires: a CPU with AVX2, as above.
unsigned mld_sample_groups_avx2(mld_poly *p, unsigned j, const uint8_t *buf, size_t groups);

// The names the callers of a sampler of several entries read, which mldsa_neon.h gives for
// arm64 (docs/decisions.md 198): the entries one call samples at most, whether a session runs
// the sampler, and the call. Here a session whose cpu holds CH_CPU_AVX2 runs it.
#define MLD_WIDE_ENTRIES MLD_AVX2_ENTRIES
// A row is one group, so no group runs on into the next row, and this header defines no
// MLD_WIDE_CROSSES_ROWS, as mldsa_neon.h does (docs/decisions.md 354).
_Static_assert(MLD_L % MLD_WIDE_ENTRIES == 0, "a row is a whole number of groups");

static inline int mld_wide_runs(uint32_t cpu) {
    return (cpu & CH_CPU_AVX2) != 0;
}

static inline int mld_sample_ntt_wide(uint32_t cpu, mld_poly e[MLD_WIDE_ENTRIES],
                                      const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                                      unsigned count) {
    return mld_sample_ntt_avx2(e, rho, i, first, count, cpu);
}

// The SHAKE256 streams of ML-DSA-87's signer that one call squeezes at most: one to a state of
// the eight-way Keccak. They are ExpandMask's streams of y and ExpandS's of s1 and s2, whose
// inputs are secret (docs/decisions.md 309 and 337).
#define MLDS_AVX2_STREAMS 8

// The first count streams of out from the inputs in, for count from 2 to MLDS_AVX2_STREAMS:
// all eight on keccak_avx512_shake256_x8 where cpu, the session's ch_cfg.cpu, holds
// CH_CPU_AVX512, and otherwise four at a time on keccak_avx2_shake256, which squeezes streams
// up to the next multiple of four. Each call wipes the states, the stack below it and the vector
// registers before it returns. This file and mlkem_avx2.c alone call the multi-state Keccak.
// The contract is keccak_avx2.h's, with n the bytes of each input. Each of the eight inputs is
// readable and each of the eight streams writable, whatever count is.
void mlds_shake256_avx2(uint8_t *const out[MLDS_AVX2_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_AVX2_STREAMS], size_t n, unsigned count,
                        uint32_t cpu);

// The names the signer reads for its secret streams, which mldsa_neon.h gives for arm64: the
// streams one call squeezes at most, whether a session squeezes them several at a time, and the
// call. Here a session whose cpu holds CH_CPU_AVX2 does.
#define MLDS_WIDE_STREAMS MLDS_AVX2_STREAMS

static inline int mlds_wide_streams_run(uint32_t cpu) {
    return (cpu & CH_CPU_AVX2) != 0;
}

static inline void mlds_shake256_wide(uint32_t cpu, uint8_t *const out[MLDS_WIDE_STREAMS],
                                      size_t blocks, const uint8_t *const in[MLDS_WIDE_STREAMS],
                                      size_t n, unsigned count) {
    mlds_shake256_avx2(out, blocks, in, n, count, cpu);
}

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
