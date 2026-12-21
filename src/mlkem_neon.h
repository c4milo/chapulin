// FIPS 203 Algorithm 7, SampleNTT, for three entries of a row of ML-KEM's matrix at once, on
// keccak_neon.c's three Keccak states: two side by side in NEON on the SHA-3 instructions and one
// in general registers. An arm64 host object holds it. mlkem.c's mlk_matvec_row samples each
// three of a row's entries on it for a session whose ch_cfg.cpu holds CH_CPU_CONSTANT_TIME_SHA3
// or CH_CPU_CONSTANT_TIME_EOR3 (mlk_neon_runs, docs/decisions.md 343). For any other
// session it samples one entry at a time in general registers, which takes less time than plain
// NEON (docs/decisions.md 309). On any other target the header declares nothing.
// mlk_sample_ntt stays the reference: bin/keccak_neon_equiv_test holds each entry to it.
//
// The matrix comes from the seed rho, which the encapsulation key carries in the clear, and
// from two indices, so the three streams are public. keccak_neon.h states why its matrix entries
// take public input alone. The header also gives mlkem_noise.h's noise source its entry on secret
// input, mlk_shake256_neon, which squeezes three PRF streams of K-PKE at once on
// keccak_neon_shake256 and wipes what the secret leaves (docs/decisions.md 357).
#ifndef CH_MLKEM_NEON_H
#define CH_MLKEM_NEON_H

#include <stddef.h>
#include <stdint.h>

#include "keccak_neon.h"
#include "mlkem_poly.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

// The entries one call samples: one to a Keccak state.
#define MLK_NEON_ENTRIES 3

// Entries first to first + 2 of row i of A, or of A^T where transposed is 1, into e[0] to e[2],
// each the entry mlk_sample_ntt samples: FIPS 203 samples A[i][j] from rho || j || i. Each
// stream stops where its entry holds 256 coefficients or where it has given MLK_SAMPLE_GROUPS
// groups, as mlk_sample_ntt's does.
//
// Requires: a CPU with FEAT_SHA3, which mlk_neon_runs reads from the session's value.
void mlk_sample_x3_neon(mlk_poly e[MLK_NEON_ENTRIES], const uint8_t seed[32], unsigned i,
                        int transposed, unsigned first);

// Whether a session of this value samples its rows on mlk_sample_x3_neon: keccak_neon.h's
// keccak_neon_runs_x3, for mlkem.c, which reads keccak_neon.h through this header alone.
static inline int mlk_neon_runs(uint32_t cpu) {
    return keccak_neon_runs_x3(cpu);
}

// The PRF streams of K-PKE's noise that one call of mlk_shake256_neon squeezes at most: one to a
// Keccak state.
#define MLK_NEON_STREAMS KECCAK_NEON_STREAMS

// Whether a session of this value draws its noise three streams at a time on mlk_shake256_neon:
// keccak_neon_runs_x3, as for the matrix, in an object that gcc or clang compiled. The streams
// are secret. Under CH_CPU_CONSTANT_TIME_SHA3 the pair runs on the four SHA-3 instructions, and
// under CH_CPU_CONSTANT_TIME_EOR3 alone on EOR3 and plain NEON, so each bit states the timing of
// every instruction a secret meets (docs/decisions.md 347 and 357).
static inline int mlk_noise_streams_run(uint32_t cpu) {
    return keccak_neon_runs_x3(cpu);
}

// keccak_neon_shake256, which wipes the states, the stack below it and the vector registers
// before it returns, for mlkem_noise.h's noise source: mlkem.c alone calls it. Its contract is
// keccak_neon.h's, with n the bytes of each input.
void mlk_shake256_neon(uint32_t cpu, uint8_t *const out[MLK_NEON_STREAMS], size_t blocks,
                       const uint8_t *const in[MLK_NEON_STREAMS], size_t n);

#endif // CH_CPU_RUNTIME && __aarch64__

#endif
