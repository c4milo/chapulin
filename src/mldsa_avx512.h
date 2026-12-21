// ML-DSA-87's NTT, inverse NTT and NTT-domain products on sixteen 32-bit lanes in the
// 512-bit registers, for an x86-64 host object (docs/decisions.md 318). mldsa_vector.c defines
// them, in mldsa_avx512_lanes.h, which it alone includes. mldsa_vector.h's
// mld_lanes_ calls run them in place of mldsa_vector.c's eight AVX2 lanes where the session's
// ch_cfg.cpu holds CH_CPU_AVX512 beside the bits mld_vector_runs needs. On any other target the
// header declares nothing.
//
// Each lane computes what the AVX2 lane computes: decision 314's Montgomery product with no
// VPMULLD for a twiddle factor, the same reductions in the same places, and the same layers in
// the same order. So every output equals mldsa_poly.c's loops', and bin/mldsa_vector_equiv_test
// compares them coefficient for coefficient on a CPU with what CH_CPU_AVX512 names.
//
// The signer's operands are secret: s1, s2, t0, y and c. The instructions are adds,
// subtractions, shifts, ANDs, 32x32 products, 32x32 products into 64 bits, shuffles by constant
// indices and blends by constant masks. None branches on a lane or reads a lane as an address, so
// the time of a call does not depend on the coefficients. The 32x32 products are what
// CH_CPU_CONSTANT_TIME_MULTIPLY states for the signer. Each entry ends with avx512_wipe_registers,
// because the compilers use zmm16 to zmm31 and k1 to k7, which VZEROALL leaves (docs/decisions.md
// 120 and 121).
#ifndef CH_MLDSA_AVX512_H
#define CH_MLDSA_AVX512_H

#include <stddef.h>
#include <stdint.h>

#include "mldsa_poly.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

// mld_poly_ntt's transform of p, the reduction at its start included.
void mld_avx512_ntt(mld_poly *p);

// mld_poly_invntt_tomont's transform of p, with its bound on each input and the multiply by
// MLD_INVNTT_FACTOR at its end.
void mld_avx512_invntt_tomont(mld_poly *p);

// mld_poly_pointwise's product of a and b into r. r may be a or b.
void mld_avx512_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b);

// mld_vector_row's sums on 64-bit lanes, eight to a 512-bit register, each product on VPMULDQ
// (mldsa_row_avx512.h, docs/decisions.md 349).
void mld_avx512_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags);

// mld_vector_product_plus on sixteen lanes.
void mld_avx512_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend);

// Four loops of a signature's round and a verification on sixteen lanes (docs/decisions.md
// 329). Each computes what mldsa_vector.h's call of the same name on eight lanes computes, for
// the same inputs. The signer's three calls read w, c s2 and c t0, which are secret, with the
// instructions above and no product but the reduction's: each verdict and each count is an OR
// or a sum of lanes, and the hint bits go from a mask register to memory with no branch.

// mld_vector_center on sixteen lanes.
void mld_avx512_center(mld_poly *p);

// mld_vector_low_check on sixteen lanes.
uint32_t mld_avx512_low_check(mld_poly *w, const mld_poly *cs2);

// mld_vector_hints on sixteen lanes.
uint32_t mld_avx512_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count);

// mld_poly_use_hint, for a list of hint_count positions in increasing order, which mldsa.c
// checks before the call. The verifier's operands are public, so the list's positions may
// decide addresses: each sets one bit of a mask of sixteen coefficients.
void mld_avx512_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                         size_t hint_count);

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
