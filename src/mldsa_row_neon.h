// The row sums of mldsa_vector.h on NEON for arm64 (docs/decisions.md 349): mld_vector_row
// and mld_vector_product_plus. mldsa_vector.c alone includes this file, in its NEON arm, after
// its `lanes` type and its reduce32, which the fused product reads.
//
// A sum of products of a row is 64 bits wide, two to a register. SMULL and SMLAL multiply the
// low two 32-bit lanes of their operands into the two 64-bit lanes, and SMULL2 and SMLAL2 the
// high two, so each product and each sum is exact. The one reduction gathers the low halves of
// four sums with UZP1, multiplies them by q^-1 with MUL, subtracts t q from the sums with MLSL
// and MLSL2 in 64 bits, and gathers the high halves of the differences with UZP2. That is
// mld_montgomery_reduce's value: each difference is a multiple of 2^32, and its high half is
// the scalar shift's result, which is under q.
//
// The signer calls these where mld_vector_runs holds for a secret, so under
// CH_CPU_CONSTANT_TIME_MULTIPLY, which states the widening multiplies' timing. No branch and
// no address depends on a coefficient: count and flags are public.
#ifndef CH_MLDSA_ROW_NEON_H
#define CH_MLDSA_ROW_NEON_H

#include <stdint.h>

#if defined(CH_CPU_RUNTIME) && defined(__ARM_NEON)

#include <arm_neon.h>

#include "mldsa_vector.h"

// The sums of four coefficients: low holds coefficients 0 and 1, and high 2 and 3.
typedef struct {
    int64x2_t low;
    int64x2_t high;
} row_sums;

static inline row_sums row_sums_zero(void) {
    row_sums s = {vdupq_n_s64(0), vdupq_n_s64(0)};
    return s;
}

static inline row_sums row_sums_load(const int64_t *from) {
    row_sums s = {vld1q_s64(from), vld1q_s64(from + 2)};
    return s;
}

static inline void row_sums_store(int64_t *to, row_sums s) {
    vst1q_s64(to, s.low);
    vst1q_s64(to + 2, s.high);
}

// s plus a * b in each of the four sums.
static inline row_sums row_sums_add(row_sums s, lanes a, lanes b) {
    s.low = vmlal_s32(s.low, vget_low_s32(a), vget_low_s32(b));
    s.high = vmlal_high_s32(s.high, a, b);
    return s;
}

// mld_row_reduce of each of the four sums.
static inline lanes row_sums_reduce(row_sums s) {
    lanes low_bits = vuzp1q_s32(vreinterpretq_s32_s64(s.low), vreinterpretq_s32_s64(s.high));
    lanes t = vmulq_s32(low_bits, vdupq_n_s32((int32_t)MLD_QINV));
    int64x2_t low = vmlsl_s32(s.low, vget_low_s32(t), vdup_n_s32(MLD_Q));
    int64x2_t high = vmlsl_high_s32(s.high, t, vdupq_n_s32(MLD_Q));
    return vuzp2q_s32(vreinterpretq_s32_s64(low), vreinterpretq_s32_s64(high));
}

// Each group of four coefficients reads every operand before it writes r, so r may be an
// operand.
void mld_vector_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags) {
    for (unsigned i = 0; i < MLD_N; i += 4) {
        row_sums s =
            (flags & MLD_ROW_FIRST) != 0 ? row_sums_zero() : row_sums_load(sum->coeffs + i);
        for (unsigned k = 0; k < count; k++) {
            s = row_sums_add(s, vld1q_s32(a[k].coeffs + i), vld1q_s32(b[k].coeffs + i));
        }
        if ((flags & MLD_ROW_LAST) != 0) {
            vst1q_s32(r->coeffs + i, row_sums_reduce(s));
        } else {
            row_sums_store(sum->coeffs + i, s);
        }
    }
}

// The addend starts each sum, widened with SXTL and SXTL2.
void mld_vector_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend) {
    for (unsigned i = 0; i < MLD_N; i += 4) {
        lanes x = reduce32(vld1q_s32(a->coeffs + i));
        lanes z = vld1q_s32(addend->coeffs + i);
        row_sums s = {vmovl_s32(vget_low_s32(z)), vmovl_high_s32(z)};
        vst1q_s32(r->coeffs + i, row_sums_reduce(row_sums_add(s, x, vld1q_s32(b->coeffs + i))));
    }
}

#endif // CH_CPU_RUNTIME && __ARM_NEON

#endif
