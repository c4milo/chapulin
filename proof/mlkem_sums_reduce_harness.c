// Proves the two bounds at the ends of a row sum (docs/decisions.md
// 344), each memory-safe and UB-free with the signed-overflow check on:
// - mlk_poly_reduce writes each coefficient within MLK_SUMS_B_MAX in
//   magnitude, from every int16_t input. mlk_poly_ntt ends with that
//   call, so the bound holds of the transform's output, which is the
//   bound the row sums' b takes. mlkem_harness.c's stub of the transform
//   assumes it. An assertion after the whole transform gave no verdict
//   in 900 s, where mlkem_ntt_harness.c without it takes 195 s.
// - mlk_poly_sums_reduce writes each coefficient within MLK_SUMS_R_MAX
//   over every row of sums within MLKEM_RANK_1024 terms, the bound of
//   the largest rank. mlkem_harness.c's stub assumes that result at
//   each rank and asserts the bound of the sums at each call.
// Neither function reads a parameter of the set, so this formula covers
// every object. Each coefficient takes one Barrett or one Montgomery
// reduction, so the 512 prove apart from mlkem_poly_harness.c, whose
// sampler they took past its memory.
#include "harness.h"

#include "mlkem_poly.c"

int16_t nondet_i16(void);
int32_t nondet_i32(void);

// Typed, fixed-index stores: filling through a byte pointer would make
// every store a whole-object update in the SSA (see mlkem_poly_harness.c).
static void fill_poly_nondet(mlk_poly *p) {
    for (unsigned i = 0; i < 256; i++) {
        p->coeffs[i] = nondet_i16();
    }
}

static void fill_sums_range(mlk_poly_sums *sums, int32_t bound) {
    for (unsigned i = 0; i < 256; i++) {
        int32_t c = nondet_i32();
        __CPROVER_assume(c >= -bound && c <= bound);
        sums->coeffs[i] = c;
    }
}

int main(void) {
    mlk_poly_sums sums;
    mlk_poly b;
    mlk_poly r;

    fill_poly_nondet(&b);
    mlk_poly_reduce(&b);
    for (unsigned i = 0; i < 256; i++) {
        __CPROVER_assert(b.coeffs[i] >= -MLK_SUMS_B_MAX && b.coeffs[i] <= MLK_SUMS_B_MAX,
                         "each coefficient within MLK_SUMS_B_MAX");
    }

    fill_sums_range(&sums, MLKEM_RANK_1024 * MLK_SUMS_TERM_MAX);
    mlk_poly_sums_reduce(&r, &sums);
    for (unsigned i = 0; i < 256; i++) {
        __CPROVER_assert(r.coeffs[i] >= -MLK_SUMS_R_MAX && r.coeffs[i] <= MLK_SUMS_R_MAX,
                         "each coefficient within MLK_SUMS_R_MAX");
    }
    return 0;
}
