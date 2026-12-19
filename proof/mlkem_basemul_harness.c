// Proves: mlk_poly_basemul_sums is memory-safe and UB-free with the
// signed-overflow check on, and keeps the bounds of docs/decisions.md 344,
// for every term index j below MLKEM_RANK_1024, the largest rank, so the
// formula covers every object's rows: the function reads no parameter of
// the set. a holds coefficients in
// [0, MLK_SUMS_A_MAX], b in [-MLK_SUMS_B_MAX, MLK_SUMS_B_MAX], b's cache
// entries within MLK_SUMS_B_ZETA_MAX in magnitude, as
// mlkem_mulcache_harness.c proves, and before a term other than the first
// each sum's magnitude is at most j * MLK_SUMS_TERM_MAX. After the term each sum's magnitude is at
// most (j + 1) * MLK_SUMS_TERM_MAX. mlkem_harness.c's stub assumes that result and asserts the
// domain at each call, and mlkem_ntt_harness.c and mlkem_poly_harness.c prove the domain's sources.
// One of the three chained-product formulas; mlkem_ntt_harness.c states the split.
#include "harness.h"

#include "mlkem_poly.c"

int16_t nondet_i16(void);
int32_t nondet_i32(void);
unsigned nondet_unsigned(void);

// Typed, fixed-index stores: filling through a byte pointer would make
// every store a whole-object update in the SSA (see mlkem_poly_harness.c).
static void fill_poly_range(mlk_poly *p, int16_t low, int16_t high) {
    for (unsigned i = 0; i < 256; i++) {
        int16_t c = nondet_i16();
        __CPROVER_assume(c >= low && c <= high);
        p->coeffs[i] = c;
    }
}

static void fill_cache_range(mlk_poly_mulcache *cache, int16_t bound) {
    for (unsigned i = 0; i < 128; i++) {
        int16_t c = nondet_i16();
        __CPROVER_assume(c >= -bound && c <= bound);
        cache->coeffs[i] = c;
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
    mlk_poly a;
    mlk_poly b;
    mlk_poly_mulcache cache;
    mlk_poly_sums sums;
#ifdef MLKEM_BASEMUL_FIRST
    unsigned j = 0;
#else
    unsigned j = nondet_unsigned();
    __CPROVER_assume(j >= 1 && j < MLKEM_RANK_1024);
#endif

    fill_poly_range(&a, 0, MLK_SUMS_A_MAX);
    fill_poly_range(&b, -MLK_SUMS_B_MAX, MLK_SUMS_B_MAX);
    fill_cache_range(&cache, MLK_SUMS_B_ZETA_MAX);
    // The first term writes every sum without reading it.
    fill_sums_range(&sums, (int32_t)j * MLK_SUMS_TERM_MAX);
    mlk_poly_basemul_sums(&sums, &a, &b, &cache, j);
    int32_t bound = (int32_t)(j + 1) * MLK_SUMS_TERM_MAX;
    for (unsigned i = 0; i < 256; i++) {
        __CPROVER_assert(sums.coeffs[i] >= -bound && sums.coeffs[i] <= bound,
                         "each sum within (j + 1) terms");
    }
    return 0;
}
