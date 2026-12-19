// Proves: mlk_poly_mulcache_compute is memory-safe and UB-free with the signed-overflow check on,
// and writes each entry within MLK_SUMS_B_ZETA_MAX in magnitude for b within [-MLK_SUMS_B_MAX,
// MLK_SUMS_B_MAX], as mlk_poly_ntt's Barrett reduction writes it (docs/decisions.md 344). Each
// entry is Barrett's product of one coefficient of b by one of the 64 twiddle factors of the
// products or by its negation. --conversion-check shows that no conversion to int16 changes a
// value. mlkem_basemul_harness.c takes the bound as the domain of the cache, and mlkem_harness.c's
// stub bounds the cache at the index it watches.
#include "harness.h"

#include "mlkem_poly.c"

int16_t nondet_i16(void);

// Typed, fixed-index stores: filling through a byte pointer would make
// every store a whole-object update in the SSA (see mlkem_poly_harness.c).
static void fill_poly_range(mlk_poly *p, int16_t low, int16_t high) {
    for (unsigned i = 0; i < 256; i++) {
        int16_t c = nondet_i16();
        __CPROVER_assume(c >= low && c <= high);
        p->coeffs[i] = c;
    }
}

int main(void) {
    mlk_poly b;
    mlk_poly_mulcache cache;
    fill_poly_range(&b, -MLK_SUMS_B_MAX, MLK_SUMS_B_MAX);
    mlk_poly_mulcache_compute(&cache, &b);
    for (unsigned i = 0; i < 128; i++) {
        __CPROVER_assert(cache.coeffs[i] >= -MLK_SUMS_B_ZETA_MAX &&
                             cache.coeffs[i] <= MLK_SUMS_B_ZETA_MAX,
                         "each entry within MLK_SUMS_B_ZETA_MAX");
    }
    return 0;
}
