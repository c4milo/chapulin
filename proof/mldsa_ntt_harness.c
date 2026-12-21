// Proves: mldsa_poly.c's NTT and inverse NTT are memory-safe and UB-free,
// with the signed-overflow check on. The NTT's coefficients range over all
// of int32_t, and the inverse NTT's over its bound, [-2^23, 2^23), which
// MLD_INVERSE_MAX sets (docs/decisions.md 154 as amended). Every twiddle
// each one passes to mld_barrett_mul is at most (q - 1) / 2, and the value
// beside it is its twisted value, the two facts under which that product's
// result is under q (docs/decisions.md 360). The inverse NTT's sums double
// their bound each layer, and this formula shows that eight layers of them
// stay inside int32_t.
//
// The NTT's outputs are within MLD_NTT_MAX, the bound the sums of a row of
// A take for a transform's output (docs/decisions.md 154 as amended): the
// stubs' power-of-two bounds give at most 2^23 + 8 * 2^23.
//
// The coefficient functions are replaced with their contracts
// (proof/mldsa_stubs.h), so the formula holds no multiply.
// mldsa_coefficient proves the real functions meet those contracts on
// every input, but for the bound of mld_barrett_mul, which
// spec/lean/Spec/MlDsaBarrett.lean proves. Each transform gets freshly havocked coefficients, so
// neither is proved on the other's image only.
#include "harness.h"
#include "mldsa_poly.h"
#include "mldsa_stubs.h"

#include "mldsa_poly.c"

int32_t nondet_i32(void);

static void havoc_poly(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = nondet_i32();
    }
}

int main(void) {
    mld_poly p;
    havoc_poly(&p);
    mld_poly_ntt(&p);
    for (unsigned i = 0; i < MLD_N; i++) {
        __CPROVER_assert(p.coeffs[i] <= MLD_NTT_MAX && p.coeffs[i] >= -MLD_NTT_MAX,
                         "mld_poly_ntt: each output within MLD_NTT_MAX");
    }
    // The inverse NTT's bound: each coefficient a 24-bit value, sign extended.
    for (unsigned i = 0; i < MLD_N; i++) {
        p.coeffs[i] = nondet_coefficient();
    }
    mld_poly_invntt_tomont(&p);
    return 0;
}
