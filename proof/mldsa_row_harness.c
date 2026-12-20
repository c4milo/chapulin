// Proves: mld_poly_row, the sum of a row of A times a vector with one
// reduction for each coefficient (docs/decisions.md 349), is memory-safe and
// UB-free with the signed-overflow check on, for every count from 1 to
// MLD_ROW_PRODUCTS, the verifier's eight (docs/decisions.md 349 as amended),
// and each of the four values of the flags. The entries of a are under q and
// the coefficients of b within MLD_NTT_MAX, the bounds the sums take
// (docs/decisions.md 154 as amended), and a stored sum holds the products of
// the row's earlier calls: within (MLD_ROW_PRODUCTS - count) * 2^50.
//
// The coefficient functions are replaced with their contracts
// (proof/mldsa_stubs.h): each product asserts the bounds of its operands and
// gives a value in [-2^50, 2^50), and the reduction asserts that its sum is
// within MLD_ROW_PRODUCTS * 2^50. mldsa_coefficient proves the real functions meet
// those contracts. Under MLD_ROW_FIRST and MLD_ROW_LAST together sum is
// NULL, as a caller passes it for a call that sums the whole row.
#include "harness.h"
#include "mldsa_poly.h"
#include "mldsa_stubs.h"

#include "mldsa_poly.c"

int32_t nondet_i32(void);

// Coefficients within max in absolute value.
// One assumption for the polynomial (proof/mldsa_sign_step_stubs.h, havoc_range).
static void havoc_within(mld_poly *p, int32_t max) {
    int within = 1;
    for (unsigned i = 0; i < MLD_N; i++) {
        int32_t v = nondet_i32();
        within = within && v <= max && v >= -max;
        p->coeffs[i] = v;
    }
    __CPROVER_assume(within);
}

static mld_poly entries[MLD_ROW_PRODUCTS];
static mld_poly vector[MLD_ROW_PRODUCTS];
static mld_row_sums sums;

int main(void) {
    unsigned count = nondet_u32();
    __CPROVER_assume(count >= 1 && count <= MLD_ROW_PRODUCTS);
    unsigned flags = nondet_u32() & (MLD_ROW_FIRST | MLD_ROW_LAST);
    for (unsigned k = 0; k < MLD_ROW_PRODUCTS; k++) {
        havoc_within(&entries[k], MLD_Q - 1);
        havoc_within(&vector[k], MLD_NTT_MAX);
    }
    const int64_t earlier = (int64_t)(MLD_ROW_PRODUCTS - count) << 50;
    int within = 1;
    for (unsigned i = 0; i < MLD_N; i++) {
        int64_t s = nondet_i64();
        within = within && s <= earlier && s >= -earlier;
        sums.coeffs[i] = s;
    }
    __CPROVER_assume(within);
    mld_row_sums *sum = flags == (MLD_ROW_FIRST | MLD_ROW_LAST) ? NULL : &sums;
    mld_poly r;
    mld_poly_row(&r, sum, entries, vector, count, flags);
    return 0;
}
