// Proves: the coefficient functions in mldsa_poly.h meet the contracts
// proof/mldsa_stubs.h states for them, on every input, with the
// signed-overflow check on.
//
// - mld_reduce32: every int32_t input gives a result within 6291200, so
//   under 2^23 in absolute value, that differs from the input by a
//   multiple of q.
// - mld_barrett_mul: every int32_t operand, every twiddle within (q - 1) / 2
//   and every int32_t twisted value give no undefined behavior, and a
//   quotient that int32_t holds. This formula does not prove the stub's
//   bound, a result under q: the solver gave no answer in 40 minutes.
//   spec/lean/Spec/MlDsaBarrett.lean proves it on a model of the function,
//   and bin/mldsa_test holds the function to that model on 200,000 random
//   operands and on the edge operands of each twiddle (docs/decisions.md
//   360).
// - mld_mul_reduced: every pair of int32_t operands gives a result under q.
// - mld_mul_bounded: every a under q and b within MLD_NTT_MAX give a
//   result under q.
// - mld_row_product: the same operands give a product in [-2^50, 2^50).
// - mld_row_reduce: every sum within MLD_ROW_PRODUCTS * 2^50 gives a result
//   under q.
// - mld_use_hint_coefficient: every int32_t input and either hint give a
//   value in 0..15.
//
// The mldsa_ntt and mldsa_poly harnesses prove the loops over these
// functions with each one replaced by its contract. That composition gives
// up only the values: bin/mldsa_test holds those against FIPS 204's
// formulas, every Decompose and UseHint input among them.
#include "harness.h"

#include "mldsa_poly.h"

int32_t nondet_i32(void);

static void barrett_product(void) {
    int32_t a = nondet_i32();
    int32_t zeta = nondet_i32();
    __CPROVER_assume(zeta <= (MLD_Q - 1) / 2 && zeta >= -(MLD_Q - 1) / 2);
    int32_t zeta_twisted = nondet_i32();
    (void)mld_barrett_mul(a, zeta, zeta_twisted);
    int64_t t = ((int64_t)a * zeta_twisted + ((int64_t)1 << 31)) >> 32;
    __CPROVER_assert(t <= INT32_MAX && t >= INT32_MIN, "mld_barrett_mul: int32_t holds t");
}

int main(void) {
    int32_t a = nondet_i32();
    int32_t r = mld_reduce32(a);
    __CPROVER_assert(r <= 6291200 && r >= -6291200, "mld_reduce32: within 6291200");
    __CPROVER_assert(((int64_t)a - r) % MLD_Q == 0, "mld_reduce32: congruent mod q");

    barrett_product();

    int32_t x = nondet_i32();
    int32_t y = nondet_i32();
    int32_t product = mld_mul_reduced(x, y);
    __CPROVER_assert(product < MLD_Q && product > -MLD_Q, "mld_mul_reduced: under q");

    int32_t entry = nondet_i32();
    __CPROVER_assume(entry < MLD_Q && entry > -MLD_Q);
    int32_t transformed = nondet_i32();
    __CPROVER_assume(transformed <= MLD_NTT_MAX && transformed >= -MLD_NTT_MAX);
    int32_t bounded = mld_mul_bounded(entry, transformed);
    __CPROVER_assert(bounded < MLD_Q && bounded > -MLD_Q, "mld_mul_bounded: under q");
    int64_t row_product = mld_row_product(entry, transformed);
    __CPROVER_assert(row_product < ((int64_t)1 << 50) && row_product >= -((int64_t)1 << 50),
                     "mld_row_product: in [-2^50, 2^50)");

    int64_t sum = nondet_i64();
    __CPROVER_assume(sum <= ((int64_t)MLD_ROW_PRODUCTS << 50) &&
                     sum >= -((int64_t)MLD_ROW_PRODUCTS << 50));
    int32_t reduced = mld_row_reduce(sum);
    __CPROVER_assert(reduced < MLD_Q && reduced > -MLD_Q, "mld_row_reduce: under q");

    int32_t w = nondet_i32();
    uint32_t hint = nondet_u32();
    __CPROVER_assume(hint <= 1);
    uint32_t r1 = mld_use_hint_coefficient(w, hint);
    __CPROVER_assert(r1 < 16, "mld_use_hint_coefficient: a 4-bit value");
    return 0;
}
