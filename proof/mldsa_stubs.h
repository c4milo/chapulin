// The contracts of mldsa_poly.h's coefficient functions, for the harnesses
// that prove the loops over them: mldsa_ntt and mldsa_poly. Each stub
// asserts what its function requires and returns any value its function's
// bound allows. proof/mldsa_coefficient_harness.c proves each function
// meets that bound on every input, but for mld_barrett_mul's, which
// spec/lean/Spec/MlDsaBarrett.lean proves for the operands the stub
// requires.
//
// The includer includes harness.h and mldsa_poly.h first, then this
// header, then mldsa_poly.c. The defines below rename the calls in
// mldsa_poly.c, and mldsa_poly.h's include guard keeps that file's own
// include from reading the real bodies again (docs/proofs.md, "When a
// formula will not converge", step 4).
//
// Each bound is a power of two, written as a sign extension
// (docs/proofs.md): every result is in [-2^23, 2^23). That holds more than
// the functions return: mld_reduce32's results are within 6291200 and the
// two products' under q = 8380417, both below 2^23. The inverse NTT's
// sums still fit in int32_t at this bound: after eight layers a sum holds
// 256 values, at least -2^31 and below 2^31 - 255.
#ifndef CH_PROOF_MLDSA_STUBS_H
#define CH_PROOF_MLDSA_STUBS_H

#include "harness.h"
#include "mldsa_poly.h"

// A value in [-2^23, 2^23): the low 24 bits of a nondet word, sign extended.
static int32_t nondet_coefficient(void) {
    return (int32_t)(nondet_u32() << 8) >> 8;
}

static int32_t stub_reduce32(int32_t a) {
    (void)a;
    return nondet_coefficient();
}

// Twisted of spec/lean/Spec/MlDsaBarrett.lean: the twiddle within
// (q - 1) / 2, and the value beside it the even integer nearest
// zeta 2^32 / q (docs/decisions.md 360).
static int32_t stub_barrett_mul(int32_t a, int32_t zeta, int32_t zeta_twisted) {
    (void)a;
    __CPROVER_assert(zeta <= (MLD_Q - 1) / 2 && zeta >= -(MLD_Q - 1) / 2,
                     "mld_barrett_mul: the twiddle is at most (q - 1) / 2");
    int64_t gap = (int64_t)zeta * ((int64_t)1 << 32) - (int64_t)zeta_twisted * MLD_Q;
    __CPROVER_assert(
        zeta_twisted % 2 == 0 && gap < MLD_Q && gap > -MLD_Q,
        "mld_barrett_mul: the twisted value is the even integer nearest zeta 2^32 / q");
    return nondet_coefficient();
}

static int32_t stub_mul_reduced(int32_t a, int32_t b) {
    (void)a;
    (void)b;
    return nondet_coefficient();
}

// a in (-q, q) and b within MLD_NTT_MAX, the bounds of mld_mul_bounded and mld_row_product.
static void assert_row_operands(int32_t a, int32_t b) {
    __CPROVER_assert(a < MLD_Q && a > -MLD_Q, "row operand: a under q");
    __CPROVER_assert(b <= MLD_NTT_MAX && b >= -MLD_NTT_MAX, "row operand: b within MLD_NTT_MAX");
}

static int32_t stub_mul_bounded(int32_t a, int32_t b) {
    assert_row_operands(a, b);
    return nondet_coefficient();
}

// A value in [-2^50, 2^50): the low 51 bits of a nondet word, sign extended.
static int64_t stub_row_product(int32_t a, int32_t b) {
    assert_row_operands(a, b);
    return (int64_t)((uint64_t)nondet_i64() << 13) >> 13;
}

static int32_t stub_row_reduce(int64_t sum) {
    __CPROVER_assert(sum <= ((int64_t)MLD_ROW_PRODUCTS << 50) &&
                         sum >= -((int64_t)MLD_ROW_PRODUCTS << 50),
                     "mld_row_reduce: a sum of at most MLD_ROW_PRODUCTS products");
    return nondet_coefficient();
}

static uint32_t stub_use_hint_coefficient(int32_t w, uint32_t hint) {
    (void)w;
    __CPROVER_assert(hint <= 1, "mld_use_hint_coefficient: the hint is a bit");
    uint32_t r1 = nondet_u32();
    __CPROVER_assume(r1 < 16);
    return r1;
}

#define mld_reduce32 stub_reduce32
#define mld_barrett_mul stub_barrett_mul
#define mld_mul_reduced stub_mul_reduced
#define mld_mul_bounded stub_mul_bounded
#define mld_row_product stub_row_product
#define mld_row_reduce stub_row_reduce
#define mld_use_hint_coefficient stub_use_hint_coefficient

#endif
