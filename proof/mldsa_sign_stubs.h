// The contracts of mldsa_sign_poly.h's coefficient functions, for the
// harnesses that prove the loops over them: mldsa_sign_ntt and
// mldsa_sign_poly. Each stub asserts what its function requires and
// returns any value its function's bound allows.
// proof/mldsa_sign_coefficient_harness.c proves each function meets that
// bound on every input, on both multiplies.
//
// The includer includes harness.h and mldsa_sign_poly.h first, then this
// header, then mldsa_sign_poly.c. The defines below rename the calls in
// mldsa_sign_poly.c, and mldsa_sign_poly.h's include guard keeps that
// file's own include from reading the real bodies again (docs/proofs.md,
// "When a formula will not converge", step 4).
//
// The bounds are proof/mldsa_stubs.h's: every reduced value and every
// product is in [-2^23, 2^23), a sign extension of 24 bits. mlds_freeze's
// contract is [0, q) and mlds_center's [-(q - 1) / 2, (q - 1) / 2], each
// written as the low 23 bits of a nondet word under an assumption. A
// product of a row is in [-2^50, 2^50), and its sum within MLD_L * 2^50,
// as in proof/mldsa_stubs.h.
#ifndef CH_PROOF_MLDSA_SIGN_STUBS_H
#define CH_PROOF_MLDSA_SIGN_STUBS_H

#include "harness.h"
#include "mldsa_sign_poly.h"

static int32_t nondet_sign_coefficient(void) {
    return (int32_t)(nondet_u32() << 8) >> 8;
}

static int32_t stub_sign_reduce32(int32_t a) {
    (void)a;
    return nondet_sign_coefficient();
}

// Twisted of spec/lean/Spec/MlDsaBarrett.lean, as proof/mldsa_stubs.h's
// stub_barrett_mul requires it (docs/decisions.md 360).
static int32_t stub_sign_barrett_mul(int32_t a, int32_t zeta, int32_t zeta_twisted) {
    (void)a;
    __CPROVER_assert(zeta <= (MLD_Q - 1) / 2 && zeta >= -(MLD_Q - 1) / 2,
                     "mlds_barrett_mul: the twiddle is at most (q - 1) / 2");
    int64_t gap = (int64_t)zeta * ((int64_t)1 << 32) - (int64_t)zeta_twisted * MLD_Q;
    __CPROVER_assert(
        zeta_twisted % 2 == 0 && gap < MLD_Q && gap > -MLD_Q,
        "mlds_barrett_mul: the twisted value is the even integer nearest zeta 2^32 / q");
    return nondet_sign_coefficient();
}

static int32_t stub_sign_mul_reduced(int32_t a, int32_t b) {
    (void)a;
    (void)b;
    return nondet_sign_coefficient();
}

static int32_t stub_sign_mul_plus(int32_t a, int32_t b, int32_t addend) {
    (void)a;
    (void)b;
    (void)addend;
    return nondet_sign_coefficient();
}

// a in (-q, q) and b within MLD_NTT_MAX, the bounds of mlds_row_product.
static int64_t stub_sign_row_product(int32_t a, int32_t b) {
    __CPROVER_assert(a < MLD_Q && a > -MLD_Q, "row operand: a under q");
    __CPROVER_assert(b <= MLD_NTT_MAX && b >= -MLD_NTT_MAX, "row operand: b within MLD_NTT_MAX");
    return (int64_t)((uint64_t)nondet_i64() << 13) >> 13;
}

static int32_t stub_sign_row_reduce(int64_t sum) {
    __CPROVER_assert(sum <= ((int64_t)MLD_L << 50) && sum >= -((int64_t)MLD_L << 50),
                     "mlds_row_reduce: a sum of at most MLD_L products");
    return nondet_sign_coefficient();
}

static int32_t stub_sign_freeze(int32_t a) {
    (void)a;
    int32_t r = (int32_t)(nondet_u32() >> 9);
    __CPROVER_assume(r < MLD_Q);
    return r;
}

static int32_t stub_sign_center(int32_t a) {
    (void)a;
    int32_t r = (int32_t)(nondet_u32() << 9) >> 9;
    __CPROVER_assume(r >= -(MLD_Q - 1) / 2 && r <= (MLD_Q - 1) / 2);
    return r;
}

#define mlds_reduce32 stub_sign_reduce32
#define mlds_barrett_mul stub_sign_barrett_mul
#define mlds_mul_reduced stub_sign_mul_reduced
#define mlds_mul_plus stub_sign_mul_plus
#define mlds_row_product stub_sign_row_product
#define mlds_row_reduce stub_sign_row_reduce
#define mlds_freeze stub_sign_freeze
#define mlds_center stub_sign_center

#endif
