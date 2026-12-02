// Proves, for p521_point.c's addition, its reader and its affine writer:
//
//   memory safety and absence of UB in p521_point_add over unconstrained
//   coordinates, in every aliasing shape its callers use: separate
//   output, output over the first input, output over the second input,
//   and both inputs the same object, which is the doubling the ladder
//   performs;
//
//   memory safety and absence of UB in p521_point_from_bytes over any
//   133 bytes, and that its answer is 0 or all ones;
//
//   memory safety and absence of UB in p521_point_affine with and
//   without Y, and that its answer is a mask rather than a flag.
//
// Layered proof, in the shape proof/p256_point_harness.c uses: the field
// arithmetic is stubbed, and the real bodies are proven in
// proof/p521_field_harness.c. One p521_point_add runs 14 field products of
// 289 widening products each, and a proof that unrolled them would return
// no verdict.
//
// Not proven here: that the steps of p521_point_add compute the group
// law. That is an algebraic claim over the field. The steps are Renes,
// Costello and Batina's, as p256_point.c writes them, and the
// differential against spec/lean/Spec/P521.lean and Wycheproof's 661
// cases hold whole key exchanges to it.
#include "harness.h"

#include "p521_field_stubs.h"

#include "p521_point.c"

static void point_nondet(p521_point *p) {
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        p->x.word[i] = nondet_u32();
        p->y.word[i] = nondet_u32();
        p->z.word[i] = nondet_u32();
    }
}

// Every aliasing shape a caller uses, over unconstrained coordinates.
static void prove_add_aliasing(void) {
    p521_point a;
    p521_point b;
    p521_point o;
    point_nondet(&a);
    point_nondet(&b);
    p521_point_add(&o, &a, &b);
    point_nondet(&a);
    point_nondet(&b);
    p521_point_add(&a, &a, &b); // o == a
    point_nondet(&a);
    point_nondet(&b);
    p521_point_add(&b, &a, &b); // o == b
    point_nondet(&a);
    p521_point_add(&a, &a, &a); // o == a == b, the ladder's doubling
}

static void prove_from_bytes(void) {
    uint8_t in[P521_POINT_LEN];
    p521_point o;
    fill_nondet(in, sizeof in);
    uint32_t valid = p521_point_from_bytes(&o, in);
    __CPROVER_assert(valid == 0 || valid == UINT32_MAX,
                     "p521_point_from_bytes: the answer is a mask, not a flag");
}

static void prove_affine(void) {
    p521_point a;
    uint8_t x[P521_FE_LEN];
    uint8_t y[P521_FE_LEN];
    point_nondet(&a);
    fill_nondet(x, sizeof x);
    fill_nondet(y, sizeof y);
    uint32_t finite = p521_point_affine(x, y, &a);
    __CPROVER_assert(finite == 0 || finite == UINT32_MAX,
                     "p521_point_affine: the answer is a mask, not a flag");
    point_nondet(&a);
    finite = p521_point_affine(x, NULL, &a);
    __CPROVER_assert(finite == 0 || finite == UINT32_MAX,
                     "p521_point_affine: the answer without Y is a mask too");
}

int main(void) {
    prove_add_aliasing();
    prove_from_bytes();
    prove_affine();
    return 0;
}
