// The p521_point.h stubs every harness above the point arithmetic
// shares: proof/p521_ecdh_harness.c. Each
// stub asserts the contract p521_point.h states for its arguments and
// havocs its output, so nothing a caller computes depends on a
// coordinate. The real bodies are proven in proof/p521_point_harness.c
// and proof/p521_point_ladder_harness.c.
//
// This is what keeps the formula solvable. p521_ecdh runs one scalar
// multiplication, which is 1,042 complete point additions; a proof that
// unrolled them over the real bodies returns no verdict, as
// proof/p256_point_stubs.h records for P-256's 512.
//
// Every output is stored through the point's own type, never a byte fill
// of one, which is what docs/proofs.md asks for: a byte fill writes the
// padding a p521_point may carry and reads back as an object the type
// system never produced.
#ifndef CH_PROOF_P521_POINT_STUBS_H
#define CH_PROOF_P521_POINT_STUBS_H

#include "harness.h"

#include "p521_point.h"

const p521_point p521_point_infinity = {
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
};

const p521_point p521_point_generator = {
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
};

static void havoc_point(p521_point *o) {
    __CPROVER_assert(__CPROVER_w_ok(o, sizeof *o), "point output writable");
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        o->x.word[i] = nondet_u32();
        o->y.word[i] = nondet_u32();
        o->z.word[i] = nondet_u32();
    }
}

void p521_point_add(p521_point *o, const p521_point *a, const p521_point *b) {
    __CPROVER_assert(__CPROVER_r_ok(a, sizeof *a), "add: first point readable");
    __CPROVER_assert(__CPROVER_r_ok(b, sizeof *b), "add: second point readable");
    havoc_point(o);
}

void p521_point_cswap(p521_point *a, p521_point *b, uint32_t mask) {
    __CPROVER_assert(mask == 0 || mask == UINT32_MAX, "cswap: the mask is 0 or all ones");
    havoc_point(a);
    havoc_point(b);
}

void p521_point_mul(p521_point *o, const p521_scalar *k, const p521_point *p) {
    __CPROVER_assert(__CPROVER_r_ok(k, sizeof *k), "mul: scalar readable");
    __CPROVER_assert(__CPROVER_r_ok(p, sizeof *p), "mul: point readable");
    havoc_point(o);
}

void p521_point_base_mul(p521_point *o, const p521_scalar *k) {
    __CPROVER_assert(__CPROVER_r_ok(k, sizeof *k), "base_mul: scalar readable");
    havoc_point(o);
}

uint32_t p521_point_from_bytes(p521_point *o, const uint8_t in[P521_POINT_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(in, P521_POINT_LEN), "from_bytes: input readable");
    havoc_point(o);
    return nondet_mask();
}

uint32_t p521_point_affine(uint8_t x[P521_FE_LEN], uint8_t y[P521_FE_LEN], const p521_point *a) {
    __CPROVER_assert(__CPROVER_w_ok(x, P521_FE_LEN), "affine: x writable");
    __CPROVER_assert(y == NULL || __CPROVER_w_ok(y, P521_FE_LEN), "affine: y writable or absent");
    __CPROVER_assert(__CPROVER_r_ok(a, sizeof *a), "affine: point readable");
    fill_nondet(x, P521_FE_LEN);
    if (y != NULL) {
        fill_nondet(y, P521_FE_LEN);
    }
    return nondet_mask();
}

#endif
