// The p521_field.h stubs every harness above the field shares. Each
// stub asserts the contract p521_field.h states for its arguments and
// havocs its output, so nothing a caller computes depends on a field
// value. The real bodies are proven in proof/p521_field_harness.c.
//
// This is the layering hkdf_harness.c uses, and the reason it exists is
// arithmetic size: one complete point addition runs 14 field products,
// each 289 widening products, and one scalar multiplication runs 1,042
// additions. Unrolling that over the real bodies is the shape
// docs/proofs.md says returns no verdict.
#ifndef CH_PROOF_P521_FIELD_STUBS_H
#define CH_PROOF_P521_FIELD_STUBS_H

#include "harness.h"

#include "p521_field.h"

const p521_fe p521_fe_zero = {
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};
const p521_fe p521_fe_one = {
    {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
};

#define STUB_W_OK(p, n) __CPROVER_assert(__CPROVER_w_ok(p, n), "field output writable")
#define STUB_R_OK(p, n) __CPROVER_assert(__CPROVER_r_ok(p, n), "field input readable")

static void havoc_fe(p521_fe *o) {
    STUB_W_OK(o, sizeof *o);
    for (size_t i = 0; i < P521_FE_WORDS; i++) {
        o->word[i] = nondet_u32();
    }
}

static void check_fe_readable(const p521_fe *a) {
    STUB_R_OK(a, sizeof *a);
}

void p521_fe_mul(p521_fe *o, const p521_fe *a, const p521_fe *b) {
    check_fe_readable(a);
    check_fe_readable(b);
    havoc_fe(o);
}

void p521_fe_sqr(p521_fe *o, const p521_fe *a) {
    check_fe_readable(a);
    havoc_fe(o);
}

void p521_fe_add(p521_fe *o, const p521_fe *a, const p521_fe *b) {
    check_fe_readable(a);
    check_fe_readable(b);
    havoc_fe(o);
}

void p521_fe_sub(p521_fe *o, const p521_fe *a, const p521_fe *b) {
    check_fe_readable(a);
    check_fe_readable(b);
    havoc_fe(o);
}

void p521_fe_inv(p521_fe *o, const p521_fe *a) {
    check_fe_readable(a);
    havoc_fe(o);
}

void p521_fe_cswap(p521_fe *a, p521_fe *b, uint32_t mask) {
    __CPROVER_assert(mask == 0 || mask == UINT32_MAX, "p521_fe_cswap: the mask is 0 or all ones");
    havoc_fe(a);
    havoc_fe(b);
}

void p521_fe_from_bytes(p521_fe *o, const uint8_t in[P521_FE_LEN]) {
    STUB_R_OK(in, P521_FE_LEN);
    havoc_fe(o);
}

void p521_fe_to_bytes(uint8_t out[P521_FE_LEN], const p521_fe *a) {
    STUB_W_OK(out, P521_FE_LEN);
    check_fe_readable(a);
    fill_nondet(out, P521_FE_LEN);
}

uint32_t p521_fe_reduced_mask(const p521_fe *a) {
    check_fe_readable(a);
    return nondet_mask();
}

uint32_t p521_fe_zero_mask(const p521_fe *a) {
    check_fe_readable(a);
    return nondet_mask();
}

uint32_t p521_fe_equal_mask(const p521_fe *a, const p521_fe *b) {
    check_fe_readable(a);
    check_fe_readable(b);
    return nondet_mask();
}

#endif
