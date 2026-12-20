// Proves: every exported function in mldsa_poly.c but the two transforms
// is memory-safe and UB-free with the signed-overflow check on: the
// products in the NTT domain and the difference, over coefficients from
// all of int32_t; the unpacking of t1 and z and the hints, over every
// byte string; and both samplers, over every SHAKE stream. mldsa_ntt
// proves the transforms.
//
// The coefficient functions are replaced with their contracts
// (proof/mldsa_stubs.h), and mldsa_coefficient proves the real ones. The
// SHAKE sponge is stubbed to its pointer contract with arbitrary output,
// as in mlkem_poly_harness.c, and sha3_harness.c proves the real one. So
// the rejection samplers are proved over every stream, and their bounds,
// MLD_SAMPLE_BLOCKS and MLD_BALL_BYTES, are what make their loops end.
//
// mld_poly_use_hint gets a list of up to omega positions in any order, a
// superset of what mldsa.c passes after its HintBitUnpack checks. Every
// call gets freshly havocked operands. mldsa.c calls the products with the
// output aliased to an input, pointwise(e, c, e) and sub(s, s, e), so the
// harness calls those shapes too. mld_poly_sub writes each coefficient in
// the inverse NTT's bound, [-2^23, 2^23), which the verifier's inverse
// takes (docs/decisions.md 154 as amended): the stub of mld_reduce32 gives
// that bound, and mldsa_coefficient proves the real one writes at most
// 6291200. mld_poly_pointwise_acc takes bounds
// (docs/decisions.md 154 as amended): a under q, b within MLD_NTT_MAX and
// acc under 6q, which the harness assumes and the stub of mld_mul_bounded
// asserts again. mldsa_row proves mld_poly_row.
//
// A sample of A that succeeds holds coefficients in [0, q), which the
// sums of a row take for a. sample_step proves that one call of
// mld_sample_groups keeps it: from coefficients below j in [0, q), each
// coefficient below the j it returns is in [0, q). mld_sample_ntt_cpu
// starts at j = 0 and succeeds at j = MLD_N. The formula over the whole
// sampler did not finish in 17 minutes.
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

void shake128_init(shake *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake128_init: ctx writable");
    fill_nondet((uint8_t *)s, sizeof *s);
}

void shake256_init(shake *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake256_init: ctx writable");
    fill_nondet((uint8_t *)s, sizeof *s);
}

void shake128_init_public(shake *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake128_init_public: ctx writable");
    fill_nondet((uint8_t *)s, sizeof *s);
}

void shake_absorb(shake *s, const uint8_t *in, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake_absorb: ctx writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "shake_absorb: input readable");
}

void shake_squeeze(shake *s, uint8_t *out, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake_squeeze: ctx writable");
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(out, n), "shake_squeeze: output writable");
    fill_nondet(out, n);
}

// The groups of sample_step's call: eight, as many as one step of
// mld_sample_groups_neon hands mld_sample_groups. Each group is one turn
// of its loop, so the claim holds for any count.
#define SAMPLE_STEP_GROUPS 8

static void sample_step(void) {
    static mld_poly p;
    unsigned j = nondet_u32();
    __CPROVER_assume(j <= MLD_N);
    int sampled = 1;
    for (unsigned i = 0; i < MLD_N; i++) {
        int32_t v = nondet_i32();
        sampled = sampled && (i >= j || (v >= 0 && v < MLD_Q));
        p.coeffs[i] = v;
    }
    __CPROVER_assume(sampled);
    uint8_t groups[3 * SAMPLE_STEP_GROUPS];
    fill_nondet(groups, sizeof groups);
    unsigned end = mld_sample_groups(&p, j, groups, SAMPLE_STEP_GROUPS);
    __CPROVER_assert(end >= j && end <= MLD_N, "mld_sample_groups: j within [j, MLD_N]");
    unsigned n = nondet_u32();
    __CPROVER_assume(n < end);
    __CPROVER_assert(p.coeffs[n] >= 0 && p.coeffs[n] < MLD_Q,
                     "mld_sample_groups: each coefficient below j in [0, q)");
}

int main(void) {
    mld_poly a;
    mld_poly b;
    mld_poly r;
    uint8_t bytes[MLD_Z_BYTES];
    uint8_t w1[MLD_W1_BYTES];
    uint8_t hints[MLD_OMEGA];
    uint8_t rho[MLD_RHO_BYTES];
    uint8_t c_tilde[64];

    havoc_poly(&a);
    havoc_poly(&b);
    mld_poly_pointwise(&r, &a, &b);
    havoc_poly(&a);
    havoc_poly(&b);
    mld_poly_pointwise(&b, &a, &b);
    havoc_within(&a, MLD_Q - 1);
    havoc_within(&b, MLD_NTT_MAX);
    havoc_within(&r, 6 * MLD_Q - 1);
    mld_poly_pointwise_acc(&r, &a, &b);
    havoc_poly(&a);
    havoc_poly(&b);
    mld_poly_sub(&r, &a, &b);
    unsigned n = nondet_u32() % MLD_N;
    __CPROVER_assert(r.coeffs[n] >= -MLD_INVERSE_MAX - 1 && r.coeffs[n] <= MLD_INVERSE_MAX,
                     "mld_poly_sub: each coefficient in the inverse NTT's bound");
    havoc_poly(&a);
    havoc_poly(&b);
    mld_poly_sub(&a, &a, &b);
    __CPROVER_assert(a.coeffs[n] >= -MLD_INVERSE_MAX - 1 && a.coeffs[n] <= MLD_INVERSE_MAX,
                     "mld_poly_sub over a: each coefficient in the inverse NTT's bound");

    fill_nondet(bytes, MLD_T1_BYTES);
    mld_poly_unpack_t1_shifted(&r, bytes);
    fill_nondet(bytes, MLD_Z_BYTES);
    (void)mld_poly_unpack_z(&r, bytes);

    size_t hint_count = nondet_size_t();
    __CPROVER_assume(hint_count <= MLD_OMEGA);
    fill_nondet(hints, sizeof hints);
    havoc_poly(&a);
    mld_poly_use_hint(w1, &a, hints, hint_count);

    fill_nondet(rho, sizeof rho);
    (void)mld_sample_ntt(&r, rho, nondet_u8(), nondet_u8());
    sample_step();
    fill_nondet(c_tilde, sizeof c_tilde);
    (void)mld_sample_in_ball(&r, c_tilde);
    return 0;
}
