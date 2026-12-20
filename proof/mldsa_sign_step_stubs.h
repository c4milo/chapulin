// The contracts of the layers one round of ML-DSA-87's rejection loop
// calls, for the harnesses of mldsa_sign_steps.c: mldsa_sign_commit,
// mldsa_sign_response and mldsa_sign_hint_row. Each stub asserts what its
// function requires and havocs its outputs to any value its contract
// allows, and each verdict to either answer:
//  - the polynomial layer, which mldsa_sign_poly, mldsa_sign_row and
//    mldsa_sign_ntt prove: a product's coefficients centered, a frozen
//    row's in [0, q), a transform's within MLD_NTT_MAX. The stub of the row
//    sums asserts their bounds (docs/decisions.md 154 as amended) at
//    each entry and coefficient, and counts a row's products
//    across its calls: MLD_ROW_FIRST starts the count, and MLD_ROW_LAST
//    needs MLD_L. A row writes each coefficient in the inverse NTT's
//    bound, [-2^23, 2^23), and the stub of the inverse NTT that ends in a
//    freeze asserts that bound;
//  - the encodings and samplers, which mldsa_sign_pack and
//    mldsa_sign_samplers prove: y in (-gamma1, gamma1], c in {-1, 0, 1},
//    an unpacked polynomial in (offset - 2^bits, offset];
//  - the verifier's sampler of A, whose entries are in [0, q)
//    (mldsa_poly), and the SHAKE sponge, to their pointer contracts, as in
//    mldsa_poly_harness.c;
//  - the coefficient functions the steps call, which
//    mldsa_sign_coefficient proves, with their domains asserted: every
//    value decomposed is in [0, q), and every value checked against a
//    norm bound is under 2^30.
//
// The includer includes this header before mldsa_sign_steps.c. This
// header includes mldsa_sign_pack.h and mldsa_sign_poly.h first, so the
// defines rename the coefficient calls in mldsa_sign_steps.c alone, and
// the headers' include guards keep its own includes from reading the real
// bodies again.
#ifndef CH_PROOF_MLDSA_SIGN_STEP_STUBS_H
#define CH_PROOF_MLDSA_SIGN_STEP_STUBS_H

#include "harness.h"
#include "mldsa_sign_pack.h"
#include "mldsa_sign_poly.h"
#include "mldsa_sign_steps.h"
#include "sha3.h"

int32_t nondet_i32(void);

static int32_t stub_round_freeze(int32_t a) {
    (void)a;
    int32_t r = (int32_t)(nondet_u32() >> 9);
    __CPROVER_assume(r < MLD_Q);
    return r;
}

static int32_t stub_round_decompose(int32_t r, int32_t *r0) {
    __CPROVER_assert(r >= 0 && r < MLD_Q, "mlds_decompose: r in [0, q)");
    int32_t low = (int32_t)(nondet_u32() << 13) >> 13;
    __CPROVER_assume(low >= -MLD_GAMMA2 && low <= MLD_GAMMA2);
    *r0 = low;
    return (int32_t)(nondet_u32() & 15U);
}

static uint32_t stub_round_at_least(int32_t a, int32_t bound) {
    __CPROVER_assert(a < (1 << 30) && a > -(1 << 30), "mlds_at_least: |a| under 2^30");
    __CPROVER_assert(bound >= 1 && bound <= (1 << 30), "mlds_at_least: a bound it takes");
    return nondet_u32() & 1U;
}

#define mlds_freeze stub_round_freeze
#define mlds_decompose stub_round_decompose
#define mlds_at_least stub_round_at_least

mld_poly nondet_mld_poly(void);

// Each stub writes a polynomial in one assignment of its own type.
static void havoc_poly(mld_poly *p) {
    __CPROVER_assert(__CPROVER_w_ok(p, sizeof *p), "poly output writable");
    *p = nondet_mld_poly();
}

// Coefficients in [lo, hi], under one assumption for the polynomial. CBMC 6.11 joins every
// assumption into the implication of each assertion after it, so the clauses grow with the product
// of the two counts. With an assumption for each coefficient, the mldsa_sign_commit formula held
// 59.7M clauses, and with one for each polynomial 12.1M.
static void havoc_range(mld_poly *p, int32_t lo, int32_t hi) {
    __CPROVER_assert(__CPROVER_w_ok(p, sizeof *p), "poly output writable");
    mld_poly fresh = nondet_mld_poly();
    int in_range = 1;
    for (unsigned i = 0; i < MLD_N; i++) {
        in_range = in_range && fresh.coeffs[i] >= lo && fresh.coeffs[i] <= hi;
    }
    __CPROVER_assume(in_range);
    *p = fresh;
}

static void assert_poly_readable(const mld_poly *p) {
    __CPROVER_assert(__CPROVER_r_ok(p, sizeof *p), "poly input readable");
}

// The inverse NTT's bound on its input, [-2^23, 2^23) (docs/decisions.md 154 as amended), at a
// nondet coefficient, so the assertion holds for each one.
static void assert_inverse_input(const mld_poly *p) {
    unsigned n = nondet_u32() % MLD_N;
    __CPROVER_assert(p->coeffs[n] >= -MLD_INVERSE_MAX - 1 && p->coeffs[n] <= MLD_INVERSE_MAX,
                     "inverse NTT: each coefficient in its bound");
}

static uint32_t nondet_bit(void) {
    return nondet_u32() & 1U;
}

void mlds_poly_ntt(mld_poly *p) {
    havoc_range(p, -MLD_NTT_MAX, MLD_NTT_MAX);
}

void mlds_poly_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    assert_poly_readable(a);
    assert_poly_readable(b);
    havoc_poly(r);
}

// The products a row has summed since its MLD_ROW_FIRST call.
static unsigned row_products;

// The contract of a call of a row's sums, the loop's and the lanes' alike.
static void stub_row_call(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                          unsigned count, unsigned flags) {
    __CPROVER_assert(count >= 1 && count <= MLD_L, "mlds_poly_row: count from 1 to MLD_L");
    __CPROVER_assert((flags & ~(MLD_ROW_FIRST | MLD_ROW_LAST)) == 0, "mlds_poly_row: its flags");
    __CPROVER_assert(__CPROVER_r_ok(a, count * sizeof *a) && __CPROVER_r_ok(b, count * sizeof *b),
                     "mlds_poly_row: the entries and the vector readable");
    // Each entry at a constant index, and one nondet coefficient of each, so the assertions hold
    // for every coefficient. A nondet entry index read the round state at a symbolic offset, and
    // the mldsa_sign_commit formula passed 12 GB in 60 s.
    for (unsigned k = 0; k < count; k++) {
        unsigned n = nondet_u32() % MLD_N;
        __CPROVER_assert(a[k].coeffs[n] < MLD_Q && a[k].coeffs[n] > -MLD_Q,
                         "mlds_poly_row: each entry under q");
        __CPROVER_assert(b[k].coeffs[n] <= MLD_NTT_MAX && b[k].coeffs[n] >= -MLD_NTT_MAX,
                         "mlds_poly_row: each coefficient of the vector within MLD_NTT_MAX");
    }
    row_products = (flags & MLD_ROW_FIRST) != 0 ? count : row_products + count;
    __CPROVER_assert(row_products <= MLD_L, "mlds_poly_row: at most MLD_L products a row");
    if ((flags & MLD_ROW_LAST) != 0) {
        __CPROVER_assert(row_products == MLD_L, "mlds_poly_row: a row of MLD_L products");
        // Each coefficient is mlds_row_reduce's, in the inverse NTT's bound.
        havoc_range(r, -MLD_INVERSE_MAX - 1, MLD_INVERSE_MAX);
        return;
    }
    __CPROVER_assert(__CPROVER_w_ok(sum, sizeof *sum), "mlds_poly_row: sum writable");
}

void mlds_poly_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                   unsigned count, unsigned flags) {
    stub_row_call(r, sum, a, b, count, flags);
}

void mlds_poly_product_plus(mld_poly *r, const mld_poly *a_hat, const mld_poly *b_hat,
                            const mld_poly *addend_hat) {
    assert_poly_readable(a_hat);
    assert_poly_readable(b_hat);
    assert_poly_readable(addend_hat);
    havoc_range(r, -(MLD_Q - 1) / 2, (MLD_Q - 1) / 2);
}

void mlds_poly_product(mld_poly *r, const mld_poly *a_hat, const mld_poly *b_hat) {
    assert_poly_readable(a_hat);
    assert_poly_readable(b_hat);
    havoc_range(r, -(MLD_Q - 1) / 2, (MLD_Q - 1) / 2);
}

void mlds_poly_invntt_freeze(mld_poly *p) {
    assert_inverse_input(p);
    havoc_range(p, 0, MLD_Q - 1);
}

void mlds_pack(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    (void)offset;
    assert_poly_readable(p);
    __CPROVER_assert(bits == 3 || bits == 4 || bits == 10 || bits == 13 || bits == 20,
                     "mlds_pack: a width the signer packs");
    __CPROVER_assert(__CPROVER_w_ok(out, (size_t)32 * bits), "mlds_pack: output writable");
    __CPROVER_havoc_slice(out, (size_t)32 * bits);
}

void mlds_unpack(mld_poly *p, const uint8_t *in, unsigned bits, int32_t offset) {
    __CPROVER_assert(bits == 3 || bits == 13 || bits == 20, "mlds_unpack: s2, t0 or y");
    __CPROVER_assert(__CPROVER_r_ok(in, (size_t)32 * bits), "mlds_unpack: input readable");
    havoc_range(p, offset - (1 << bits) + 1, offset);
}

uint32_t mlds_unpack_eta(mld_poly *p, const uint8_t in[MLDS_ETA_BYTES]) {
    __CPROVER_assert(__CPROVER_r_ok(in, MLDS_ETA_BYTES), "mlds_unpack_eta: input readable");
    havoc_range(p, -5, 2);
    return nondet_bit();
}

uint32_t mlds_sample_eta(uint32_t cpu, mld_poly *p, const uint8_t rho_prime[64], uint16_t nonce) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(rho_prime, 64), "mlds_sample_eta: rho' readable");
    __CPROVER_assert(nonce < MLD_L + MLD_K, "mlds_sample_eta: the nonce of s1 or s2");
    havoc_range(p, -MLDS_ETA, MLDS_ETA);
    return nondet_bit();
}

#ifdef MLDS_WIDE_STREAMS
// A host object's secret streams, several at a time on the multi-state Keccak, to the contract
// of keccak_avx2.h and keccak_neon.h: each input readable, each stream writable. CBMC cannot
// read the kernels' intrinsics, so bin/mldsa_avx2_equiv_test and bin/keccak_neon_equiv_test
// hold them to sha3.c (docs/decisions.md 309).
static void stub_streams(uint8_t *const *out, size_t blocks, const uint8_t *const *in, size_t n) {
    __CPROVER_assert(blocks >= 1 && n < SHAKE256_RATE, "secret streams: blocks and input length");
    for (unsigned k = 0; k < MLDS_WIDE_STREAMS; k++) {
        __CPROVER_assert(__CPROVER_r_ok(in[k], n), "secret streams: each input readable");
        __CPROVER_assert(__CPROVER_w_ok(out[k], blocks * SHAKE256_RATE),
                         "secret streams: each stream writable");
        __CPROVER_havoc_slice(out[k], blocks * SHAKE256_RATE);
    }
}

#ifdef __x86_64__
void mlds_shake256_avx2(uint8_t *const out[MLDS_AVX2_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_AVX2_STREAMS], size_t n, unsigned count,
                        uint32_t cpu) {
    (void)cpu;
    __CPROVER_assert(count >= 2 && count <= MLDS_AVX2_STREAMS, "secret streams: count");
    stub_streams(out, blocks, in, n);
}
#else
void mlds_shake256_neon(uint32_t cpu, uint8_t *const out[MLDS_NEON_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_NEON_STREAMS], size_t n) {
    (void)cpu;
    stub_streams(out, blocks, in, n);
}
#endif

uint32_t mlds_eta_from_stream_cpu(uint32_t cpu, mld_poly *p,
                                  const uint8_t stream[MLDS_ETA_STREAM_BYTES]) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(stream, MLDS_ETA_STREAM_BYTES),
                     "mlds_eta_from_stream_cpu: stream readable");
    havoc_range(p, -MLDS_ETA, MLDS_ETA);
    return nondet_bit();
}
#endif

void mlds_expand_mask(uint32_t cpu, mld_poly *p, const uint8_t rho2[64], uint16_t nonce) {
    (void)cpu;
    (void)nonce;
    __CPROVER_assert(__CPROVER_r_ok(rho2, 64), "mlds_expand_mask: rho'' readable");
    havoc_range(p, -MLD_GAMMA1 + 1, MLD_GAMMA1);
}

uint32_t mlds_sample_in_ball(uint32_t cpu, mld_poly *c, const uint8_t c_tilde[64]) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(c_tilde, 64), "mlds_sample_in_ball: c-tilde readable");
    havoc_range(c, -1, 1);
    return nondet_bit();
}

int mld_sample_ntt_cpu(uint32_t cpu, mld_poly *p, const uint8_t rho[MLD_RHO_BYTES], uint8_t s,
                       uint8_t r) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(rho, MLD_RHO_BYTES), "rho readable");
    __CPROVER_assert(s < MLD_L && r < MLD_K, "A's entry is inside the matrix");
    havoc_range(p, 0, MLD_Q - 1);
    return (int)nondet_bit();
}

void shake256_init(shake *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "shake256_init: ctx writable");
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

#endif
