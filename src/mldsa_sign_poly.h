// The constant-time ring arithmetic of ML-DSA-87 signing (FIPS 204
// sections 7.5 and 7.6, Appendix A), private to the signer's files
// (docs/decisions.md 159). mldsa_poly.c computes the same transforms for
// the verifier on public values, with the native widening multiply. Here
// every operand may be a secret: s1, s2, t0, y and the products with c.
// So every widening product goes through ct.h's ct_widemul_s, and no
// function here branches on a coefficient or indexes memory with one.
//
// A polynomial is mldsa_poly.h's mld_poly. As in mldsa_poly.h, every
// function takes every int32_t value in every coefficient: each one
// reduces its inputs before it adds or multiplies them. mlds_poly_row is
// the exception, under mld_poly_row's bounds. The coefficient
// functions sit in this header, so that a harness can replace each one
// with its contract (proof/mldsa_sign_stubs.h).
#ifndef CH_MLDSA_SIGN_POLY_H
#define CH_MLDSA_SIGN_POLY_H

#include <stdint.h>

#include "cpu_cfg.h"
#include "ct.h"
#include "mldsa_poly.h"
#include "mldsa_vector.h"

// A value congruent to a mod q, with |result| <= 6291200, for every int32_t
// a: a minus round(a / 2^23) times q. t is at most 256 in absolute value,
// and the difference fits int32_t, so the product and the difference run on
// uint32_t, where they wrap, and no widening multiply runs.
static inline int32_t mlds_reduce32(int32_t a) {
    int32_t t = (int32_t)(((int64_t)a + (1 << 22)) >> 23);
    return (int32_t)((uint32_t)a - (uint32_t)t * (uint32_t)MLD_Q);
}

// a * 2^-32 mod q for |a| at most 2^31 * q, under q in absolute value. The
// low 32 bits of a * q^-1 are a 32-bit product, and t * q is ct_widemul_s's.
static inline int32_t mlds_montgomery_reduce(int64_t a) {
    int32_t t = (int32_t)((uint32_t)(uint64_t)a * MLD_QINV);
    return (int32_t)((a - ct_widemul_s(t, MLD_Q)) >> 32);
}

// mldsa_poly.h's mld_barrett_mul, for |zeta| <= (q - 1) / 2, its twisted value and every int32_t
// a, with a * zeta_twisted on ct_widemul_s. a * zeta and t * q run on uint32_t, where they wrap,
// and the shift by 32 is a constant, so no value of a decides a branch.
static inline int32_t mlds_barrett_mul(int32_t a, int32_t zeta, int32_t zeta_twisted) {
    int32_t t = (int32_t)((ct_widemul_s(a, zeta_twisted) + ((int64_t)1 << 31)) >> 32);
    return (int32_t)((uint32_t)a * (uint32_t)zeta - (uint32_t)t * (uint32_t)MLD_Q);
}

// a * b * 2^-32 mod q, under q in absolute value, for every int32_t a and b.
static inline int32_t mlds_mul_reduced(int32_t a, int32_t b) {
    return mlds_montgomery_reduce(ct_widemul_s(mlds_reduce32(a), mlds_reduce32(b)));
}

// (a * b + addend) * 2^-32 mod q, under q in absolute value, for every int32_t a, b and addend:
// a alone is reduced, and 6291200 * 2^31 + 2^31 is below 2^31 * q.
static inline int32_t mlds_mul_plus(int32_t a, int32_t b, int32_t addend) {
    return mlds_montgomery_reduce(ct_widemul_s(mlds_reduce32(a), b) + addend);
}

// mldsa_poly.h's mld_row_product on ct_widemul_s, for the same operands.
static inline int64_t mlds_row_product(int32_t a, int32_t b) {
    return ct_widemul_s(a, b);
}

// mldsa_poly.h's mld_row_reduce on mlds_montgomery_reduce, for the same sums.
static inline int32_t mlds_row_reduce(int64_t sum) {
    return mlds_montgomery_reduce(sum);
}

// a mod q in [0, q), for every int32_t a. The reduced value lies in
// (-q, q), and the mask of its sign adds q to a negative one.
static inline int32_t mlds_freeze(int32_t a) {
    int32_t r = mlds_reduce32(a);
    return r + ((r >> 31) & MLD_Q);
}

// a mod+- q in [-(q - 1) / 2, (q - 1) / 2], for every int32_t a.
static inline int32_t mlds_center(int32_t a) {
    int32_t r = mlds_freeze(a);
    return r - ((((MLD_Q - 1) / 2) - r) >> 31 & MLD_Q);
}

// FIPS 204 Algorithm 41, NTT, as mld_poly_ntt computes it: the input is
// reduced first, and the output stays under 2^27 in absolute value.
void mlds_poly_ntt(mld_poly *p);

// FIPS 204 Algorithm 42, NTT^-1, times 2^32, as mld_poly_invntt_tomont
// computes it: each coefficient within MLD_INVERSE_MAX's bound, and none
// reduced first. The output is under q in absolute value.
void mlds_poly_invntt_tomont(mld_poly *p);

// r = a o b * 2^-32 (FIPS 204 Algorithm 45, MultiplyNTT). r may be a or b.
void mlds_poly_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b);

// mldsa_poly.h's mld_poly_row on mlds_row_product and mlds_row_reduce: the same sums, under
// the same bounds, with the same flags (docs/decisions.md 349). A row of A times NTT(y) or
// NTT(s1), whose coefficients are secret.
void mlds_poly_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                   unsigned count, unsigned flags);

// r = NTT^-1(a_hat o b_hat), each coefficient in [-(q - 1) / 2, (q - 1) / 2].
// For a_hat = NTT(c) and b_hat = NTT(s) this is the product c * s in R_q.
// r may be a_hat or b_hat.
void mlds_poly_product(mld_poly *r, const mld_poly *a_hat, const mld_poly *b_hat);

// r = NTT^-1(a_hat o b_hat + addend_hat), each coefficient in [-(q - 1) / 2, (q - 1) / 2],
// on mlds_mul_plus: one reduction for the product and the sum, whose 2^-32 the inverse
// transform's 2^32 cancels.
// For a_hat = NTT(c), b_hat = NTT(s1[j]) and addend_hat = NTT(y[j]) this is y[j] + c s1[j]
// mod+- q, which is z[j] (FIPS 204 Algorithm 7, step 21), since |z| is under q / 2
// (docs/decisions.md 349). r may be any of the three.
void mlds_poly_product_plus(mld_poly *r, const mld_poly *a_hat, const mld_poly *b_hat,
                            const mld_poly *addend_hat);

// p = NTT^-1(p), each coefficient in [0, q): the row of A * v after its sum. Requires each
// coefficient of p within MLD_INVERSE_MAX's bound, as a row's sum writes it.
void mlds_poly_invntt_freeze(mld_poly *p);

#if MLD_VECTOR
// mlds_center on each coefficient of p: each in [-(q - 1) / 2, (q - 1) / 2].
void mlds_poly_center(mld_poly *p);

// mlds_freeze on each coefficient of p: each in [0, q).
void mlds_poly_freeze(mld_poly *p);
#endif

// The dispatchers the signer's steps call, with the session's ch_cfg.cpu
// first (docs/decisions.md 172 and 174). Each computes what the mlds_poly_
// function of its name computes. In a host object, for a cpu that holds
// CH_CPU_CONSTANT_TIME_MULTIPLY, and on x86-64 CH_CPU_AVX2 beside it, it
// runs mldsa_vector.c's lanes, whose 32x32 products the multiply bit
// covers. For every other cpu, and in every other object, it runs the
// loops above on ct.h's 16x16 pieces. That is one branch per call, on cpu,
// which the caller chose and which is not secret. A call that holds no cpu
// passes 0, which names no lanes.
static inline int mlds_lanes_run(uint32_t cpu) {
    return mld_vector_runs(cpu, 1);
}

static inline void mlds_ntt(uint32_t cpu, mld_poly *p) {
#if MLD_VECTOR
    if (mlds_lanes_run(cpu)) {
        mld_lanes_ntt(cpu, p);
        return;
    }
#else
    (void)cpu;
#endif
    mlds_poly_ntt(p);
}

static inline void mlds_pointwise(uint32_t cpu, mld_poly *r, const mld_poly *a, const mld_poly *b) {
#if MLD_VECTOR
    if (mlds_lanes_run(cpu)) {
        mld_lanes_pointwise(cpu, r, a, b);
        return;
    }
#else
    (void)cpu;
#endif
    mlds_poly_pointwise(r, a, b);
}

static inline void mlds_row(uint32_t cpu, mld_poly *r, mld_row_sums *sum, const mld_poly *a,
                            const mld_poly *b, unsigned count, unsigned flags) {
#if MLD_VECTOR
    if (mlds_lanes_run(cpu)) {
        mld_lanes_row(cpu, r, sum, a, b, count, flags);
        return;
    }
#else
    (void)cpu;
#endif
    mlds_poly_row(r, sum, a, b, count, flags);
}

static inline void mlds_product(uint32_t cpu, mld_poly *r, const mld_poly *a_hat,
                                const mld_poly *b_hat) {
#if MLD_VECTOR
    if (mlds_lanes_run(cpu)) {
        mld_lanes_pointwise(cpu, r, a_hat, b_hat);
#if MLD_VECTOR_ROUND
        mld_lanes_invntt_center(cpu, r);
#else
        mld_lanes_invntt_tomont(cpu, r);
        mlds_poly_center(r);
#endif
        return;
    }
#else
    (void)cpu;
#endif
    mlds_poly_product(r, a_hat, b_hat);
}

static inline void mlds_product_plus(uint32_t cpu, mld_poly *r, const mld_poly *a_hat,
                                     const mld_poly *b_hat, const mld_poly *addend_hat) {
#if MLD_VECTOR
    if (mlds_lanes_run(cpu)) {
        mld_lanes_product_plus(cpu, r, a_hat, b_hat, addend_hat);
#if MLD_VECTOR_ROUND
        mld_lanes_invntt_center(cpu, r);
#else
        mld_lanes_invntt_tomont(cpu, r);
        mlds_poly_center(r);
#endif
        return;
    }
#else
    (void)cpu;
#endif
    mlds_poly_product_plus(r, a_hat, b_hat, addend_hat);
}

static inline void mlds_invntt_freeze(uint32_t cpu, mld_poly *p) {
#if MLD_VECTOR
    if (mlds_lanes_run(cpu)) {
#if MLD_VECTOR_ROUND
        mld_lanes_invntt_freeze(cpu, p);
#else
        mld_lanes_invntt_tomont(cpu, p);
        mlds_poly_freeze(p);
#endif
        return;
    }
#else
    (void)cpu;
#endif
    mlds_poly_invntt_freeze(p);
}

#endif
