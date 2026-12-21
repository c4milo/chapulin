// The NTT and the inverse NTT of mldsa_vector.c's NEON arm, in two passes
// over the polynomial each. mldsa_vector.c includes this file once, in its
// NEON arm, after its definitions of lanes and reduce32, and no other source
// includes it. It is a header of its own so that mldsa_vector.c stays under
// the 500 lines CLAUDE.md sets: every function here is static and compiles
// into mldsa_vector.c's object (docs/decisions.md 313).
#ifndef CH_MLDSA_NEON_NTT_H
#define CH_MLDSA_NEON_NTT_H

// Four vectors as a 4x4 matrix of coefficients: row r, lane l moves to row
// l, lane r. TRN1 and TRN2 exchange the odd lanes of rows 0 and 1 and of
// rows 2 and 3, and the 64-bit halves then move across.
static inline void transpose(lanes v[4]) {
    int32x4x2_t first = vtrnq_s32(v[0], v[1]);
    int32x4x2_t second = vtrnq_s32(v[2], v[3]);
    v[0] = vcombine_s32(vget_low_s32(first.val[0]), vget_low_s32(second.val[0]));
    v[1] = vcombine_s32(vget_low_s32(first.val[1]), vget_low_s32(second.val[1]));
    v[2] = vcombine_s32(vget_high_s32(first.val[0]), vget_high_s32(second.val[0]));
    v[3] = vcombine_s32(vget_high_s32(first.val[1]), vget_high_s32(second.val[1]));
}

// montgomery_multiply(a, z) for a twiddle factor z, with zq = z * q^-1 mod
// 2^32 computed once for many products. The low 32 bits of (a * z) * q^-1
// and of a * zq are the same bits, so one MUL gives t, and the lane holds
// the value montgomery_multiply computes. z is a twiddle factor or 41978,
// under q in absolute value, so SQDMULH does not saturate.
static inline lanes multiply_twisted(lanes a, lanes z, lanes zq) {
    lanes t = vmulq_s32(a, zq);
    return vhsubq_s32(vqdmulhq_s32(a, z), vqdmulhq_s32(t, vdupq_n_s32(MLD_Q)));
}

// multiply_twisted with lane l of z and of zq as the twiddle factor. l must
// be a constant, so this is a macro.
#define MULTIPLY_LANE(a, z, zq, l)                                                                 \
    vhsubq_s32(vqdmulhq_laneq_s32((a), (z), (l)),                                                  \
               vqdmulhq_s32(vmulq_laneq_s32((a), (zq), (l)), vdupq_n_s32(MLD_Q)))

#ifdef MLD_NEON_BARRETT_EXPERIMENT
// EXPERIMENT, not for main: each product of both transforms on Barrett's product, a * w - t * q
// with t = round(a * wb / 2^31), where w is a twiddle factor in the normal domain and wb its
// twist (mldsa_zetas_barrett.h). The product is congruent to the Montgomery one and under q, so
// the coefficients differ from the loops' and only the N2 profile builds it.
#include "mldsa_zetas_barrett.h"
static inline lanes multiply_barrett(lanes a, lanes w, lanes wb) {
    return vmlsq_s32(vmulq_s32(a, w), vqrdmulhq_s32(a, wb), vdupq_n_s32(MLD_Q));
}
#define multiply_twisted multiply_barrett
#undef MULTIPLY_LANE
#define MULTIPLY_LANE(a, w, wb, l)                                                                 \
    vmlsq_s32(vmulq_laneq_s32((a), (w), (l)), vqrdmulhq_laneq_s32((a), (wb), (l)),                 \
              vdupq_n_s32(MLD_Q))
#define NTT_ZETAS MLD_ZETAS_BARRETT
#define NTT_FACTORS MLD_ZETAS_BARRETT_TWIST
#else
#define NTT_ZETAS MLD_ZETAS
#define NTT_FACTORS MLD_ZETAS_QINV
#endif

// The twiddle factors of z, each times q^-1 mod 2^32.
static inline lanes twisted(lanes z) {
    return vmulq_s32(z, vdupq_n_s32((int32_t)MLD_QINV));
}

// The address of a table of twiddle factors, through an empty asm
// statement, so the compiler cannot read the entries at compile time. Each
// pass loads the factors and their products with q^-1, the entries of
// mldsa_zetas_qinv.h, from the tables. Where the compiler knew a vector of
// factors, gcc 16.2 wrote each product as MOV, MOVK and DUP inside the
// strided loop, and multiplied by the duplicate. Lane l of a loaded vector
// serves the same multiply. The inverse block pass reverses its factors of
// span 1 and 2, so it multiplies each reversed factor by q^-1 in place of a
// load and a reversal of the products (docs/decisions.md 313 as amended).
static inline const int32_t *table(const int32_t *entries) {
    __asm__("" : "+r"(entries));
    return entries;
}

// mld_poly_ntt's butterfly on four pairs: lo + zeta*hi and lo - zeta*hi,
// with a vector of twiddle factors, and with one lane of it.
static inline void butterfly(lanes *lo, lanes *hi, lanes z, lanes zq) {
    lanes t = multiply_twisted(*hi, z, zq);
    *hi = vsubq_s32(*lo, t);
    *lo = vaddq_s32(*lo, t);
}

#define BUTTERFLY_LANE(lo, hi, z, zq, l)                                                           \
    do {                                                                                           \
        lanes t_ = MULTIPLY_LANE((hi), (z), (zq), (l));                                            \
        (hi) = vsubq_s32((lo), t_);                                                                \
        (lo) = vaddq_s32((lo), t_);                                                                \
    } while (0)

// mld_poly_invntt_tomont's butterfly on four pairs: lo + hi, and
// -zeta*(lo - hi), with zeta the twiddle factor before the loop negates it.
// The loop multiplies lo - hi by -zeta, and this one multiplies hi - lo by
// zeta. The two 64-bit products are equal, so the lanes hold the loop's
// values. Neither difference reaches 2^31 in absolute value.
static inline void butterfly_inverse(lanes *lo, lanes *hi, lanes z, lanes zq) {
    lanes t = *lo;
    *lo = vaddq_s32(t, *hi);
    *hi = multiply_twisted(vsubq_s32(*hi, t), z, zq);
}

#define BUTTERFLY_INVERSE_LANE(lo, hi, z, zq, l)                                                   \
    do {                                                                                           \
        lanes s_ = (lo);                                                                           \
        (lo) = vaddq_s32(s_, (hi));                                                                \
        (hi) = MULTIPLY_LANE(vsubq_s32((hi), s_), (z), (zq), (l));                                 \
    } while (0)

// The four lanes of v in the reverse order.
static inline lanes reversed(lanes v) {
    lanes swapped = vrev64q_s32(v);
    return vextq_s32(swapped, swapped, 2);
}

// Each transform runs in two passes over the polynomial, and each pass
// keeps 16 vectors, 64 coefficients, in registers through four layers. Each
// butterfly reads the twiddle factor the loop reads for its pair, so each
// lane computes the loop's value. The order of the butterflies changes no
// value, because the butterflies of a layer read and write disjoint pairs.
//
// The strided pass holds coefficients o + 16k to o + 16k + 3 in vector k,
// for k from 0 to 15, for o from 0 to 12 in steps of 4. The layers of span
// 128, 64, 32 and 16 pair coefficients 16 apart or more, so each pairs
// vector k with vector k + span / 16. The loop's twiddle indices for those
// layers are 1 to 15: lane m % 4 of z[m / 4].
//
// The block pass holds four blocks of 16 consecutive coefficients, four
// vectors each. The layers of span 8 and 4 pair two vectors of a block.
// The layers of span 2 and 1 pair coefficients inside a vector, so the
// pass transposes each block for them: lane g of vector k then holds
// coefficient 4g + k of the block.
//
// Each loop over the vectors of a pass carries #pragma GCC unroll 16, which
// covers every count here. gcc 16.2 kept the array that a rolled loop
// indexes in its stack frame, and wrote and read the vectors there between
// the layers. Its inverse NTT ran 1.4 times the instructions of clang 23's,
// and its NTT 1.2 times. Unrolled, gcc keeps the vectors in registers, but
// one vector of the inverse block pass. clang reads the pragma too
// (docs/decisions.md 338).

// The forward layers of span 128 to 16, with the loop's reduction of each
// coefficient at the start.
static void forward_strided(int32_t *w) {
    const int32_t *zetas = table(NTT_ZETAS);
    const int32_t *zetas_qinv = table(NTT_FACTORS);
    const lanes z[4] = {vld1q_s32(zetas), vld1q_s32(zetas + 4), vld1q_s32(zetas + 8),
                        vld1q_s32(zetas + 12)};
    const lanes zq[4] = {vld1q_s32(zetas_qinv), vld1q_s32(zetas_qinv + 4),
                         vld1q_s32(zetas_qinv + 8), vld1q_s32(zetas_qinv + 12)};
    for (size_t o = 0; o < 16; o += 4) {
        lanes v[16];
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            v[k] = reduce32(vld1q_s32(w + o + 16 * k));
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 8; k++) {
            BUTTERFLY_LANE(v[k], v[k + 8], z[0], zq[0], 1);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 4; k++) {
            BUTTERFLY_LANE(v[k], v[k + 4], z[0], zq[0], 2);
            BUTTERFLY_LANE(v[k + 8], v[k + 12], z[0], zq[0], 3);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 2; k++) {
            BUTTERFLY_LANE(v[k], v[k + 2], z[1], zq[1], 0);
            BUTTERFLY_LANE(v[k + 4], v[k + 6], z[1], zq[1], 1);
            BUTTERFLY_LANE(v[k + 8], v[k + 10], z[1], zq[1], 2);
            BUTTERFLY_LANE(v[k + 12], v[k + 14], z[1], zq[1], 3);
        }
        BUTTERFLY_LANE(v[0], v[1], z[2], zq[2], 0);
        BUTTERFLY_LANE(v[2], v[3], z[2], zq[2], 1);
        BUTTERFLY_LANE(v[4], v[5], z[2], zq[2], 2);
        BUTTERFLY_LANE(v[6], v[7], z[2], zq[2], 3);
        BUTTERFLY_LANE(v[8], v[9], z[3], zq[3], 0);
        BUTTERFLY_LANE(v[10], v[11], z[3], zq[3], 1);
        BUTTERFLY_LANE(v[12], v[13], z[3], zq[3], 2);
        BUTTERFLY_LANE(v[14], v[15], z[3], zq[3], 3);
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            vst1q_s32(w + o + 16 * k, v[k]);
        }
    }
}

// The forward layers of span 8 and 4 on the four vectors at v, which hold
// block h of the four. For block b = first + h the loop reads twiddle
// 16 + b for span 8, and 32 + 2b and 33 + 2b for span 4. Lane h of z8 and of
// z4 holds them.
#define FORWARD_SPANS_8_4(v, h, z8, zq8, z4, zq4)                                                  \
    do {                                                                                           \
        BUTTERFLY_LANE((v)[0], (v)[2], (z8), (zq8), (h));                                          \
        BUTTERFLY_LANE((v)[1], (v)[3], (z8), (zq8), (h));                                          \
        BUTTERFLY_LANE((v)[0], (v)[1], (z4).val[0], (zq4).val[0], (h));                            \
        BUTTERFLY_LANE((v)[2], (v)[3], (z4).val[1], (zq4).val[1], (h));                            \
    } while (0)

// The forward layers of span 8 to 1 on blocks first to first + 3, the
// coefficients 16 * first to 16 * first + 63. For block b the loop reads
// twiddles 64 + 4b to 67 + 4b for the pairs of span 2, one for each lane
// after the transpose, and 128 + 8b + 2g and 129 + 8b + 2g for the two
// pairs of span 1 in lane g. VST4 writes lane g of the four vectors to
// coefficients 4g to 4g + 3, so the store undoes the transpose.
static void forward_blocks(int32_t *w, size_t first) {
    lanes v[16];
#pragma GCC unroll 16
    for (size_t k = 0; k < 16; k++) {
        v[k] = vld1q_s32(w + 4 * k);
    }
    const int32_t *zetas = table(NTT_ZETAS);
    const int32_t *zetas_qinv = table(NTT_FACTORS);
    lanes z8 = vld1q_s32(zetas + 16 + first);
    lanes zq8 = vld1q_s32(zetas_qinv + 16 + first);
    int32x4x2_t z4 = vld2q_s32(zetas + 32 + 2 * first);
    int32x4x2_t zq4 = vld2q_s32(zetas_qinv + 32 + 2 * first);
    FORWARD_SPANS_8_4(v, 0, z8, zq8, z4, zq4);
    FORWARD_SPANS_8_4(v + 4, 1, z8, zq8, z4, zq4);
    FORWARD_SPANS_8_4(v + 8, 2, z8, zq8, z4, zq4);
    FORWARD_SPANS_8_4(v + 12, 3, z8, zq8, z4, zq4);
#pragma GCC unroll 16
    for (size_t h = 0; h < 4; h++) {
        lanes *b = &v[4 * h];
        transpose(b);
        lanes z2 = vld1q_s32(zetas + 64 + 4 * (first + h));
        lanes zq2 = vld1q_s32(zetas_qinv + 64 + 4 * (first + h));
        butterfly(&b[0], &b[2], z2, zq2);
        butterfly(&b[1], &b[3], z2, zq2);
        int32x4x2_t z1 = vld2q_s32(zetas + 128 + 8 * (first + h));
        int32x4x2_t zq1 = vld2q_s32(zetas_qinv + 128 + 8 * (first + h));
        butterfly(&b[0], &b[1], z1.val[0], zq1.val[0]);
        butterfly(&b[2], &b[3], z1.val[1], zq1.val[1]);
        int32x4x4_t out = {
            {b[0], b[1], b[2], b[3]}
        };
        vst4q_s32(w + 16 * h, out);
    }
}

// The inverse layers of span 4 and 8 on the four vectors at v, which hold
// block h of the four. For block b = first + h the loop reads twiddle
// 63 - 2b for the pair of span 4 in the block's first half, 62 - 2b in its
// second half, and 31 - b for span 8. Lane 3 - h of z4 and of z8 holds them.
#define INVERSE_SPANS_4_8(v, h, z4, zq4, z8, zq8)                                                  \
    do {                                                                                           \
        BUTTERFLY_INVERSE_LANE((v)[0], (v)[1], (z4).val[1], (zq4).val[1], 3 - (h));                \
        BUTTERFLY_INVERSE_LANE((v)[2], (v)[3], (z4).val[0], (zq4).val[0], 3 - (h));                \
        BUTTERFLY_INVERSE_LANE((v)[0], (v)[2], (z8), (zq8), 3 - (h));                              \
        BUTTERFLY_INVERSE_LANE((v)[1], (v)[3], (z8), (zq8), 3 - (h));                              \
    } while (0)

// The inverse layers of span 1 to 8 on blocks first to first + 3, with no
// reduction first, as the loop makes none (docs/decisions.md 154 as
// amended). VLD4 puts coefficient
// 4g + k of the block in lane g of vector k, the layout of the transpose.
// The loop's twiddle index runs down: for block b it reads 255 - 8b - 2g
// and 254 - 8b - 2g for the two pairs of span 1 in lane g, and 127 - 4b - g
// for the pairs of span 2. A load reads those in the ascending order, so
// each such vector is reversed.
static void inverse_blocks(int32_t *w, size_t first) {
    const int32_t *zetas = table(NTT_ZETAS);
    const int32_t *zetas_qinv = table(NTT_FACTORS);
    lanes v[16];
#pragma GCC unroll 16
    for (size_t h = 0; h < 4; h++) {
        lanes *b = &v[4 * h];
        int32x4x4_t in = vld4q_s32(w + 16 * h);
#pragma GCC unroll 16
        for (unsigned k = 0; k < 4; k++) {
            b[k] = in.val[k];
        }
        size_t block = first + h;
        int32x4x2_t z1 = vld2q_s32(zetas + 248 - 8 * block);
        lanes low = reversed(z1.val[1]);
        lanes high = reversed(z1.val[0]);
#ifdef MLD_NEON_BARRETT_EXPERIMENT
        int32x4x2_t f1 = vld2q_s32(zetas_qinv + 248 - 8 * block);
        butterfly_inverse(&b[0], &b[1], low, reversed(f1.val[1]));
        butterfly_inverse(&b[2], &b[3], high, reversed(f1.val[0]));
        lanes z2 = reversed(vld1q_s32(zetas + 124 - 4 * block));
        lanes zq2 = reversed(vld1q_s32(zetas_qinv + 124 - 4 * block));
#else
        butterfly_inverse(&b[0], &b[1], low, twisted(low));
        butterfly_inverse(&b[2], &b[3], high, twisted(high));
        lanes z2 = reversed(vld1q_s32(zetas + 124 - 4 * block));
        lanes zq2 = twisted(z2);
#endif
        butterfly_inverse(&b[0], &b[2], z2, zq2);
        butterfly_inverse(&b[1], &b[3], z2, zq2);
        transpose(b);
    }
    int32x4x2_t z4 = vld2q_s32(zetas + 56 - 2 * first);
    int32x4x2_t zq4 = vld2q_s32(zetas_qinv + 56 - 2 * first);
    lanes z8 = vld1q_s32(zetas + 28 - first);
    lanes zq8 = vld1q_s32(zetas_qinv + 28 - first);
    INVERSE_SPANS_4_8(v, 0, z4, zq4, z8, zq8);
    INVERSE_SPANS_4_8(v + 4, 1, z4, zq4, z8, zq8);
    INVERSE_SPANS_4_8(v + 8, 2, z4, zq4, z8, zq8);
    INVERSE_SPANS_4_8(v + 12, 3, z4, zq4, z8, zq8);
#pragma GCC unroll 16
    for (size_t k = 0; k < 16; k++) {
        vst1q_s32(w + 4 * k, v[k]);
    }
}

// What the strided inverse pass does to each coefficient before it stores
// it: nothing, as mld_poly_invntt_tomont leaves it, or mlds_center, or
// mlds_freeze. The signer calls one of the last two after every inverse
// NTT it computes, so the pass does it while the coefficient is in a
// register, and no second pass loads and stores the polynomial
// (docs/decisions.md 352). Each caller passes a constant, so each copy of
// the pass holds one of the three bodies and no branch.
enum inverse_finish { FINISH_NONE, FINISH_CENTER, FINISH_FREEZE };

// The last layer writes each coefficient as multiply_twisted(a, z, zq),
// (a z - t q) / 2^32, where a and t are 32-bit values and z is 41978 or
// MLD_ZETA_LAST_SCALED, each under q. So |a z - t q| is at most
// 2^31 (q - 1) + 2^31 q, under 2^32 q, and the coefficient is under q in
// absolute value. For such a coefficient, mlds_freeze's value is the
// coefficient plus q where it is negative, and mlds_center's is that value
// less q where it passes (q - 1) / 2. Each is the one representative of
// the coefficient mod q in its range, so no reduce32 comes first.
static inline lanes finish_freeze(lanes a) {
    return vaddq_s32(a, vandq_s32(vshrq_n_s32(a, 31), vdupq_n_s32(MLD_Q)));
}

static inline lanes finish_center(lanes a) {
    lanes r = finish_freeze(a);
    lanes above = vshrq_n_s32(vsubq_s32(vdupq_n_s32((MLD_Q - 1) / 2), r), 31);
    return vsubq_s32(r, vandq_s32(above, vdupq_n_s32(MLD_Q)));
}

static inline lanes finished(lanes v, enum inverse_finish finish) {
    if (finish == FINISH_CENTER) {
        return finish_center(v);
    }
    if (finish == FINISH_FREEZE) {
        return finish_freeze(v);
    }
    return v;
}

// The inverse layers of span 16 to 128 and the multiply by 41978 =
// 2^64 / 256 mod q. The loop's twiddle indices for those layers run down
// from 15 to 1. The layer of span 128 does the multiply, as the loop's
// last layer does: lo + hi times 41978, and lo - hi times
// MLD_ZETA_LAST_SCALED, with no product by twiddle 1 (docs/decisions.md
// 351). Each coefficient is finished as it is stored.
static inline __attribute__((always_inline)) void inverse_strided(int32_t *w,
                                                                  enum inverse_finish finish) {
    const int32_t *zetas = table(NTT_ZETAS);
    const int32_t *zetas_qinv = table(NTT_FACTORS);
    const lanes z[4] = {vld1q_s32(zetas), vld1q_s32(zetas + 4), vld1q_s32(zetas + 8),
                        vld1q_s32(zetas + 12)};
    const lanes zq[4] = {vld1q_s32(zetas_qinv), vld1q_s32(zetas_qinv + 4),
                         vld1q_s32(zetas_qinv + 8), vld1q_s32(zetas_qinv + 12)};
#ifdef MLD_NEON_BARRETT_EXPERIMENT
    const lanes factor = vdupq_n_s32(MLD_BARRETT_SCALE);
    const lanes factor_q = vdupq_n_s32(MLD_BARRETT_SCALE_TWIST);
    const lanes last = vdupq_n_s32(MLD_BARRETT_LAST);
    const lanes last_q = vdupq_n_s32(MLD_BARRETT_LAST_TWIST);
#else
    const lanes factor = vdupq_n_s32(41978);
    const lanes factor_q = twisted(factor);
    const lanes last = vdupq_n_s32(MLD_ZETA_LAST_SCALED);
    const lanes last_q = vdupq_n_s32(MLD_ZETA_LAST_SCALED_QINV);
#endif
    for (size_t o = 0; o < 16; o += 4) {
        lanes v[16];
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            v[k] = vld1q_s32(w + o + 16 * k);
        }
        BUTTERFLY_INVERSE_LANE(v[0], v[1], z[3], zq[3], 3);
        BUTTERFLY_INVERSE_LANE(v[2], v[3], z[3], zq[3], 2);
        BUTTERFLY_INVERSE_LANE(v[4], v[5], z[3], zq[3], 1);
        BUTTERFLY_INVERSE_LANE(v[6], v[7], z[3], zq[3], 0);
        BUTTERFLY_INVERSE_LANE(v[8], v[9], z[2], zq[2], 3);
        BUTTERFLY_INVERSE_LANE(v[10], v[11], z[2], zq[2], 2);
        BUTTERFLY_INVERSE_LANE(v[12], v[13], z[2], zq[2], 1);
        BUTTERFLY_INVERSE_LANE(v[14], v[15], z[2], zq[2], 0);
#pragma GCC unroll 16
        for (unsigned k = 0; k < 2; k++) {
            BUTTERFLY_INVERSE_LANE(v[k], v[k + 2], z[1], zq[1], 3);
            BUTTERFLY_INVERSE_LANE(v[k + 4], v[k + 6], z[1], zq[1], 2);
            BUTTERFLY_INVERSE_LANE(v[k + 8], v[k + 10], z[1], zq[1], 1);
            BUTTERFLY_INVERSE_LANE(v[k + 12], v[k + 14], z[1], zq[1], 0);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 4; k++) {
            BUTTERFLY_INVERSE_LANE(v[k], v[k + 4], z[0], zq[0], 3);
            BUTTERFLY_INVERSE_LANE(v[k + 8], v[k + 12], z[0], zq[0], 2);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 8; k++) {
            lanes s = v[k];
            v[k] = multiply_twisted(vaddq_s32(s, v[k + 8]), factor, factor_q);
            v[k + 8] = multiply_twisted(vsubq_s32(s, v[k + 8]), last, last_q);
        }
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            vst1q_s32(w + o + 16 * k, finished(v[k], finish));
        }
    }
}

// mld_poly_invntt_tomont, then finish on each coefficient: the layers of
// span 1 to 8 in the block pass, then the layers of span 16 to 128 and the
// multiply by 41978 in the strided pass.
static inline __attribute__((always_inline)) void inverse_transform(int32_t *w,
                                                                    enum inverse_finish finish) {
    for (size_t first = 0; first < MLD_N / 16; first += 4) {
        inverse_blocks(w + 16 * first, first);
    }
    inverse_strided(w, finish);
}

#endif // CH_MLDSA_NEON_NTT_H
