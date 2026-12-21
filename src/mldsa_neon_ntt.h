// The NTT and the inverse NTT of mldsa_vector.c's NEON arm, in two passes
// over the polynomial each. mldsa_vector.c includes this file once, in its
// NEON arm, after its definitions of lanes and reduce32, and no other source
// includes it. It is a header of its own so that mldsa_vector.c stays under
// the 500 lines CLAUDE.md sets: every function here is static and compiles
// into mldsa_vector.c's object (docs/decisions.md 313).
#ifndef CH_MLDSA_NEON_NTT_H
#define CH_MLDSA_NEON_NTT_H

#include "mldsa_zetas_halved.h"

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

// mldsa_poly.h's mld_barrett_mul for a twiddle factor z and zh, the half of
// its twisted value: MUL writes the low 32 bits of a z, SQRDMULH writes t,
// (2 a zh + 2^31) / 2^32 rounded down, as the C computes it, and MLS
// subtracts the low 32 bits of t q. |zh| is at most 2^30, so SQRDMULH does
// not saturate, and each lane holds the value mld_barrett_mul computes.
// Spec.MlDsaBarrett.neon_lane_eq proves it (docs/decisions.md 360).
static inline lanes multiply(lanes a, lanes z, lanes zh) {
    return vmlsq_s32(vmulq_s32(a, z), vqrdmulhq_s32(a, zh), vdupq_n_s32(MLD_Q));
}

// multiply with lane l of z and of zh as the twiddle factor. l must be a
// constant, so this is a macro.
#define MULTIPLY_LANE(a, z, zh, l)                                                                 \
    vmlsq_s32(vmulq_laneq_s32((a), (z), (l)), vqrdmulhq_laneq_s32((a), (zh), (l)),                 \
              vdupq_n_s32(MLD_Q))

// The address of a table of twiddle factors, through an empty asm
// statement, so the compiler cannot read the entries at compile time. Each
// pass loads the factors and their twisted values, MLD_ZETAS and
// MLD_ZETAS_HALVED, from the tables. Where the compiler knew a vector of
// factors, gcc 16.2 wrote each product as MOV, MOVK and DUP inside the
// strided loop, and multiplied by the duplicate. Lane l of a loaded vector
// serves the same multiply. The inverse block pass reverses its factors of
// span 1 and 2, and the twisted values with them (docs/decisions.md 313 as
// amended, and 360).
static inline const int32_t *table(const int32_t *entries) {
    __asm__("" : "+r"(entries));
    return entries;
}

// mld_poly_ntt's butterfly on four pairs: lo + zeta*hi and lo - zeta*hi,
// with a vector of twiddle factors, and with one lane of it.
static inline void butterfly(lanes *lo, lanes *hi, lanes z, lanes zh) {
    lanes t = multiply(*hi, z, zh);
    *hi = vsubq_s32(*lo, t);
    *lo = vaddq_s32(*lo, t);
}

#define BUTTERFLY_LANE(lo, hi, z, zh, l)                                                           \
    do {                                                                                           \
        lanes t_ = MULTIPLY_LANE((hi), (z), (zh), (l));                                            \
        (hi) = vsubq_s32((lo), t_);                                                                \
        (lo) = vaddq_s32((lo), t_);                                                                \
    } while (0)

// mld_poly_invntt_tomont's butterfly on four pairs: lo + hi, and
// -zeta*(lo - hi), with zeta the twiddle factor before the loop negates it.
// The loop multiplies lo - hi by -zeta, and this one multiplies hi - lo by
// zeta. The products by the factor and by its twisted value are the
// loop's, so the lanes hold the loop's values. Neither difference reaches
// 2^31 in absolute value.
static inline void butterfly_inverse(lanes *lo, lanes *hi, lanes z, lanes zh) {
    lanes t = *lo;
    *lo = vaddq_s32(t, *hi);
    *hi = multiply(vsubq_s32(*hi, t), z, zh);
}

#define BUTTERFLY_INVERSE_LANE(lo, hi, z, zh, l)                                                   \
    do {                                                                                           \
        lanes s_ = (lo);                                                                           \
        (lo) = vaddq_s32(s_, (hi));                                                                \
        (hi) = MULTIPLY_LANE(vsubq_s32((hi), s_), (z), (zh), (l));                                 \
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
    const int32_t *zetas = table(MLD_ZETAS);
    const int32_t *zetas_halved = table(MLD_ZETAS_HALVED);
    const lanes z[4] = {vld1q_s32(zetas), vld1q_s32(zetas + 4), vld1q_s32(zetas + 8),
                        vld1q_s32(zetas + 12)};
    const lanes zh[4] = {vld1q_s32(zetas_halved), vld1q_s32(zetas_halved + 4),
                         vld1q_s32(zetas_halved + 8), vld1q_s32(zetas_halved + 12)};
    for (size_t o = 0; o < 16; o += 4) {
        lanes v[16];
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            v[k] = reduce32(vld1q_s32(w + o + 16 * k));
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 8; k++) {
            BUTTERFLY_LANE(v[k], v[k + 8], z[0], zh[0], 1);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 4; k++) {
            BUTTERFLY_LANE(v[k], v[k + 4], z[0], zh[0], 2);
            BUTTERFLY_LANE(v[k + 8], v[k + 12], z[0], zh[0], 3);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 2; k++) {
            BUTTERFLY_LANE(v[k], v[k + 2], z[1], zh[1], 0);
            BUTTERFLY_LANE(v[k + 4], v[k + 6], z[1], zh[1], 1);
            BUTTERFLY_LANE(v[k + 8], v[k + 10], z[1], zh[1], 2);
            BUTTERFLY_LANE(v[k + 12], v[k + 14], z[1], zh[1], 3);
        }
        BUTTERFLY_LANE(v[0], v[1], z[2], zh[2], 0);
        BUTTERFLY_LANE(v[2], v[3], z[2], zh[2], 1);
        BUTTERFLY_LANE(v[4], v[5], z[2], zh[2], 2);
        BUTTERFLY_LANE(v[6], v[7], z[2], zh[2], 3);
        BUTTERFLY_LANE(v[8], v[9], z[3], zh[3], 0);
        BUTTERFLY_LANE(v[10], v[11], z[3], zh[3], 1);
        BUTTERFLY_LANE(v[12], v[13], z[3], zh[3], 2);
        BUTTERFLY_LANE(v[14], v[15], z[3], zh[3], 3);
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
#define FORWARD_SPANS_8_4(v, h, z8, zh8, z4, zh4)                                                  \
    do {                                                                                           \
        BUTTERFLY_LANE((v)[0], (v)[2], (z8), (zh8), (h));                                          \
        BUTTERFLY_LANE((v)[1], (v)[3], (z8), (zh8), (h));                                          \
        BUTTERFLY_LANE((v)[0], (v)[1], (z4).val[0], (zh4).val[0], (h));                            \
        BUTTERFLY_LANE((v)[2], (v)[3], (z4).val[1], (zh4).val[1], (h));                            \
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
    const int32_t *zetas = table(MLD_ZETAS);
    const int32_t *zetas_halved = table(MLD_ZETAS_HALVED);
    lanes z8 = vld1q_s32(zetas + 16 + first);
    lanes zh8 = vld1q_s32(zetas_halved + 16 + first);
    int32x4x2_t z4 = vld2q_s32(zetas + 32 + 2 * first);
    int32x4x2_t zh4 = vld2q_s32(zetas_halved + 32 + 2 * first);
    FORWARD_SPANS_8_4(v, 0, z8, zh8, z4, zh4);
    FORWARD_SPANS_8_4(v + 4, 1, z8, zh8, z4, zh4);
    FORWARD_SPANS_8_4(v + 8, 2, z8, zh8, z4, zh4);
    FORWARD_SPANS_8_4(v + 12, 3, z8, zh8, z4, zh4);
#pragma GCC unroll 16
    for (size_t h = 0; h < 4; h++) {
        lanes *b = &v[4 * h];
        transpose(b);
        lanes z2 = vld1q_s32(zetas + 64 + 4 * (first + h));
        lanes zh2 = vld1q_s32(zetas_halved + 64 + 4 * (first + h));
        butterfly(&b[0], &b[2], z2, zh2);
        butterfly(&b[1], &b[3], z2, zh2);
        int32x4x2_t z1 = vld2q_s32(zetas + 128 + 8 * (first + h));
        int32x4x2_t zh1 = vld2q_s32(zetas_halved + 128 + 8 * (first + h));
        butterfly(&b[0], &b[1], z1.val[0], zh1.val[0]);
        butterfly(&b[2], &b[3], z1.val[1], zh1.val[1]);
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
#define INVERSE_SPANS_4_8(v, h, z4, zh4, z8, zh8)                                                  \
    do {                                                                                           \
        BUTTERFLY_INVERSE_LANE((v)[0], (v)[1], (z4).val[1], (zh4).val[1], 3 - (h));                \
        BUTTERFLY_INVERSE_LANE((v)[2], (v)[3], (z4).val[0], (zh4).val[0], 3 - (h));                \
        BUTTERFLY_INVERSE_LANE((v)[0], (v)[2], (z8), (zh8), 3 - (h));                              \
        BUTTERFLY_INVERSE_LANE((v)[1], (v)[3], (z8), (zh8), 3 - (h));                              \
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
    const int32_t *zetas = table(MLD_ZETAS);
    const int32_t *zetas_halved = table(MLD_ZETAS_HALVED);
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
        int32x4x2_t f1 = vld2q_s32(zetas_halved + 248 - 8 * block);
        butterfly_inverse(&b[0], &b[1], low, reversed(f1.val[1]));
        butterfly_inverse(&b[2], &b[3], high, reversed(f1.val[0]));
        lanes z2 = reversed(vld1q_s32(zetas + 124 - 4 * block));
        lanes zh2 = reversed(vld1q_s32(zetas_halved + 124 - 4 * block));
        butterfly_inverse(&b[0], &b[2], z2, zh2);
        butterfly_inverse(&b[1], &b[3], z2, zh2);
        transpose(b);
    }
    int32x4x2_t z4 = vld2q_s32(zetas + 56 - 2 * first);
    int32x4x2_t zh4 = vld2q_s32(zetas_halved + 56 - 2 * first);
    lanes z8 = vld1q_s32(zetas + 28 - first);
    lanes zh8 = vld1q_s32(zetas_halved + 28 - first);
    INVERSE_SPANS_4_8(v, 0, z4, zh4, z8, zh8);
    INVERSE_SPANS_4_8(v + 4, 1, z4, zh4, z8, zh8);
    INVERSE_SPANS_4_8(v + 8, 2, z4, zh4, z8, zh8);
    INVERSE_SPANS_4_8(v + 12, 3, z4, zh4, z8, zh8);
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

// The last layer writes each coefficient as multiply(a, z, zh), a z - t q,
// where z is MLD_INVNTT_FACTOR or MLD_ZETA_LAST_SCALED, each under q / 2,
// so the coefficient is under q in absolute value for every 32-bit a, as
// mld_barrett_mul's contract states. For such a coefficient, mlds_freeze's value is the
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

// The inverse layers of span 16 to 128 and the multiply by
// MLD_INVNTT_FACTOR = 2^32 / 256 mod q. The loop's twiddle indices for
// those layers run down from 15 to 1. The layer of span 128 does the
// multiply, as the loop's last layer does: lo + hi times
// MLD_INVNTT_FACTOR, and lo - hi times MLD_ZETA_LAST_SCALED, with no
// product by twiddle 1 (docs/decisions.md 351). Each coefficient is finished as it is stored.
static inline __attribute__((always_inline)) void inverse_strided(int32_t *w,
                                                                  enum inverse_finish finish) {
    const int32_t *zetas = table(MLD_ZETAS);
    const int32_t *zetas_halved = table(MLD_ZETAS_HALVED);
    const lanes z[4] = {vld1q_s32(zetas), vld1q_s32(zetas + 4), vld1q_s32(zetas + 8),
                        vld1q_s32(zetas + 12)};
    const lanes zh[4] = {vld1q_s32(zetas_halved), vld1q_s32(zetas_halved + 4),
                         vld1q_s32(zetas_halved + 8), vld1q_s32(zetas_halved + 12)};
    const lanes factor = vdupq_n_s32(MLD_INVNTT_FACTOR);
    const lanes factor_h = vdupq_n_s32(MLD_INVNTT_FACTOR_TWISTED / 2);
    const lanes last = vdupq_n_s32(MLD_ZETA_LAST_SCALED);
    const lanes last_h = vdupq_n_s32(MLD_ZETA_LAST_SCALED_TWISTED / 2);
    for (size_t o = 0; o < 16; o += 4) {
        lanes v[16];
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            v[k] = vld1q_s32(w + o + 16 * k);
        }
        BUTTERFLY_INVERSE_LANE(v[0], v[1], z[3], zh[3], 3);
        BUTTERFLY_INVERSE_LANE(v[2], v[3], z[3], zh[3], 2);
        BUTTERFLY_INVERSE_LANE(v[4], v[5], z[3], zh[3], 1);
        BUTTERFLY_INVERSE_LANE(v[6], v[7], z[3], zh[3], 0);
        BUTTERFLY_INVERSE_LANE(v[8], v[9], z[2], zh[2], 3);
        BUTTERFLY_INVERSE_LANE(v[10], v[11], z[2], zh[2], 2);
        BUTTERFLY_INVERSE_LANE(v[12], v[13], z[2], zh[2], 1);
        BUTTERFLY_INVERSE_LANE(v[14], v[15], z[2], zh[2], 0);
#pragma GCC unroll 16
        for (unsigned k = 0; k < 2; k++) {
            BUTTERFLY_INVERSE_LANE(v[k], v[k + 2], z[1], zh[1], 3);
            BUTTERFLY_INVERSE_LANE(v[k + 4], v[k + 6], z[1], zh[1], 2);
            BUTTERFLY_INVERSE_LANE(v[k + 8], v[k + 10], z[1], zh[1], 1);
            BUTTERFLY_INVERSE_LANE(v[k + 12], v[k + 14], z[1], zh[1], 0);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 4; k++) {
            BUTTERFLY_INVERSE_LANE(v[k], v[k + 4], z[0], zh[0], 3);
            BUTTERFLY_INVERSE_LANE(v[k + 8], v[k + 12], z[0], zh[0], 2);
        }
#pragma GCC unroll 16
        for (unsigned k = 0; k < 8; k++) {
            lanes s = v[k];
            v[k] = multiply(vaddq_s32(s, v[k + 8]), factor, factor_h);
            v[k + 8] = multiply(vsubq_s32(s, v[k + 8]), last, last_h);
        }
#pragma GCC unroll 16
        for (size_t k = 0; k < 16; k++) {
            vst1q_s32(w + o + 16 * k, finished(v[k], finish));
        }
    }
}

// mld_poly_invntt_tomont, then finish on each coefficient: the layers of
// span 1 to 8 in the block pass, then the layers of span 16 to 128 and the
// multiply by MLD_INVNTT_FACTOR in the strided pass.
static inline __attribute__((always_inline)) void inverse_transform(int32_t *w,
                                                                    enum inverse_finish finish) {
    for (size_t first = 0; first < MLD_N / 16; first += 4) {
        inverse_blocks(w + 16 * first, first);
    }
    inverse_strided(w, finish);
}

#endif // CH_MLDSA_NEON_NTT_H
