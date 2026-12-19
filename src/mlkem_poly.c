// Z_q arithmetic, NTT and byte packing for ML-KEM; mlkem_sample.c holds the samplers (docs/
// decisions.md 339). Coefficients are int16. A product by a twiddle factor of mlkem_zetas.h is
// Barrett's, and a sum of products takes one Montgomery reduction (docs/decisions.md 345). Each
// reduces through multiplies and shifts, never a divide (the KyberSlash lesson, INV-23).
#include "mlkem_poly.h"

#include "ct.h"
#include "mlkem_zetas.h"

// a * R^-1 mod q, signed. -3327 = q^-1 mod 2^16.
static int16_t mlk_montgomery_reduce(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * (int16_t)-3327);
    return (int16_t)((a - (int32_t)t * MLKEM_Q) >> 16);
}

// Centers a into (-q/2, q/2]. 20159 = round(2^26 / q); the +2^25 rounds.
static int16_t mlk_barrett_reduce(int16_t a) {
    int16_t t = (int16_t)(((int32_t)20159 * a + (1 << 25)) >> 26);
    return (int16_t)(a - (int32_t)t * MLKEM_Q);
}

// a * z mod q, by Barrett's product with z_twisted = round(z * 2^15 / q): a*z - t*q, where t =
// floor(a * z_twisted / 2^15) is the floor of a*z / q or one below it. The result lies in
// [-(|a| q / 2^16), q + |a| q / 2^16), within 16 bits for every int16 a. NEON's SQDMULH and
// SSE2's PMULHW give the same t (mlkem_lanes.h). MLK_HOLD keeps mips32r2's gcc from an msub.
static int16_t mlk_barrett_mul(int16_t a, int16_t z, int16_t z_twisted) {
    int32_t quotient_product = (int32_t)a * z_twisted;
    int16_t t = (int16_t)(quotient_product >> 15);
    int32_t product = (int32_t)a * z;
    int32_t multiple = (int32_t)t * MLKEM_Q;
    MLK_HOLD(product);
    MLK_HOLD(multiple);
    return (int16_t)(product - multiple);
}

// a in (-q, q) -> its canonical representative in [0, q). Branchless: the
// arithmetic shift spreads the sign bit to a mask of q for negatives.
static uint16_t mlk_freeze(int16_t a) {
    return (uint16_t)(int16_t)(a + ((a >> 15) & MLKEM_Q));
}

// round(2^d * x / q) mod 2^d for x in [0, q), as a multiply-shift with no
// divide. 1290168 = ceil(2^32 / q); the +1664 supplies the rounding, and
// the rounding is exact only with the ceiling, not the floor.
static uint16_t mlk_compress(uint16_t x, unsigned d) {
    // x < q and d <= 11, so the left operand is under 2^23 and this is a
    // 32x32 product: the decomposition keeps it off the M3's variable-time
    // umull. _opaque, because d is a compile-time constant at every call and
    // the two smallest ones bound the operand under 2^16 -- d=1 reaches 8320
    // and d=4 reaches 54912. That lets the optimiser prove the operand's high
    // half is zero and rebuild a widening multiply from what is left, which
    // clang 22 does on rv32imac for the d=1 call in mlk_poly_tomsg.
    uint64_t t = ct_widemul_opaque(((uint32_t)x << d) + 1664U, 1290168U);
    return (uint16_t)((t >> 32) & ((1U << d) - 1U));
}

// round(y * q / 2^d) as (y*q + 2^(d-1)) >> d. Exact, no divide.
static int16_t mlk_decompress(uint16_t y, unsigned d) {
    return (int16_t)(((uint32_t)y * MLKEM_Q + (1U << (d - 1))) >> d);
}

void mlk_poly_reduce(mlk_poly *p) {
    for (unsigned i = 0; i < 256; i++) {
        p->coeffs[i] = mlk_barrett_reduce(p->coeffs[i]);
    }
}

void mlk_poly_tomont(mlk_poly *p) {
    // Multiply by R = 2^16: montgomery_reduce(x * R^2) = x * R. 1353 = 2^32 mod q.
    for (unsigned i = 0; i < 256; i++) {
        p->coeffs[i] = mlk_montgomery_reduce((int32_t)p->coeffs[i] * 1353);
    }
}

void mlk_poly_add(mlk_poly *r, const mlk_poly *a, const mlk_poly *b) {
    for (unsigned i = 0; i < 256; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] + b->coeffs[i]);
    }
}

void mlk_poly_sub(mlk_poly *r, const mlk_poly *a, const mlk_poly *b) {
    for (unsigned i = 0; i < 256; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] - b->coeffs[i]);
    }
}

// A Cooley-Tukey butterfly: lo + t and lo - t, with t = hi * zeta by Barrett's product, within q
// plus a twentieth of hi. From MLK_NTT_INPUT_MAX no coefficient passes 31274 in seven layers
// (mlkem_ntt_layers_harness.c).
static inline void mlk_ntt_butterfly(int16_t *lo, int16_t *hi, int16_t zeta, int16_t zeta_twisted) {
    int16_t t = mlk_barrett_mul(*hi, zeta, zeta_twisted);
    *hi = (int16_t)(*lo - t);
    *lo = (int16_t)(*lo + t);
}

// One layer of span len, a twiddle from k up for each block of 2 * len, and the next layer's k.
static inline unsigned mlk_ntt_layer(int16_t *r, unsigned len, unsigned k) {
    for (unsigned start = 0; start < 256; start += 2 * len) {
        int16_t zeta = MLK_ZETAS[k];
        int16_t zeta_twisted = MLK_ZETAS_TWISTED[k];
        k++;
        for (unsigned j = start; j < start + len; j++) {
            mlk_ntt_butterfly(&r[j], &r[j + len], zeta, zeta_twisted);
        }
    }
    return k;
}

// The NTT, seven layers of halving span, then the Barrett reduction.
void mlk_poly_ntt(mlk_poly *p) {
    unsigned k = 1;
    for (unsigned len = 128; len >= 2; len >>= 1) {
        k = mlk_ntt_layer(p->coeffs, len, k);
    }
    mlk_poly_reduce(p);
}

// A Gentleman-Sande butterfly: lo + hi, reduced when reduce is set, and (hi - lo) * zeta by
// Barrett's product. From MLK_SUMS_R_MAX no sum passes 23432 (mlkem_invntt_layers_harness.c).
static inline void mlk_invntt_butterfly(int16_t *lo, int16_t *hi, int16_t zeta,
                                        int16_t zeta_twisted, int reduce) {
    int16_t t = *lo;
    int16_t sum = (int16_t)(t + *hi);
    *lo = reduce ? mlk_barrett_reduce(sum) : sum;
    *hi = mlk_barrett_mul((int16_t)(*hi - t), zeta, zeta_twisted);
}

// One layer of span len, a twiddle from k down for each block of 2 * len, and the next layer's k.
static inline unsigned mlk_invntt_pass(int16_t *r, unsigned len, unsigned k, int reduce) {
    for (unsigned start = 0; start < 256; start += 2 * len) {
        int16_t zeta = MLK_ZETAS[k];
        int16_t zeta_twisted = MLK_ZETAS_TWISTED[k];
        k--;
        for (unsigned j = start; j < start + len; j++) {
            mlk_invntt_butterfly(&r[j], &r[j + len], zeta, zeta_twisted, reduce);
        }
    }
    return k;
}

// The pass that reduces each sum and the pass that reduces none. Each stays out of line: inlined
// at all seven layers, they took 476 more bytes of an m3 object (docs/decisions.md 345).
static __attribute__((noinline)) unsigned mlk_invntt_reduced(int16_t *r, unsigned len, unsigned k) {
    return mlk_invntt_pass(r, len, k, 1);
}

static __attribute__((noinline)) unsigned mlk_invntt_plain(int16_t *r, unsigned len, unsigned k) {
    return mlk_invntt_pass(r, len, k, 0);
}

// The layer of span len under MLK_INVNTT_REDUCED: len is a constant, so the test folds.
static inline unsigned mlk_invntt_layer(int16_t *r, unsigned len, unsigned k) {
    return MLK_INVNTT_REDUCED(len) ? mlk_invntt_reduced(r, len, k) : mlk_invntt_plain(r, len, k);
}

// The inverse NTT in two halves, each one CBMC formula: as one formula the transform gave no
// verdict in 900 s. mlk_invntt_low runs the layers of span 2 to 16, twiddles 127 to 8.
static void mlk_invntt_low(int16_t *r) {
    unsigned k = mlk_invntt_layer(r, 2U, 127U);
    k = mlk_invntt_layer(r, 4U, k);
    k = mlk_invntt_layer(r, 8U, k);
    (void)mlk_invntt_layer(r, 16U, k);
}

// mlk_invntt_high: the layers of span 32 to 128, twiddles 7 to 1, then each coefficient times
// MLK_INVNTT_FACTOR by Barrett's product, which from 16556, the bound before it, writes
// [MLK_INVNTT_OUT_MIN, MLK_INVNTT_OUT_MAX] (mlkem_invntt_layers_harness.c).
static void mlk_invntt_high(int16_t *r) {
    unsigned k = mlk_invntt_layer(r, 32U, 7U);
    k = mlk_invntt_layer(r, 64U, k);
    (void)mlk_invntt_layer(r, 128U, k);
    for (unsigned j = 0; j < 256; j++) {
        r[j] = mlk_barrett_mul(r[j], MLK_INVNTT_FACTOR, MLK_INVNTT_FACTOR_TWISTED);
    }
}

void mlk_poly_invntt(mlk_poly *p) {
    mlk_invntt_low(p->coeffs);
    mlk_invntt_high(p->coeffs);
}

// The arithmetic of mlkem_poly.h's bounds, for the largest rank: four terms of a sum stay
// inside mlk_montgomery_reduce's input bound of 2^15·q, which is below 2^31, and the reduction
// of such a sum writes at most MLK_SUMS_R_MAX in magnitude.
_Static_assert(MLK_SUMS_TERM_MAX == MLK_SUMS_A_MAX * (MLK_SUMS_B_MAX + MLK_SUMS_B_ZETA_MAX),
               "a term's bound is the product of its operands' bounds");
_Static_assert(MLKEM_K_MAX <= MLKEM_RANK_1024, "no object holds a rank above ML-KEM-1024's");
_Static_assert(MLKEM_RANK_1024 *MLK_SUMS_TERM_MAX <= 32768 * MLKEM_Q,
               "four terms stay inside the Montgomery reduction's input bound");
_Static_assert(MLK_SUMS_R_MAX == (MLKEM_RANK_1024 * MLK_SUMS_TERM_MAX + 32768 * MLKEM_Q) >> 16,
               "the reduction of four terms writes at most MLK_SUMS_R_MAX");

// One degree-1 product in Z_q[X]/(X^2 - zeta), the shape MultiplyNTTs uses for each pair of
// coefficients: a0·b0 + a1·b1·zeta into *even and a0·b1 + a1·b0 into *odd, each an int32 sum
// with no reduction, written for the first term of a row and added for each later one, within
// int32 by mlkem_poly.h's bounds. b1·zeta is Barrett's product, with no factor of R, so the
// row's one reduction gives its sum the one R^-1 that the inverse NTT's MLK_INVNTT_FACTOR
// undoes. MLK_HOLD keeps each product in a register, so gcc for mips32r2 forms no madd, and
// always_inline keeps gcc for rv32imac from calling the pair, at about 22 more instructions a
// pair (docs/decisions.md 344).
static inline __attribute__((always_inline)) void
mlk_basemul_pair(int32_t *even, int32_t *odd, const int16_t a[2], const int16_t b[2], int16_t zeta,
                 int16_t zeta_twisted, int first) {
    int16_t b1_zeta = mlk_barrett_mul(b[1], zeta, zeta_twisted);
    int32_t a0_b0 = (int32_t)a[0] * b[0];
    int32_t a1_b1_zeta = (int32_t)a[1] * b1_zeta;
    int32_t a0_b1 = (int32_t)a[0] * b[1];
    int32_t a1_b0 = (int32_t)a[1] * b[0];
    MLK_HOLD(a0_b0);
    MLK_HOLD(a1_b1_zeta);
    MLK_HOLD(a0_b1);
    MLK_HOLD(a1_b0);
    int32_t even_term = a0_b0 + a1_b1_zeta;
    int32_t odd_term = a0_b1 + a1_b0;
    *even = first ? even_term : *even + even_term;
    *odd = first ? odd_term : *odd + odd_term;
}

// Every pair of a row's term. Group i of four coefficients holds pairs 2i and 2i + 1, under
// twiddle 64 + i and its negation, whose twisted value is the negation of the twisted value. Pair p
// sits in block p >> 3 of the sums, at p & 7, so the group's two pairs sit in block i >> 2, at 2 (i
// & 3) and 2 (i & 3) + 1. first is a constant at each call, so the compiler writes the loop once
// for each value. sums is the coeffs array of an mlk_poly_sums.
static inline void mlk_basemul_row(int32_t *sums, const mlk_poly *a, const mlk_poly *b, int first) {
    for (size_t i = 0; i < 64; i++) {
        int16_t zeta = MLK_ZETAS[64 + i];
        int16_t zeta_twisted = MLK_ZETAS_TWISTED[64 + i];
        int32_t *block = sums + 16 * (i >> 2);
        size_t at = 2 * (i & 3);
        mlk_basemul_pair(&block[at], &block[at + 8], &a->coeffs[4 * i], &b->coeffs[4 * i], zeta,
                         zeta_twisted, first);
        mlk_basemul_pair(&block[at + 1], &block[at + 9], &a->coeffs[4 * i + 2],
                         &b->coeffs[4 * i + 2], (int16_t)-zeta, (int16_t)-zeta_twisted, first);
    }
}

void mlk_poly_basemul_sums(mlk_poly_sums *sums, const mlk_poly *a, const mlk_poly *b, unsigned j) {
    if (j == 0) {
        mlk_basemul_row(sums->coeffs, a, b, 1);
    } else {
        mlk_basemul_row(sums->coeffs, a, b, 0);
    }
}

// Pair i's sums sit in block i >> 3, at i & 7 and i & 7 + 8, and its coefficients at 2i and 2i + 1.
// Each sum is under MLKEM_K_MAX · MLK_SUMS_TERM_MAX, so a - t·q stays inside int32.
void mlk_poly_sums_reduce(mlk_poly *r, const mlk_poly_sums *sums) {
    for (size_t i = 0; i < 128; i++) {
        const int32_t *block = sums->coeffs + 16 * (i >> 3);
        size_t at = i & 7;
        r->coeffs[2 * i] = mlk_montgomery_reduce(block[at]);
        r->coeffs[2 * i + 1] = mlk_montgomery_reduce(block[at + 8]);
    }
}

void mlk_poly_tobytes(uint8_t out[MLK_POLY_BYTES], const mlk_poly *p) {
    for (size_t i = 0; i < 128; i++) {
        uint16_t t0 = mlk_freeze(p->coeffs[2 * i]);
        uint16_t t1 = mlk_freeze(p->coeffs[2 * i + 1]);
        out[3 * i + 0] = (uint8_t)t0;
        out[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
        out[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

void mlk_poly_frombytes(mlk_poly *p, const uint8_t in[MLK_POLY_BYTES]) {
    for (size_t i = 0; i < 128; i++) {
        uint16_t lo = (uint16_t)(in[3 * i] | ((uint16_t)in[3 * i + 1] << 8));
        uint16_t hi = (uint16_t)((in[3 * i + 1] >> 4) | ((uint16_t)in[3 * i + 2] << 4));
        p->coeffs[2 * i] = (int16_t)(lo & 0xfff);
        p->coeffs[2 * i + 1] = (int16_t)(hi & 0xfff);
    }
}

#if MLK_HOLDS_768
// ByteEncode_10 of Compress_10: four coefficients in five bytes.
static void mlk_poly_compress_10(uint8_t *out, const mlk_poly *p) {
    for (size_t j = 0; j < 64; j++) {
        uint16_t t0 = mlk_compress(mlk_freeze(p->coeffs[4 * j]), 10);
        uint16_t t1 = mlk_compress(mlk_freeze(p->coeffs[4 * j + 1]), 10);
        uint16_t t2 = mlk_compress(mlk_freeze(p->coeffs[4 * j + 2]), 10);
        uint16_t t3 = mlk_compress(mlk_freeze(p->coeffs[4 * j + 3]), 10);
        out[5 * j + 0] = (uint8_t)t0;
        out[5 * j + 1] = (uint8_t)((t0 >> 8) | (t1 << 2));
        out[5 * j + 2] = (uint8_t)((t1 >> 6) | (t2 << 4));
        out[5 * j + 3] = (uint8_t)((t2 >> 4) | (t3 << 6));
        out[5 * j + 4] = (uint8_t)(t3 >> 2);
    }
}

static void mlk_poly_decompress_10(mlk_poly *p, const uint8_t *in) {
    for (size_t j = 0; j < 64; j++) {
        const uint8_t *a = &in[5 * j];
        uint16_t t0 = (uint16_t)(a[0] | ((uint16_t)a[1] << 8));
        uint16_t t1 = (uint16_t)((a[1] >> 2) | ((uint16_t)a[2] << 6));
        uint16_t t2 = (uint16_t)((a[2] >> 4) | ((uint16_t)a[3] << 4));
        uint16_t t3 = (uint16_t)((a[3] >> 6) | ((uint16_t)a[4] << 2));
        p->coeffs[4 * j + 0] = mlk_decompress((uint16_t)(t0 & 0x3ff), 10);
        p->coeffs[4 * j + 1] = mlk_decompress((uint16_t)(t1 & 0x3ff), 10);
        p->coeffs[4 * j + 2] = mlk_decompress((uint16_t)(t2 & 0x3ff), 10);
        p->coeffs[4 * j + 3] = mlk_decompress((uint16_t)(t3 & 0x3ff), 10);
    }
}
#endif

#if MLK_HOLDS_1024
// ByteEncode_11 of Compress_11: eight coefficients in eleven bytes.
static void mlk_poly_compress_11(uint8_t *out, const mlk_poly *p) {
    for (size_t j = 0; j < 32; j++) {
        uint16_t t[8];
        for (size_t k = 0; k < 8; k++) {
            t[k] = mlk_compress(mlk_freeze(p->coeffs[8 * j + k]), 11);
        }
        out[11 * j + 0] = (uint8_t)t[0];
        out[11 * j + 1] = (uint8_t)((t[0] >> 8) | (t[1] << 3));
        out[11 * j + 2] = (uint8_t)((t[1] >> 5) | (t[2] << 6));
        out[11 * j + 3] = (uint8_t)(t[2] >> 2);
        out[11 * j + 4] = (uint8_t)((t[2] >> 10) | (t[3] << 1));
        out[11 * j + 5] = (uint8_t)((t[3] >> 7) | (t[4] << 4));
        out[11 * j + 6] = (uint8_t)((t[4] >> 4) | (t[5] << 7));
        out[11 * j + 7] = (uint8_t)(t[5] >> 1);
        out[11 * j + 8] = (uint8_t)((t[5] >> 9) | (t[6] << 2));
        out[11 * j + 9] = (uint8_t)((t[6] >> 6) | (t[7] << 5));
        out[11 * j + 10] = (uint8_t)(t[7] >> 3);
    }
}

static void mlk_poly_decompress_11(mlk_poly *p, const uint8_t *in) {
    for (size_t j = 0; j < 32; j++) {
        const uint8_t *a = &in[11 * j];
        uint16_t t[8];
        t[0] = (uint16_t)(a[0] | ((uint16_t)a[1] << 8));
        t[1] = (uint16_t)((a[1] >> 3) | ((uint16_t)a[2] << 5));
        t[2] = (uint16_t)((a[2] >> 6) | ((uint16_t)a[3] << 2) | ((uint16_t)a[4] << 10));
        t[3] = (uint16_t)((a[4] >> 1) | ((uint16_t)a[5] << 7));
        t[4] = (uint16_t)((a[5] >> 4) | ((uint16_t)a[6] << 4));
        t[5] = (uint16_t)((a[6] >> 7) | ((uint16_t)a[7] << 1) | ((uint16_t)a[8] << 9));
        t[6] = (uint16_t)((a[8] >> 2) | ((uint16_t)a[9] << 6));
        t[7] = (uint16_t)((a[9] >> 5) | ((uint16_t)a[10] << 3));
        for (size_t k = 0; k < 8; k++) {
            p->coeffs[8 * j + k] = mlk_decompress((uint16_t)(t[k] & 0x7ff), 11);
        }
    }
}
#endif

#if MLK_HOLDS_768
// ByteEncode_4 of Compress_4: two coefficients in a byte.
static void mlk_poly_compress_4(uint8_t *out, const mlk_poly *p) {
    for (size_t i = 0; i < 32; i++) {
        uint16_t t[8];
        for (size_t j = 0; j < 8; j++) {
            t[j] = mlk_compress(mlk_freeze(p->coeffs[8 * i + j]), 4);
        }
        out[4 * i + 0] = (uint8_t)(t[0] | (t[1] << 4));
        out[4 * i + 1] = (uint8_t)(t[2] | (t[3] << 4));
        out[4 * i + 2] = (uint8_t)(t[4] | (t[5] << 4));
        out[4 * i + 3] = (uint8_t)(t[6] | (t[7] << 4));
    }
}

static void mlk_poly_decompress_4(mlk_poly *p, const uint8_t *in) {
    for (size_t i = 0; i < 128; i++) {
        p->coeffs[2 * i] = mlk_decompress((uint16_t)(in[i] & 0x0f), 4);
        p->coeffs[2 * i + 1] = mlk_decompress((uint16_t)(in[i] >> 4), 4);
    }
}
#endif

#if MLK_HOLDS_1024
// ByteEncode_5 of Compress_5: eight coefficients in five bytes.
static void mlk_poly_compress_5(uint8_t *out, const mlk_poly *p) {
    for (size_t i = 0; i < 32; i++) {
        uint16_t t[8];
        for (size_t j = 0; j < 8; j++) {
            t[j] = mlk_compress(mlk_freeze(p->coeffs[8 * i + j]), 5);
        }
        out[5 * i + 0] = (uint8_t)(t[0] | (t[1] << 5));
        out[5 * i + 1] = (uint8_t)((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
        out[5 * i + 2] = (uint8_t)((t[3] >> 1) | (t[4] << 4));
        out[5 * i + 3] = (uint8_t)((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
        out[5 * i + 4] = (uint8_t)((t[6] >> 2) | (t[7] << 3));
    }
}

static void mlk_poly_decompress_5(mlk_poly *p, const uint8_t *in) {
    for (size_t i = 0; i < 32; i++) {
        const uint8_t *a = &in[5 * i];
        uint16_t t[8];
        t[0] = a[0];
        t[1] = (uint16_t)((a[0] >> 5) | ((uint16_t)a[1] << 3));
        t[2] = (uint16_t)(a[1] >> 2);
        t[3] = (uint16_t)((a[1] >> 7) | ((uint16_t)a[2] << 1));
        t[4] = (uint16_t)((a[2] >> 4) | ((uint16_t)a[3] << 4));
        t[5] = (uint16_t)(a[3] >> 1);
        t[6] = (uint16_t)((a[3] >> 6) | ((uint16_t)a[4] << 2));
        t[7] = (uint16_t)(a[4] >> 3);
        for (size_t j = 0; j < 8; j++) {
            p->coeffs[8 * i + j] = mlk_decompress((uint16_t)(t[j] & 0x1f), 5);
        }
    }
}
#endif

// The rank is public: it names the group the peer chose, so each choice below reads nothing
// secret. An object that holds one width calls it whatever rank holds.
void mlk_poly_compress_du(uint8_t *out, const mlk_poly *p, unsigned rank) {
#if MLK_HOLDS_1024 && MLK_HOLDS_768
    if (rank == MLKEM_RANK_1024) {
        mlk_poly_compress_11(out, p);
        return;
    }
    mlk_poly_compress_10(out, p);
#elif MLK_HOLDS_1024
    (void)rank;
    mlk_poly_compress_11(out, p);
#else
    (void)rank;
    mlk_poly_compress_10(out, p);
#endif
}

void mlk_poly_decompress_du(mlk_poly *p, const uint8_t *in, unsigned rank) {
#if MLK_HOLDS_1024 && MLK_HOLDS_768
    if (rank == MLKEM_RANK_1024) {
        mlk_poly_decompress_11(p, in);
        return;
    }
    mlk_poly_decompress_10(p, in);
#elif MLK_HOLDS_1024
    (void)rank;
    mlk_poly_decompress_11(p, in);
#else
    (void)rank;
    mlk_poly_decompress_10(p, in);
#endif
}

void mlk_poly_compress(uint8_t *out, const mlk_poly *p, unsigned rank) {
#if MLK_HOLDS_1024 && MLK_HOLDS_768
    if (rank == MLKEM_RANK_1024) {
        mlk_poly_compress_5(out, p);
        return;
    }
    mlk_poly_compress_4(out, p);
#elif MLK_HOLDS_1024
    (void)rank;
    mlk_poly_compress_5(out, p);
#else
    (void)rank;
    mlk_poly_compress_4(out, p);
#endif
}

void mlk_poly_decompress(mlk_poly *p, const uint8_t *in, unsigned rank) {
#if MLK_HOLDS_1024 && MLK_HOLDS_768
    if (rank == MLKEM_RANK_1024) {
        mlk_poly_decompress_5(p, in);
        return;
    }
    mlk_poly_decompress_4(p, in);
#elif MLK_HOLDS_1024
    (void)rank;
    mlk_poly_decompress_5(p, in);
#else
    (void)rank;
    mlk_poly_decompress_4(p, in);
#endif
}

// Constant time: the message is secret, so each coefficient is a mask of its bit and (q+1)/2,
// never a choice between two values. The bit is read back from a volatile object before the mask
// is built. A compiler that knows a value is 0 or 1 may write `(0 - bit) & 1665` as a choice
// between 1665 and 0, and clang for x86-64 wrote that choice as a jump on the bit (docs/
// decisions.md 125). What a volatile read returns the compiler cannot know, so the mask stays
// arithmetic. The last store leaves no message bit in the object.
void mlk_poly_frommsg(mlk_poly *p, const uint8_t msg[32]) {
    volatile uint32_t opaque = 0;
    for (size_t i = 0; i < 32; i++) {
        for (size_t j = 0; j < 8; j++) {
            opaque = ((uint32_t)msg[i] >> j) & 1U;
            uint32_t bit = opaque;
            p->coeffs[8 * i + j] = (int16_t)((0U - bit) & 1665U); // (q+1)/2
        }
    }
    opaque = 0;
}

// Constant time: the decrypted message is secret, so every coefficient
// goes through the branchless freeze and compress, never a comparison.
void mlk_poly_tomsg(uint8_t msg[32], const mlk_poly *p) {
    for (size_t i = 0; i < 32; i++) {
        uint8_t b = 0;
        for (size_t j = 0; j < 8; j++) {
            uint16_t bit = mlk_compress(mlk_freeze(p->coeffs[8 * i + j]), 1);
            b = (uint8_t)(b | (bit << j));
        }
        msg[i] = b;
    }
}
