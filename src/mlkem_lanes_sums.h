// Eight int32 sums of products for mlkem_vector.c's base multiplication: the products of two
// vectors of eight int16 coefficients, their sums, and the Montgomery reduction of each sum to
// an int16 coefficient, NEON on arm64 and SSE2 on x86-64 (docs/decisions.md 344). Each lane
// computes the value mlkem_poly.c computes for its sum: the products and the sums are exact
// integers, and lanes_sums_reduce gives mlk_montgomery_reduce's result for every sum whose
// magnitude is below 2^31 - 2^15·q. mlkem_vector.c alone includes this header, after
// mlkem_lanes.h.
#ifndef CH_MLKEM_LANES_SUMS_H
#define CH_MLKEM_LANES_SUMS_H

#include "mlkem_lanes.h"

// Everything below exists only in a host object (mlkem_vector.h).
#ifdef CH_CPU_RUNTIME

#ifdef __ARM_NEON

// Lanes 0 to 3 in low and lanes 4 to 7 in high.
typedef struct {
    int32x4_t low;
    int32x4_t high;
} lanes_sums;

static inline lanes_sums lanes_sums_load(const int32_t *p) {
    lanes_sums s;
    s.low = vld1q_s32(p);
    s.high = vld1q_s32(p + 4);
    return s;
}

static inline void lanes_sums_store(int32_t *p, lanes_sums s) {
    vst1q_s32(p, s.low);
    vst1q_s32(p + 4, s.high);
}

// x·y in each lane, each product of two int16 values in 32 bits: SMULL and SMULL2.
static inline lanes_sums lanes_sums_products(lanes x, lanes y) {
    lanes_sums s;
    s.low = vmull_s16(vget_low_s16(x), vget_low_s16(y));
    s.high = vmull_high_s16(x, y);
    return s;
}

// s + x·y in each lane: SMLAL and SMLAL2, with no saturation.
static inline lanes_sums lanes_sums_add_products(lanes_sums s, lanes x, lanes y) {
    s.low = vmlal_s16(s.low, vget_low_s16(x), vget_low_s16(y));
    s.high = vmlal_high_s16(s.high, x, y);
    return s;
}

// mlk_montgomery_reduce of each sum. XTN keeps the low 16 bits of a sum, and MUL their product
// with -3327 modulo 2^16, which is mlk_montgomery_reduce's t. SMLSL forms a - t·q in 32 bits,
// a multiple of 2^16, and SHRN takes its bits 16 to 31: the quotient by 2^16, which fits in
// int16 for every sum this file is given.
static inline lanes lanes_sums_reduce(lanes_sums s) {
    lanes low = vmovn_high_s32(vmovn_s32(s.low), s.high);
    lanes t = vmulq_s16(low, vdupq_n_s16(-3327));
    lanes q = vdupq_n_s16(MLKEM_Q);
    int32x4_t difference_low = vmlsl_s16(s.low, vget_low_s16(t), vget_low_s16(q));
    int32x4_t difference_high = vmlsl_high_s16(s.high, t, q);
    return vshrn_high_n_s32(vshrn_n_s32(difference_low, 16), difference_high, 16);
}

// mlk_poly_mulcache_compute's eight entries for 16 coefficients of b: the split puts pair i's
// odd coefficient b1 in lane i, and lanes_barrett_mul gives its product with zeta, pair i's
// twiddle factor in lane i, under zeta_twisted, its twisted value as lanes_twisted gives it.
static inline void lanes_mulcache(int16_t *cache, const int16_t *b, lanes zeta,
                                  lanes zeta_twisted) {
    lanes b_even;
    lanes b_odd;
    lanes_split_even_odd(lanes_load(b), lanes_load(b + 8), &b_even, &b_odd);
    lanes_store(cache, lanes_barrett_mul(b_odd, zeta, zeta_twisted));
}

// mlk_poly_basemul_sums's term on 16 coefficients, a pair (c0, c1) at each even position: the
// eight even sums into out and the eight odd ones into out + 8, written for the first term of a
// row and added to the sums there for a later one. cache holds the eight b1·zeta of b's pairs,
// pair i's in lane i, as lanes_mulcache writes them. The split puts pair i in lane i of the even
// and the odd vectors, and the product of a's pair with b's modulo X^2 - zeta is
// (a0·b0 + a1·(b1·zeta), a0·b1 + a1·b0), each an exact int32 sum. SMULL and SMLAL form each sum
// in 32 bits.
static inline void lanes_sums_basemul(int32_t *out, const int16_t *a, const int16_t *b,
                                      const int16_t *cache, int first) {
    lanes a_even;
    lanes a_odd;
    lanes b_even;
    lanes b_odd;
    lanes_split_even_odd(lanes_load(a), lanes_load(a + 8), &a_even, &a_odd);
    lanes_split_even_odd(lanes_load(b), lanes_load(b + 8), &b_even, &b_odd);
    lanes b_odd_zeta = lanes_load(cache);
    lanes_sums even = first ? lanes_sums_products(a_even, b_even)
                            : lanes_sums_add_products(lanes_sums_load(out), a_even, b_even);
    lanes_sums odd = first ? lanes_sums_products(a_even, b_odd)
                           : lanes_sums_add_products(lanes_sums_load(out + 8), a_even, b_odd);
    lanes_sums_store(out, lanes_sums_add_products(even, a_odd, b_odd_zeta));
    lanes_sums_store(out + 8, lanes_sums_add_products(odd, a_odd, b_even));
}

#else

// Lanes 0 to 3 in low and lanes 4 to 7 in high.
typedef struct {
    __m128i low;
    __m128i high;
} lanes_sums;

static inline lanes_sums lanes_sums_load(const int32_t *p) {
    lanes_sums s;
    s.low = _mm_loadu_si128((const __m128i *)(const void *)p);
    s.high = _mm_loadu_si128((const __m128i *)(const void *)(p + 4));
    return s;
}

static inline void lanes_sums_store(int32_t *p, lanes_sums s) {
    _mm_storeu_si128((__m128i *)(void *)p, s.low);
    _mm_storeu_si128((__m128i *)(void *)(p + 4), s.high);
}

// s + t in each lane.
static inline lanes_sums lanes_sums_add(lanes_sums s, lanes_sums t) {
    s.low = _mm_add_epi32(s.low, t.low);
    s.high = _mm_add_epi32(s.high, t.high);
    return s;
}

// Each pair (y0, y1) of 16-bit lanes as (y1, y0): the shifts move each half of a 32-bit lane
// to the other half, and the shift to the right fills with zeros.
static inline lanes lanes_pairs_swapped(lanes y) {
    return _mm_or_si128(_mm_slli_epi32(y, 16), _mm_srli_epi32(y, 16));
}

// The even lanes of y and the odd lanes of z: the mask keeps the low 16 bits of each 32-bit
// lane, which hold the even 16-bit lane.
static inline lanes lanes_even_odd_of(lanes y, lanes z) {
    __m128i even_lanes = _mm_set1_epi32(0xffff);
    return _mm_or_si128(_mm_and_si128(y, even_lanes), _mm_andnot_si128(even_lanes, z));
}

// The 32-bit lanes of a and b packed into eight 16-bit lanes. PACKSSDW saturates, so each lane
// is one that fits in int16.
static inline lanes lanes_sums_pack(__m128i a, __m128i b) {
    return _mm_packs_epi32(a, b);
}

// mlk_montgomery_reduce of each sum. A sum a and t·q agree modulo 2^16, so a - t·q, a multiple
// of 2^16, has the quotient (a >> 16) - ((t·q) >> 16). The shifts by 16 left and back keep the
// low 16 bits of a sum with their sign, PMULLW gives their product with -3327 modulo 2^16, which
// is mlk_montgomery_reduce's t, and PMULHW gives (t·q) >> 16.
static inline lanes lanes_sums_reduce(lanes_sums s) {
    lanes low = lanes_sums_pack(_mm_srai_epi32(_mm_slli_epi32(s.low, 16), 16),
                                _mm_srai_epi32(_mm_slli_epi32(s.high, 16), 16));
    lanes t = _mm_mullo_epi16(low, _mm_set1_epi16(-3327));
    lanes high = lanes_sums_pack(_mm_srai_epi32(s.low, 16), _mm_srai_epi32(s.high, 16));
    return _mm_sub_epi16(high, _mm_mulhi_epi16(t, _mm_set1_epi16(MLKEM_Q)));
}

// mlk_poly_mulcache_compute's eight entries for 16 coefficients of b, as the NEON form writes
// them. The unpacks put pair i's factor in odd lane 2i + 1 and zero in each even lane, so
// lanes_barrett_mul gives b1·zeta in the odd lanes and zero in the even ones. Each 32-bit lane
// then holds b1·zeta in its high half: the arithmetic shift right by 16 gives it, and PACKSSDW
// packs the eight in pair order, unchanged since each fits in int16.
static inline void lanes_mulcache(int16_t *cache, const int16_t *b, lanes zeta,
                                  lanes zeta_twisted) {
    lanes zero = _mm_setzero_si128();
    lanes b_low = lanes_load(b);
    lanes b_high = lanes_load(b + 8);
    lanes b_zeta_low = lanes_barrett_mul(b_low, _mm_unpacklo_epi16(zero, zeta),
                                         _mm_unpacklo_epi16(zero, zeta_twisted));
    lanes b_zeta_high = lanes_barrett_mul(b_high, _mm_unpackhi_epi16(zero, zeta),
                                          _mm_unpackhi_epi16(zero, zeta_twisted));
    lanes_store(cache,
                _mm_packs_epi32(_mm_srai_epi32(b_zeta_low, 16), _mm_srai_epi32(b_zeta_high, 16)));
}

// mlk_poly_basemul_sums's term on 16 coefficients, as the NEON form computes it and with the
// same sums, but with each pair (c0, c1) in place. PMADDWD sums the products of each pair of
// 16-bit lanes in a 32-bit lane: of a's pair with (b0, b1·zeta) it gives a0·b0 + a1·(b1·zeta),
// and with (b1, b0) it gives a0·b1 + a1·b0. Each sum is exact: no operand is -32768, since a
// lies in [0, 4095] and b1·zeta within MLK_SUMS_B_ZETA_MAX. The unpack of the cache's eight
// entries with themselves puts pair i's b1·zeta in lanes 2i and 2i + 1, and lanes_even_odd_of
// takes b0 from b's even lane and b1·zeta from the odd one.
static inline void lanes_sums_basemul(int32_t *out, const int16_t *a, const int16_t *b,
                                      const int16_t *cache, int first) {
    lanes a_low = lanes_load(a);
    lanes a_high = lanes_load(a + 8);
    lanes b_low = lanes_load(b);
    lanes b_high = lanes_load(b + 8);
    lanes c = lanes_load(cache);
    lanes_sums even;
    lanes_sums odd;
    even.low = _mm_madd_epi16(a_low, lanes_even_odd_of(b_low, _mm_unpacklo_epi16(c, c)));
    even.high = _mm_madd_epi16(a_high, lanes_even_odd_of(b_high, _mm_unpackhi_epi16(c, c)));
    odd.low = _mm_madd_epi16(a_low, lanes_pairs_swapped(b_low));
    odd.high = _mm_madd_epi16(a_high, lanes_pairs_swapped(b_high));
    if (!first) {
        even = lanes_sums_add(lanes_sums_load(out), even);
        odd = lanes_sums_add(lanes_sums_load(out + 8), odd);
    }
    lanes_sums_store(out, even);
    lanes_sums_store(out + 8, odd);
}

#endif // __ARM_NEON

#endif // CH_CPU_RUNTIME

#endif
