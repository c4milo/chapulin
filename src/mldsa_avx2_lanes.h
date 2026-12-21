// The lane arithmetic of mldsa_vector.c's AVX2 arm (docs/decisions.md 174
// and 314): the Montgomery product, Barrett's product by a twiddle factor,
// the reduction, the twiddle factors of a butterfly, the two butterflies
// and the three exchanges that pair the coefficients of the last layers
// inside a register. mldsa_vector.c alone
// includes this file, in an x86-64 host object, after the pragma that
// turns AVX2 on, so every function here carries the target attribute.
//
// Each function computes, in each lane, the value mldsa_poly.h's scalar
// function computes, for every int32 input, so each transform and product
// of the arm gives the loops' coefficients exactly. Nothing here branches
// on a lane's value or computes an address from one: the twiddle indices
// are the loops' indices, which are public.
#ifndef CH_MLDSA_AVX2_LANES_H
#define CH_MLDSA_AVX2_LANES_H

#include <stdint.h>

#include "mldsa_poly.h"
#include "mldsa_zetas.h"
#include "mldsa_zetas_remainder.h"

// Everything below up to its #endif exists only in a host object on
// x86-64, the one object that compiles mldsa_vector.c's AVX2 arm.
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>

// Eight int32 coefficients in one AVX2 register. Each operation below
// works on the eight lanes at once, with no branch and no memory access
// that depends on a lane's value.
typedef __m256i lanes;

static inline lanes load(const int32_t *from) {
    return _mm256_loadu_si256((const __m256i *)(const void *)from);
}

static inline void store(int32_t *to, lanes v) {
    _mm256_storeu_si256((__m256i *)(void *)to, v);
}

// Lanes 1, 3, 5 and 7 of v, each also in the lane below it: VMOVSHDUP.
// VPMULDQ reads lanes 0, 2, 4 and 6. VMOVSHDUP runs on the shuffle unit,
// so the shift it replaces leaves the two multiply units free.
static inline lanes odd_lanes(lanes v) {
    return _mm256_castps_si256(_mm256_movehdup_ps(_mm256_castsi256_ps(v)));
}

// Lanes 0, 2, 4 and 6 of v, each also in the lane above it: VMOVSLDUP.
static inline lanes even_lanes(lanes v) {
    return _mm256_castps_si256(_mm256_moveldup_ps(_mm256_castsi256_ps(v)));
}

// mld_montgomery_reduce(a * b) in each lane, for every int32 a and b. bq
// holds b * q^-1 mod 2^32 in each lane, and b_odd and bq_odd are
// odd_lanes(b) and odd_lanes(bq).
//
// VPMULDQ multiplies the low 32 bits of each 64-bit lane as signed values
// to a 64-bit product. So one VPMULDQ gives ab for the even lanes, and one
// of odd_lanes(a) gives it for the odd lanes. ab is exact, and |ab| is at
// most 2^62. The low 32 bits of a * bq are the low 32 bits of ab * q^-1,
// which are t, the scalar's t. A VPMULDQ of that with q reads t as an
// int32 and gives tq exactly. tq and ab agree in their low 32 bits, so
// ab - tq is (high(ab) - high(tq)) * 2^32, and the scalar's shift gives
// high(ab) - high(tq). That value is under 2^30 + q in absolute value, so
// VPSUBD gives it exactly in the high half of each 64-bit lane. The blend
// puts the even lanes' results, moved down, beside the odd lanes' results,
// which are in place. Spec.MlDsaLanes.lane_eq proves the identity.
//
// q is MLD_Q here. barrett_known passes -MLD_Q, and so the inverse of -q in
// bq.
static inline lanes montgomery_known(lanes a, lanes b, lanes bq, lanes b_odd, lanes bq_odd,
                                     int32_t modulus) {
    const lanes q = _mm256_set1_epi32(modulus);
    lanes a_odd = odd_lanes(a);
    lanes tq_even = _mm256_mul_epi32(_mm256_mul_epi32(a, bq), q);
    lanes tq_odd = _mm256_mul_epi32(_mm256_mul_epi32(a_odd, bq_odd), q);
    lanes even = _mm256_sub_epi32(_mm256_mul_epi32(a, b), tq_even);
    lanes odd = _mm256_sub_epi32(_mm256_mul_epi32(a_odd, b_odd), tq_odd);
    return _mm256_blend_epi32(odd_lanes(even), odd, 0xAA);
}

// mld_montgomery_reduce(a * b) in each lane, for every int32 a and b. One
// VPMULLD gives b * q^-1 mod 2^32 for all eight lanes.
static inline lanes montgomery_multiply(lanes a, lanes b) {
    lanes bq = _mm256_mullo_epi32(b, _mm256_set1_epi32((int32_t)MLD_QINV));
    return montgomery_known(a, b, bq, odd_lanes(b), odd_lanes(bq), MLD_Q);
}

// mld_reduce32(a) in each lane, as the NEON arm computes it: t is a >> 23
// plus bit 22 of a, which is (a + 2^22) >> 23 in 64 bits, and no sum can
// overflow. |t| <= 256, so VPMULLD gives t*q exactly, and a - t*q fits in
// 32 bits.
static inline lanes reduce32(lanes a) {
    lanes bit22 = _mm256_and_si256(_mm256_srli_epi32(a, 22), _mm256_set1_epi32(1));
    lanes t = _mm256_add_epi32(_mm256_srai_epi32(a, 23), bit22);
    return _mm256_sub_epi32(a, _mm256_mullo_epi32(t, _mm256_set1_epi32(MLD_Q)));
}

// mlds_freeze(a) in each lane: the reduction, then q added to a negative
// lane, under the mask of its sign.
static inline lanes freeze(lanes a) {
    lanes r = reduce32(a);
    return _mm256_add_epi32(r,
                            _mm256_and_si256(_mm256_srai_epi32(r, 31), _mm256_set1_epi32(MLD_Q)));
}

// mlds_center(a) in each lane: q subtracted from a frozen lane above
// (q - 1) / 2, under the mask of the sign of the difference.
static inline lanes center(lanes a) {
    lanes r = freeze(a);
    lanes above = _mm256_srai_epi32(_mm256_sub_epi32(_mm256_set1_epi32((MLD_Q - 1) / 2), r), 31);
    return _mm256_sub_epi32(r, _mm256_and_si256(above, _mm256_set1_epi32(MLD_Q)));
}

// mlds_decompose(r, r0) in each lane, for r in [0, q): returns r1 and
// writes r0. The products by 1025 and by 2 * gamma2 = 2^19 - 2^9 are
// shifts and sums, and each value fits 32 bits, as in the scalar function.
static inline lanes high_bits(lanes r, lanes *r0) {
    lanes r1 = _mm256_srai_epi32(_mm256_add_epi32(r, _mm256_set1_epi32(127)), 7);
    r1 = _mm256_add_epi32(_mm256_add_epi32(_mm256_slli_epi32(r1, 10), r1),
                          _mm256_set1_epi32(1 << 21));
    r1 = _mm256_and_si256(_mm256_srai_epi32(r1, 22), _mm256_set1_epi32(15));
    lanes low =
        _mm256_sub_epi32(r, _mm256_sub_epi32(_mm256_slli_epi32(r1, 19), _mm256_slli_epi32(r1, 9)));
    lanes above = _mm256_srai_epi32(_mm256_sub_epi32(_mm256_set1_epi32((MLD_Q - 1) / 2), low), 31);
    *r0 = _mm256_sub_epi32(low, _mm256_and_si256(above, _mm256_set1_epi32(MLD_Q)));
    return r1;
}

// mlds_at_least(a, bound) in each lane: 1 when |a| >= bound, and 0
// otherwise. VPABSD gives the scalar's magnitude, INT32_MIN included.
static inline lanes at_least(lanes a, int32_t bound) {
    lanes magnitude = _mm256_abs_epi32(a);
    return _mm256_srli_epi32(_mm256_sub_epi32(_mm256_set1_epi32(bound - 1), magnitude), 31);
}

// The OR and the sum of the eight lanes of v, as a 32-bit value.
static inline uint32_t lanes_or(lanes v) {
    __m128i x = _mm_or_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
    x = _mm_or_si128(x, _mm_shuffle_epi32(x, 0x4E));
    x = _mm_or_si128(x, _mm_shuffle_epi32(x, 0xB1));
    return (uint32_t)_mm_cvtsi128_si32(x);
}

// v, through an empty volatile asm statement that takes it in a general
// register and emits no instruction. A call computes its verdict or its
// count through this before its VZEROALL. Without it Apple clang 17 moved the last
// steps of lanes_or after the VZEROALL, and wrote the lanes to the stack
// to read them back.
static inline uint32_t lanes_settled(uint32_t v) {
    __asm__ volatile("" : "+r"(v));
    return v;
}

static inline uint32_t lanes_sum(lanes v) {
    __m128i x = _mm_add_epi32(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
    x = _mm_add_epi32(x, _mm_shuffle_epi32(x, 0x4E));
    x = _mm_add_epi32(x, _mm_shuffle_epi32(x, 0xB1));
    return (uint32_t)_mm_cvtsi128_si32(x);
}

// The factor of a butterfly in each lane, as barrett_known takes it: its
// remainder and its twisted value, and odd_lanes of each. In every
// twiddle but those of the layer of span 1, lanes 2i and 2i + 1 hold the
// same factor, so the odd fields are the first two.
typedef struct {
    lanes remainder;
    lanes twisted;
    lanes odd_remainder;
    lanes odd_twisted;
} twiddle;

// mld_barrett_mul(a, zeta, twisted) in each lane, for every int32 a and a
// twiddle factor zeta with its twisted value (docs/decisions.md 360). z
// holds twisted and the remainder, zeta 2^32 - twisted q.
//
// The C computes a zeta - t q with t = floor((a twisted + 2^31) / 2^32). So
// 2^32 (a zeta - t q) = a remainder + c q, for c the low 32 bits of
// a twisted, read as int32. That is a Montgomery product by the remainder
// for the modulus -q: twisted is remainder * (-q)^-1 mod 2^32. The modulus
// is -q, not q with -twisted: c is -2^31 where the C's quotient rounds a
// tie, and its negation is not an int32. Spec.MlDsaBarrett.vpmuldq_lane_eq
// proves the identity.
static inline lanes barrett_known(lanes a, twiddle z) {
    return montgomery_known(a, z.remainder, z.twisted, z.odd_remainder, z.odd_twisted, -MLD_Q);
}

// v, through an empty asm statement under clang, which emits no
// instruction. Where clang 23 knows the value of bq in montgomery_known, it
// turns the VPMULDQ of a with bq into VPMULUDQ and adds a VPBLENDD that
// writes zero to the high half of each product, which the next
// VPMULDQ does not read: two instructions more in each product. After the
// statement clang no longer knows the value. gcc adds no such instruction,
// so it compiles none (docs/decisions.md 314).
static inline lanes factor_hold(lanes v) {
#ifdef __clang__
    __asm__("" : "+x"(v));
#endif
    return v;
}

// One factor in every lane, from its remainder and its twisted value.
static inline twiddle twiddle_all(int32_t remainder, int32_t twisted) {
    lanes every = _mm256_set1_epi32(remainder);
    lanes held = factor_hold(_mm256_set1_epi32(twisted));
    return (twiddle){every, held, every, held};
}

// Entry m of MLD_ZETAS_REMAINDER and of MLD_ZETAS_TWISTED in every lane. m
// is the loop's index, which is public.
static inline twiddle twiddle_of(unsigned m) {
    return twiddle_all(MLD_ZETAS_REMAINDER[m], MLD_ZETAS_TWISTED[m]);
}

// -z in every lane of z, as the inverse loop negates each twiddle factor
// and its twisted value. Both fields are linear in the two, so VPSUBD from
// zero writes them.
static inline twiddle negated(twiddle z) {
    const lanes zero = _mm256_setzero_si256();
    return (twiddle){_mm256_sub_epi32(zero, z.remainder), _mm256_sub_epi32(zero, z.twisted),
                     _mm256_sub_epi32(zero, z.odd_remainder),
                     _mm256_sub_epi32(zero, z.odd_twisted)};
}

// Lane i takes entry at + order[i] of each table. VPERMD moves the eight
// entries from at of each table. at and order are the loops' indices,
// which are public, and at + 7 is at most 255. Each order below gives
// lanes 2i and 2i + 1 the same entry.
static inline twiddle twiddle_pairs(unsigned at, lanes order) {
    lanes remainder = _mm256_permutevar8x32_epi32(load(&MLD_ZETAS_REMAINDER[at]), order);
    lanes twisted = factor_hold(_mm256_permutevar8x32_epi32(load(&MLD_ZETAS_TWISTED[at]), order));
    return (twiddle){remainder, twisted, remainder, twisted};
}

// A twiddle whose eight lanes hold eight factors.
static inline twiddle twiddle_each(lanes remainder, lanes twisted) {
    lanes held = factor_hold(twisted);
    return (twiddle){remainder, held, odd_lanes(remainder), odd_lanes(held)};
}

// mld_poly_ntt's butterfly on eight pairs: lo + zeta*hi and lo - zeta*hi.
static inline void butterfly(lanes *lo, lanes *hi, twiddle z) {
    lanes t = barrett_known(*hi, z);
    *hi = _mm256_sub_epi32(*lo, t);
    *lo = _mm256_add_epi32(*lo, t);
}

// mld_poly_invntt_tomont's butterfly on eight pairs, which negates the
// twiddle factor as the loop does: lo + hi, and -zeta*(lo - hi).
static inline void butterfly_inverse(lanes *lo, lanes *hi, twiddle z) {
    lanes difference = _mm256_sub_epi32(*lo, *hi);
    *lo = _mm256_add_epi32(*lo, *hi);
    *hi = barrett_known(difference, negated(z));
}

// The layers of span 4, 2 and 1, and the first three of the inverse, pair
// coefficients inside one register. So those layers take 16 coefficients
// c0 to c15 in two registers, a and b, and move them with three
// exchanges. Each exchange cuts both registers into parts of one size. In
// each pair of parts, a = (x0, x1) and b = (y0, y1) become (x0, y0) and
// (x1, y1), so each exchange done twice gives back its input.
//
//   - exchange_halves, on 128-bit parts (VPERM2I128), takes c0..c7 and
//     c8..c15 to a = c0-c3 c8-c11 and b = c4-c7 c12-c15: lane i of a and
//     lane i of b are 4 apart.
//   - exchange_pairs, on 64-bit parts (VPUNPCKLQDQ and VPUNPCKHQDQ), then
//     gives a = c0 c1 c4 c5 c8 c9 c12 c13 and b = c2 c3 c6 c7 c10 c11 c14
//     c15: 2 apart.
//   - exchange_words, on 32-bit parts (VMOVSLDUP, VMOVSHDUP and VPBLENDD),
//     then gives a = c0 c2 c4 c6 c8 c10 c12 c14 and b = c1 c3 ... c15: 1
//     apart.
//
// The same three in the other order put c0 to c15 back in place.
static inline void exchange_halves(lanes *a, lanes *b) {
    lanes first = _mm256_permute2x128_si256(*a, *b, 0x20);
    *b = _mm256_permute2x128_si256(*a, *b, 0x31);
    *a = first;
}

static inline void exchange_pairs(lanes *a, lanes *b) {
    lanes first = _mm256_unpacklo_epi64(*a, *b);
    *b = _mm256_unpackhi_epi64(*a, *b);
    *a = first;
}

static inline void exchange_words(lanes *a, lanes *b) {
    lanes first = _mm256_blend_epi32(*a, even_lanes(*b), 0xAA);
    *b = _mm256_blend_epi32(odd_lanes(*a), *b, 0xAA);
    *a = first;
}

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
