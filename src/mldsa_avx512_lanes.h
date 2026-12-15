// The sixteen lanes of mldsa_avx512.h's entries, which mldsa_vector.c alone includes, in its
// x86-64 arm after the AVX2 lanes. Every name here starts with wide_, so it stays apart from
// mldsa_avx2_lanes.h's names in the same file.
//
// A register holds 16 coefficients, so a polynomial fills 16 registers. Each transform makes
// two passes over the coefficients:
//
//   - The first holds eight registers 32 coefficients apart and runs the layers of span 128,
//     64 and 32, after the reduction in the forward transform. It runs twice, at coefficient 0
//     and at coefficient 16.
//   - The second holds the two registers of 32 coefficients and runs the layers of span 16 to
//     1. Before the layer of span 8 it exchanges 256-bit halves between the two registers,
//     before span 4 128-bit quarters, before span 2 64-bit pairs and before span 1 32-bit
//     words, so that each layer pairs a lane of one register with the same lane of the other.
//     Each exchange is its own inverse, and wide_interleave runs the four in the other order
//     before the pass stores.
//
// The inverse runs the same passes in the other order: the second pass with the reduction and
// wide_deinterleave at its start, then the first pass with the multiply by 41978 at its end.
// Each layer's twiddle factors are loaded in the order of the lanes it pairs: broadcast for a
// span of 16 or more, and permuted by a constant index from MLD_ZETAS and MLD_ZETAS_QINV for a
// span of 8 to 1.
#ifndef CH_MLDSA_AVX512_LANES_H
#define CH_MLDSA_AVX512_LANES_H

#include "mldsa_avx512.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>

#include "avx512_wipe.h"
#include "mldsa_zetas.h"
#include "mldsa_zetas_qinv.h"

// Every function from here to the pop below carries the target attribute that turns AVX-512F
// on, and no function outside it does, as in keccak_avx512.c. So the rest of the object runs on
// any x86-64 CPU, and mldsa_vector.h's mld_lanes_ calls run the entries only for a session
// whose ch_cfg.cpu holds CH_CPU_AVX512.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx512f"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx512f")
#endif

typedef __m512i wide_lanes;

static inline wide_lanes wide_load(const int32_t *from) {
    return _mm512_loadu_si512((const void *)from);
}

static inline void wide_store(int32_t *to, wide_lanes v) {
    _mm512_storeu_si512((void *)to, v);
}

// wide_odd_lanes copies lane 2k + 1 into lane 2k.
static inline wide_lanes wide_odd_lanes(wide_lanes v) {
    return _mm512_castps_si512(_mm512_movehdup_ps(_mm512_castsi512_ps(v)));
}

// mldsa_avx2_lanes.h's montgomery_known on 16 lanes: a b 2^-32 mod q, centered, for bq the low
// 32 bits of b q^-1, with b_odd and bq_odd the values of b and bq for the odd lanes in the even
// ones (docs/decisions.md 314).
static inline wide_lanes wide_montgomery_known(wide_lanes a, wide_lanes b, wide_lanes bq,
                                               wide_lanes b_odd, wide_lanes bq_odd) {
    const wide_lanes q = _mm512_set1_epi32(MLD_Q);
    wide_lanes a_odd = wide_odd_lanes(a);
    wide_lanes tq_even = _mm512_mul_epi32(_mm512_mul_epi32(a, bq), q);
    wide_lanes tq_odd = _mm512_mul_epi32(_mm512_mul_epi32(a_odd, bq_odd), q);
    wide_lanes even = _mm512_sub_epi32(_mm512_mul_epi32(a, b), tq_even);
    wide_lanes odd = _mm512_sub_epi32(_mm512_mul_epi32(a_odd, b_odd), tq_odd);
    return _mm512_mask_blend_epi32(0xAAAA, wide_odd_lanes(even), odd);
}

static inline wide_lanes wide_montgomery_multiply(wide_lanes a, wide_lanes b) {
    wide_lanes bq = _mm512_mullo_epi32(b, _mm512_set1_epi32((int32_t)MLD_QINV));
    return wide_montgomery_known(a, b, bq, wide_odd_lanes(b), wide_odd_lanes(bq));
}

// mld_reduce32 on each lane: a - round(a / 2^23) q. Under gcc the empty statement keeps q in a
// register, so that the product by q is one VPMULLD. gcc 16.2 otherwise wrote it as two shifts,
// a difference and a sum (docs/decisions.md 332). The empty statement emits nothing.
static inline wide_lanes wide_reduce32(wide_lanes a) {
    wide_lanes q = _mm512_set1_epi32(MLD_Q);
#ifndef __clang__
    __asm__("" : "+v"(q));
#endif
    wide_lanes bit22 = _mm512_and_si512(_mm512_srli_epi32(a, 22), _mm512_set1_epi32(1));
    wide_lanes t = _mm512_add_epi32(_mm512_srai_epi32(a, 23), bit22);
    return _mm512_sub_epi32(a, _mm512_mullo_epi32(t, q));
}

typedef struct {
    wide_lanes zeta;
    wide_lanes zeta_qinv;
    wide_lanes odd;
    wide_lanes odd_qinv;
} wide_twiddle;

// mldsa_avx2_lanes.h's factor_hold: clang 23 otherwise changes the VPMULDQ of a and a known bq
// into VPMULUDQ and a blend (docs/decisions.md 314). The empty statement emits nothing.
static inline wide_lanes wide_factor_hold(wide_lanes v) {
#ifdef __clang__
    __asm__("" : "+v"(v));
#endif
    return v;
}

static inline wide_twiddle wide_twiddle_of(unsigned m) {
    wide_lanes zeta = _mm512_set1_epi32(MLD_ZETAS[m]);
    wide_lanes zeta_qinv = wide_factor_hold(_mm512_set1_epi32(MLD_ZETAS_QINV[m]));
    return (wide_twiddle){zeta, zeta_qinv, zeta, zeta_qinv};
}

static inline wide_twiddle wide_negated(wide_twiddle z) {
    const wide_lanes zero = _mm512_setzero_si512();
    return (wide_twiddle){_mm512_sub_epi32(zero, z.zeta), _mm512_sub_epi32(zero, z.zeta_qinv),
                          _mm512_sub_epi32(zero, z.odd), _mm512_sub_epi32(zero, z.odd_qinv)};
}

// Lane l takes entry at + order[l] of each table. Lanes 2k and 2k + 1 take the same entry, so
// the odd lanes' values are the even lanes'.
static inline wide_twiddle wide_twiddle_pairs(unsigned at, wide_lanes order) {
    wide_lanes zeta = _mm512_permutexvar_epi32(order, wide_load(&MLD_ZETAS[at]));
    wide_lanes zeta_qinv =
        wide_factor_hold(_mm512_permutexvar_epi32(order, wide_load(&MLD_ZETAS_QINV[at])));
    return (wide_twiddle){zeta, zeta_qinv, zeta, zeta_qinv};
}

// A factor of its own in each lane.
static inline wide_twiddle wide_twiddle_each(wide_lanes zeta, wide_lanes zeta_qinv) {
    wide_lanes held = wide_factor_hold(zeta_qinv);
    return (wide_twiddle){zeta, held, wide_odd_lanes(zeta), wide_odd_lanes(held)};
}

static inline void wide_butterfly(wide_lanes *lo, wide_lanes *hi, wide_twiddle z) {
    wide_lanes t = wide_montgomery_known(*hi, z.zeta, z.zeta_qinv, z.odd, z.odd_qinv);
    *hi = _mm512_sub_epi32(*lo, t);
    *lo = _mm512_add_epi32(*lo, t);
}

static inline void wide_butterfly_inverse(wide_lanes *lo, wide_lanes *hi, wide_twiddle z) {
    wide_lanes t = *lo;
    *lo = _mm512_add_epi32(t, *hi);
    *hi = wide_montgomery_known(_mm512_sub_epi32(t, *hi), z.zeta, z.zeta_qinv, z.odd, z.odd_qinv);
}

// a = (a's low half, b's low half) and b = (a's high half, b's high half), in 256-bit halves.
static inline void wide_exchange_halves(wide_lanes *a, wide_lanes *b) {
    wide_lanes first = _mm512_shuffle_i64x2(*a, *b, 0x44);
    *b = _mm512_shuffle_i64x2(*a, *b, 0xee);
    *a = first;
}

// a = (a0, b0, a2, b2) and b = (a1, b1, a3, b3), in 128-bit quarters.
static inline void wide_exchange_quarters(wide_lanes *a, wide_lanes *b) {
    const wide_lanes first_order = _mm512_setr_epi64(0, 1, 8, 9, 4, 5, 12, 13);
    const wide_lanes second_order = _mm512_setr_epi64(2, 3, 10, 11, 6, 7, 14, 15);
    wide_lanes first = _mm512_permutex2var_epi64(*a, first_order, *b);
    *b = _mm512_permutex2var_epi64(*a, second_order, *b);
    *a = first;
}

// The even 64-bit pairs of a and b into a, and the odd ones into b, inside each quarter.
static inline void wide_exchange_pairs(wide_lanes *a, wide_lanes *b) {
    wide_lanes first = _mm512_unpacklo_epi64(*a, *b);
    *b = _mm512_unpackhi_epi64(*a, *b);
    *a = first;
}

// a by order and b by order + step, each one VPERMT2D of a and b, whose index names the words of
// a as 0 to 15 and the words of b as 16 to 31.
static inline void wide_permute_words(wide_lanes *a, wide_lanes *b, wide_lanes order, int step) {
    wide_lanes first = _mm512_permutex2var_epi32(*a, order, *b);
    *b = _mm512_permutex2var_epi32(*a, _mm512_add_epi32(order, _mm512_set1_epi32(step)), *b);
    *a = first;
}

// a = (a0, b0, a2, b2, ..., a14, b14) and b = (a1, b1, a3, b3, ..., a15, b15), in 32-bit words.
// gcc 16.2 wrote a form of moves and blends as four instructions, and clang 23 wrote it as two
// VPERMT2D (docs/decisions.md 332).
static inline void wide_exchange_words(wide_lanes *a, wide_lanes *b) {
    wide_permute_words(
        a, b, _mm512_setr_epi32(0, 16, 2, 18, 4, 20, 6, 22, 8, 24, 10, 26, 12, 28, 14, 30), 1);
}

// The exchanges of words, pairs, quarters and halves, in that order:
// a = (a0, b0, a1, b1, ..., a7, b7) and b = (a8, b8, a9, b9, ..., a15, b15).
static inline void wide_interleave(wide_lanes *a, wide_lanes *b) {
    wide_permute_words(
        a, b, _mm512_setr_epi32(0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23), 8);
}

// The exchanges of halves, quarters, pairs and words, in that order, which undo
// wide_interleave: the even words of a and then of b into a, and the odd ones into b.
static inline void wide_deinterleave(wide_lanes *a, wide_lanes *b) {
    wide_permute_words(
        a, b, _mm512_setr_epi32(0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30), 1);
}

static inline wide_lanes wide_order_of(int l0, int l1, int l2, int l3, int l4, int l5, int l6,
                                       int l7) {
    return _mm512_setr_epi32(l0, l0, l1, l1, l2, l2, l3, l3, l4, l4, l5, l5, l6, l6, l7, l7);
}

// The layers of span 128, 64 and 32 on coefficients at, at + 32, ..., at + 224.
static void wide_forward_layers_128_to_32(int32_t *w) {
    wide_lanes r0 = wide_reduce32(wide_load(w));
    wide_lanes r1 = wide_reduce32(wide_load(w + 32));
    wide_lanes r2 = wide_reduce32(wide_load(w + 64));
    wide_lanes r3 = wide_reduce32(wide_load(w + 96));
    wide_lanes r4 = wide_reduce32(wide_load(w + 128));
    wide_lanes r5 = wide_reduce32(wide_load(w + 160));
    wide_lanes r6 = wide_reduce32(wide_load(w + 192));
    wide_lanes r7 = wide_reduce32(wide_load(w + 224));
    wide_butterfly(&r0, &r4, wide_twiddle_of(1));
    wide_butterfly(&r1, &r5, wide_twiddle_of(1));
    wide_butterfly(&r2, &r6, wide_twiddle_of(1));
    wide_butterfly(&r3, &r7, wide_twiddle_of(1));
    wide_butterfly(&r0, &r2, wide_twiddle_of(2));
    wide_butterfly(&r1, &r3, wide_twiddle_of(2));
    wide_butterfly(&r4, &r6, wide_twiddle_of(3));
    wide_butterfly(&r5, &r7, wide_twiddle_of(3));
    wide_butterfly(&r0, &r1, wide_twiddle_of(4));
    wide_butterfly(&r2, &r3, wide_twiddle_of(5));
    wide_butterfly(&r4, &r5, wide_twiddle_of(6));
    wide_butterfly(&r6, &r7, wide_twiddle_of(7));
    wide_store(w, r0);
    wide_store(w + 32, r1);
    wide_store(w + 64, r2);
    wide_store(w + 96, r3);
    wide_store(w + 128, r4);
    wide_store(w + 160, r5);
    wide_store(w + 192, r6);
    wide_store(w + 224, r7);
}

// The layers of span 16 to 1 on the 32 coefficients of block k. They and the inverse's are always
// inline, so that gcc 16.2 loads their constants once for each transform (docs/decisions.md 332).
static inline __attribute__((always_inline)) void wide_forward_layers_16_to_1(int32_t *w,
                                                                              unsigned k) {
    wide_lanes a = wide_load(w);
    wide_lanes b = wide_load(w + 16);
    wide_butterfly(&a, &b, wide_twiddle_of(8 + k));
    wide_exchange_halves(&a, &b);
    wide_butterfly(&a, &b, wide_twiddle_pairs(16 + 2 * k, wide_order_of(0, 0, 0, 0, 1, 1, 1, 1)));
    wide_exchange_quarters(&a, &b);
    wide_butterfly(&a, &b, wide_twiddle_pairs(32 + 4 * k, wide_order_of(0, 0, 1, 1, 2, 2, 3, 3)));
    wide_exchange_pairs(&a, &b);
    wide_butterfly(&a, &b, wide_twiddle_pairs(64 + 8 * k, wide_order_of(0, 1, 2, 3, 4, 5, 6, 7)));
    wide_exchange_words(&a, &b);
    wide_butterfly(&a, &b,
                   wide_twiddle_each(wide_load(&MLD_ZETAS[128 + 16 * k]),
                                     wide_load(&MLD_ZETAS_QINV[128 + 16 * k])));
    wide_interleave(&a, &b);
    wide_store(w, a);
    wide_store(w + 16, b);
}

void mld_avx512_ntt(mld_poly *p) {
    int32_t *w = p->coeffs;
    wide_forward_layers_128_to_32(w);
    wide_forward_layers_128_to_32(w + 16);
    for (unsigned k = 0; k < MLD_N / 32; k++) {
        wide_forward_layers_16_to_1(w + (size_t)32 * k, k);
    }
    avx512_wipe_registers();
}

// The layers of span 1 to 16 on the 32 coefficients of block k, after the reduction.
static inline __attribute__((always_inline)) void wide_inverse_layers_1_to_16(int32_t *w,
                                                                              unsigned k) {
    const wide_lanes reverse =
        _mm512_setr_epi32(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    wide_lanes a = wide_reduce32(wide_load(w));
    wide_lanes b = wide_reduce32(wide_load(w + 16));
    wide_deinterleave(&a, &b);
    wide_lanes zeta = _mm512_permutexvar_epi32(reverse, wide_load(&MLD_ZETAS[240 - 16 * k]));
    wide_lanes zeta_qinv =
        _mm512_permutexvar_epi32(reverse, wide_load(&MLD_ZETAS_QINV[240 - 16 * k]));
    wide_butterfly_inverse(&a, &b, wide_negated(wide_twiddle_each(zeta, zeta_qinv)));
    wide_exchange_words(&a, &b);
    wide_butterfly_inverse(
        &a, &b,
        wide_negated(wide_twiddle_pairs(120 - 8 * k, wide_order_of(7, 6, 5, 4, 3, 2, 1, 0))));
    wide_exchange_pairs(&a, &b);
    wide_butterfly_inverse(
        &a, &b,
        wide_negated(wide_twiddle_pairs(60 - 4 * k, wide_order_of(3, 3, 2, 2, 1, 1, 0, 0))));
    wide_exchange_quarters(&a, &b);
    wide_butterfly_inverse(
        &a, &b,
        wide_negated(wide_twiddle_pairs(30 - 2 * k, wide_order_of(1, 1, 1, 1, 0, 0, 0, 0))));
    wide_exchange_halves(&a, &b);
    wide_butterfly_inverse(&a, &b, wide_negated(wide_twiddle_of(15 - k)));
    wide_store(w, a);
    wide_store(w + 16, b);
}

// x 41978 2^-32 mod q, the factor that ends mld_poly_invntt_tomont.
static inline wide_lanes wide_scaled(wide_lanes x) {
    const wide_lanes factor = _mm512_set1_epi32(41978);
    const wide_lanes factor_qinv = wide_factor_hold(_mm512_set1_epi32(-8395782));
    return wide_montgomery_known(x, factor, factor_qinv, factor, factor_qinv);
}

// The layers of span 32, 64 and 128 on coefficients at, at + 32, ..., at + 224, and the
// multiply by 41978.
static void wide_inverse_layers_32_to_128(int32_t *w) {
    wide_lanes r0 = wide_load(w);
    wide_lanes r1 = wide_load(w + 32);
    wide_lanes r2 = wide_load(w + 64);
    wide_lanes r3 = wide_load(w + 96);
    wide_lanes r4 = wide_load(w + 128);
    wide_lanes r5 = wide_load(w + 160);
    wide_lanes r6 = wide_load(w + 192);
    wide_lanes r7 = wide_load(w + 224);
    wide_butterfly_inverse(&r0, &r1, wide_negated(wide_twiddle_of(7)));
    wide_butterfly_inverse(&r2, &r3, wide_negated(wide_twiddle_of(6)));
    wide_butterfly_inverse(&r4, &r5, wide_negated(wide_twiddle_of(5)));
    wide_butterfly_inverse(&r6, &r7, wide_negated(wide_twiddle_of(4)));
    wide_butterfly_inverse(&r0, &r2, wide_negated(wide_twiddle_of(3)));
    wide_butterfly_inverse(&r1, &r3, wide_negated(wide_twiddle_of(3)));
    wide_butterfly_inverse(&r4, &r6, wide_negated(wide_twiddle_of(2)));
    wide_butterfly_inverse(&r5, &r7, wide_negated(wide_twiddle_of(2)));
    wide_butterfly_inverse(&r0, &r4, wide_negated(wide_twiddle_of(1)));
    wide_butterfly_inverse(&r1, &r5, wide_negated(wide_twiddle_of(1)));
    wide_butterfly_inverse(&r2, &r6, wide_negated(wide_twiddle_of(1)));
    wide_butterfly_inverse(&r3, &r7, wide_negated(wide_twiddle_of(1)));
    wide_store(w, wide_scaled(r0));
    wide_store(w + 32, wide_scaled(r1));
    wide_store(w + 64, wide_scaled(r2));
    wide_store(w + 96, wide_scaled(r3));
    wide_store(w + 128, wide_scaled(r4));
    wide_store(w + 160, wide_scaled(r5));
    wide_store(w + 192, wide_scaled(r6));
    wide_store(w + 224, wide_scaled(r7));
}

void mld_avx512_invntt_tomont(mld_poly *p) {
    int32_t *w = p->coeffs;
    for (unsigned k = 0; k < MLD_N / 32; k++) {
        wide_inverse_layers_1_to_16(w + (size_t)32 * k, k);
    }
    wide_inverse_layers_32_to_128(w);
    wide_inverse_layers_32_to_128(w + 16);
    avx512_wipe_registers();
}

void mld_avx512_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_lanes x = wide_reduce32(wide_load(a->coeffs + i));
        wide_lanes y = wide_reduce32(wide_load(b->coeffs + i));
        wide_store(r->coeffs + i, wide_montgomery_multiply(x, y));
    }
    avx512_wipe_registers();
}

void mld_avx512_pointwise_acc(mld_poly *acc, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_lanes x = wide_reduce32(wide_load(a->coeffs + i));
        wide_lanes y = wide_reduce32(wide_load(b->coeffs + i));
        wide_lanes sum = wide_reduce32(wide_load(acc->coeffs + i));
        wide_store(acc->coeffs + i, _mm512_add_epi32(sum, wide_montgomery_multiply(x, y)));
    }
    avx512_wipe_registers();
}

// The round's lanes on sixteen lanes (docs/decisions.md 329). Each helper computes what
// mldsa_avx2_lanes.h's helper of the same name without wide_ computes, with the same steps.
static inline wide_lanes wide_freeze(wide_lanes a) {
    wide_lanes r = wide_reduce32(a);
    return _mm512_add_epi32(r,
                            _mm512_and_si512(_mm512_srai_epi32(r, 31), _mm512_set1_epi32(MLD_Q)));
}

static inline wide_lanes wide_center(wide_lanes a) {
    wide_lanes r = wide_freeze(a);
    wide_lanes above =
        _mm512_srai_epi32(_mm512_sub_epi32(_mm512_set1_epi32((MLD_Q - 1) / 2), r), 31);
    return _mm512_sub_epi32(r, _mm512_and_si512(above, _mm512_set1_epi32(MLD_Q)));
}

static inline wide_lanes wide_high_bits(wide_lanes r, wide_lanes *r0) {
    wide_lanes r1 = _mm512_srai_epi32(_mm512_add_epi32(r, _mm512_set1_epi32(127)), 7);
    r1 = _mm512_add_epi32(_mm512_add_epi32(_mm512_slli_epi32(r1, 10), r1),
                          _mm512_set1_epi32(1 << 21));
    r1 = _mm512_and_si512(_mm512_srai_epi32(r1, 22), _mm512_set1_epi32(15));
    wide_lanes low =
        _mm512_sub_epi32(r, _mm512_sub_epi32(_mm512_slli_epi32(r1, 19), _mm512_slli_epi32(r1, 9)));
    wide_lanes above =
        _mm512_srai_epi32(_mm512_sub_epi32(_mm512_set1_epi32((MLD_Q - 1) / 2), low), 31);
    *r0 = _mm512_sub_epi32(low, _mm512_and_si512(above, _mm512_set1_epi32(MLD_Q)));
    return r1;
}

static inline wide_lanes wide_at_least(wide_lanes a, int32_t bound) {
    wide_lanes magnitude = _mm512_abs_epi32(a);
    return _mm512_srli_epi32(_mm512_sub_epi32(_mm512_set1_epi32(bound - 1), magnitude), 31);
}

// The OR and the sum of the two 256-bit halves, which mldsa_avx2_lanes.h's lanes_or and
// lanes_sum then take to one word.
static inline __m256i wide_halves_or(wide_lanes v) {
    return _mm256_or_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
}

static inline __m256i wide_halves_sum(wide_lanes v) {
    return _mm256_add_epi32(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
}

void mld_avx512_center(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_store(p->coeffs + i, wide_center(wide_load(p->coeffs + i)));
    }
    avx512_wipe_registers();
}

uint32_t mld_avx512_low_check(mld_poly *w, const mld_poly *cs2) {
    wide_lanes reject = _mm512_setzero_si512();
    wide_lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_lanes r =
            wide_freeze(_mm512_sub_epi32(wide_load(w->coeffs + i), wide_load(cs2->coeffs + i)));
        wide_store(w->coeffs + i, r);
        (void)wide_high_bits(r, &r0);
        reject = _mm512_or_si512(reject, wide_at_least(r0, MLD_GAMMA2 - MLD_BETA));
    }
    uint32_t out = lanes_settled(lanes_or(wide_halves_or(reject)));
    avx512_wipe_registers();
    return out;
}

// The high bits are 0 to 15, so their exclusive OR `differ` is 0 where they agree and 1 to 15
// where they differ. VPTESTMD takes each lane of differ that is not 0 to a bit of a mask
// register, lane k to bit k, which gives the hint bits of the sixteen coefficients in the order
// mlds_hint_row writes them. 0 - differ has its sign bit set where differ is not 0, so a shift
// by 31 gives the lane's hint, 0 or 1, which the count adds.
uint32_t mld_avx512_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count) {
    wide_lanes reject = _mm512_setzero_si512();
    wide_lanes counted = _mm512_setzero_si512();
    wide_lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_lanes x = wide_load(w->coeffs + i);
        wide_lanes c = wide_load(ct0->coeffs + i);
        reject = _mm512_or_si512(reject, wide_at_least(c, MLD_GAMMA2));
        wide_lanes before = wide_high_bits(x, &r0);
        wide_lanes after = wide_high_bits(wide_freeze(_mm512_add_epi32(x, c)), &r0);
        wide_lanes differ = _mm512_xor_si512(before, after);
        unsigned bits = (unsigned)_mm512_test_epi32_mask(differ, differ);
        hints[i / 8] |= (uint8_t)bits;
        hints[i / 8 + 1] |= (uint8_t)(bits >> 8);
        counted = _mm512_add_epi32(
            counted, _mm512_srli_epi32(_mm512_sub_epi32(_mm512_setzero_si512(), differ), 31));
    }
    *count += lanes_settled(lanes_sum(wide_halves_sum(counted)));
    uint32_t out = lanes_settled(lanes_or(wide_halves_or(reject)));
    avx512_wipe_registers();
    return out;
}

// mld_use_hint_coefficient on sixteen lanes, with the hint of lane k in bit k of `marks`. The
// freeze, the high bits and r0 are the steps of mld_use_hint_coefficient. VPMOVDB takes each
// result, 0 to 15, to a byte. In 16-bit word k the bytes 2k and 2k + 1 are b0 and b1, so the
// word OR itself shifted right by 4, cut to its low byte, is b0 + 16 b1, the byte mld_poly_use_hint
// writes. VPACKUSWB takes the eight words to eight bytes.
void mld_avx512_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                         size_t hint_count) {
    uint16_t marks[MLD_N / 16] = {0};
    for (size_t k = 0; k < hint_count; k++) {
        marks[hints[k] / 16] |= (uint16_t)(1U << (hints[k] % 16));
    }
    const wide_lanes one = _mm512_set1_epi32(1);
    wide_lanes r0;
    for (unsigned g = 0; g < MLD_N / 16; g++) {
        wide_lanes r1 = wide_high_bits(wide_freeze(wide_load(w->coeffs + (size_t)16 * g)), &r0);
        __mmask16 hint = (__mmask16)marks[g];
        __mmask16 up = _mm512_mask_cmpgt_epi32_mask(hint, r0, _mm512_setzero_si512());
        __mmask16 down = (__mmask16)(hint & (__mmask16)~up);
        r1 = _mm512_mask_add_epi32(r1, up, r1, one);
        r1 = _mm512_mask_sub_epi32(r1, down, r1, one);
        r1 = _mm512_and_si512(r1, _mm512_set1_epi32(15));
        __m128i bytes = _mm512_cvtepi32_epi8(r1);
        bytes = _mm_and_si128(_mm_or_si128(bytes, _mm_srli_epi16(bytes, 4)), _mm_set1_epi16(0xff));
        _mm_storel_epi64((__m128i *)(void *)(out + (size_t)8 * g), _mm_packus_epi16(bytes, bytes));
    }
    avx512_wipe_registers();
}

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
