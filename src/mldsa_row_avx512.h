// The row sums of mldsa_avx512.h on AVX-512F for x86-64 (docs/decisions.md 349): mld_avx512_row
// and mld_avx512_product_plus. mldsa_vector.c alone includes this file, in its x86-64 arm, after
// mldsa_avx512_lanes.h, whose wide_ names it reads.
//
// Each step is mldsa_row_avx2.h's on twice the lanes: one 512-bit register holds the sums of
// coefficients 0, 2, ..., 14 of sixteen and another those of 1, 3, ..., 15, VPMULDQ gives the
// products exactly, and the one reduction writes mld_montgomery_reduce's value in the high half
// of each 64-bit lane. A sum that a call keeps in memory is in the order of its coefficients,
// and VPERMT2Q exchanges 64-bit lanes between the two registers by constant indices.
//
// No branch and no address depends on a coefficient. Each entry ends with
// avx512_wipe_registers, as mldsa_avx512_lanes.h's entries do.
#ifndef CH_MLDSA_ROW_AVX512_H
#define CH_MLDSA_ROW_AVX512_H

#include <stdint.h>

#include "mldsa_avx512.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>

#include "avx512_wipe.h"
#include "mldsa_avx512_lanes.h"

// As in mldsa_avx512_lanes.h, every function from here to the pop below carries the target
// attribute that turns AVX-512F on, and no function outside it does.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx512f"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx512f")
#endif

// The sums of sixteen coefficients: even holds the even ones and odd the odd ones.
typedef struct {
    wide_lanes even;
    wide_lanes odd;
} wide_row_sums;

static inline wide_row_sums wide_row_sums_zero(void) {
    wide_row_sums s = {_mm512_setzero_si512(), _mm512_setzero_si512()};
    return s;
}

// The sums of coefficients 0 to 7 at from and 8 to 15 at from + 8, split by VPERMT2Q into the
// even and the odd ones.
static inline wide_row_sums wide_row_sums_load(const int64_t *from) {
    wide_lanes first = _mm512_loadu_si512((const void *)from);
    wide_lanes second = _mm512_loadu_si512((const void *)(from + 8));
    const wide_lanes evens = _mm512_set_epi64(14, 12, 10, 8, 6, 4, 2, 0);
    const wide_lanes odds = _mm512_set_epi64(15, 13, 11, 9, 7, 5, 3, 1);
    wide_row_sums s = {_mm512_permutex2var_epi64(first, evens, second),
                       _mm512_permutex2var_epi64(first, odds, second)};
    return s;
}

// wide_row_sums_load's exchange in the other order.
static inline void wide_row_sums_store(int64_t *to, wide_row_sums s) {
    const wide_lanes low = _mm512_set_epi64(11, 3, 10, 2, 9, 1, 8, 0);
    const wide_lanes high = _mm512_set_epi64(15, 7, 14, 6, 13, 5, 12, 4);
    _mm512_storeu_si512((void *)to, _mm512_permutex2var_epi64(s.even, low, s.odd));
    _mm512_storeu_si512((void *)(to + 8), _mm512_permutex2var_epi64(s.even, high, s.odd));
}

// s plus a * b in each of the sixteen sums.
static inline wide_row_sums wide_row_sums_add(wide_row_sums s, wide_lanes a, wide_lanes b) {
    s.even = _mm512_add_epi64(s.even, _mm512_mul_epi32(a, b));
    s.odd = _mm512_add_epi64(s.odd, _mm512_mul_epi32(wide_odd_lanes(a), wide_odd_lanes(b)));
    return s;
}

// mld_row_reduce of each of the sixteen sums.
static inline wide_lanes wide_row_sums_reduce(wide_row_sums s) {
    const wide_lanes q = _mm512_set1_epi32(MLD_Q);
    const wide_lanes qinv = _mm512_set1_epi32((int32_t)MLD_QINV);
    wide_lanes tq_even = _mm512_mul_epi32(_mm512_mul_epi32(s.even, qinv), q);
    wide_lanes tq_odd = _mm512_mul_epi32(_mm512_mul_epi32(s.odd, qinv), q);
    wide_lanes even = _mm512_sub_epi32(s.even, tq_even);
    wide_lanes odd = _mm512_sub_epi32(s.odd, tq_odd);
    return _mm512_mask_blend_epi32(0xAAAA, wide_odd_lanes(even), odd);
}

void mld_avx512_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags) {
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_row_sums s = (flags & MLD_ROW_FIRST) != 0 ? wide_row_sums_zero()
                                                       : wide_row_sums_load(sum->coeffs + i);
        for (unsigned k = 0; k < count; k++) {
            s = wide_row_sums_add(s, wide_load(a[k].coeffs + i), wide_load(b[k].coeffs + i));
        }
        if ((flags & MLD_ROW_LAST) != 0) {
            wide_store(r->coeffs + i, wide_row_sums_reduce(s));
        } else {
            wide_row_sums_store(sum->coeffs + i, s);
        }
    }
    avx512_wipe_registers();
}

// The addend starts each sum: VPSRAQ sign-extends the even lanes after VPSLLQ moves them up,
// and the odd lanes in place.
void mld_avx512_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend) {
    for (unsigned i = 0; i < MLD_N; i += 16) {
        wide_lanes x = wide_reduce32(wide_load(a->coeffs + i));
        wide_lanes z = wide_load(addend->coeffs + i);
        wide_row_sums s = {_mm512_srai_epi64(_mm512_slli_epi64(z, 32), 32),
                           _mm512_srai_epi64(z, 32)};
        s = wide_row_sums_add(s, x, wide_load(b->coeffs + i));
        wide_store(r->coeffs + i, wide_row_sums_reduce(s));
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
