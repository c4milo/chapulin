// The row sums of mldsa_vector.h on AVX2 for x86-64 (docs/decisions.md 349): mld_vector_row
// and mld_vector_product_plus. mldsa_vector.c alone includes this file, in its AVX2 arm, after
// the pragma that turns AVX2 on and after mldsa_avx2_lanes.h, whose names it reads.
//
// A sum of products of a row is 64 bits wide, four to a register: one register holds the sums
// of coefficients 0, 2, 4 and 6 of eight, and another those of 1, 3, 5 and 7. VPMULDQ
// multiplies the low 32 bits of each 64-bit lane as signed values, so one VPMULDQ gives the
// even coefficients' products and one of odd_lanes the odd ones', each exact, and VPADDQ sums
// them exactly. The one reduction is montgomery_known's on the sums in place of the products:
// the low 32 bits of a VPMULDQ by q^-1 are t, a VPMULDQ of t by q gives t q, the sum and t q
// agree in their low 32 bits, and so VPSUBD writes mld_montgomery_reduce's value in the high
// half of each 64-bit lane (Spec.MlDsaLanes.reduce_lane_eq).
//
// A sum that a call keeps in memory is in the order of its coefficients, as mld_poly_row
// keeps it, so the load and the store exchange 64-bit lanes between the two registers.
//
// The signer calls these where mld_vector_runs holds for a secret, so under
// CH_CPU_CONSTANT_TIME_MULTIPLY. No branch and no address depends on a coefficient: count and
// flags are public. Each entry ends with VZEROALL, because the lanes hold y, s1 and c.
#ifndef CH_MLDSA_ROW_AVX2_H
#define CH_MLDSA_ROW_AVX2_H

#include <stdint.h>

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>

#include "mldsa_avx2_lanes.h"

// The sums of eight coefficients: even holds coefficients 0, 2, 4 and 6, and odd 1, 3, 5 and 7.
typedef struct {
    lanes even;
    lanes odd;
} row_sums;

static inline row_sums row_sums_zero(void) {
    row_sums s = {_mm256_setzero_si256(), _mm256_setzero_si256()};
    return s;
}

// The sums of coefficients 0 to 3 at from and 4 to 7 at from + 4: the 128-bit exchange gives
// (0, 1, 4, 5) and (2, 3, 6, 7), and the 64-bit unpacks give the even and the odd sums.
static inline row_sums row_sums_load(const int64_t *from) {
    lanes first = _mm256_loadu_si256((const __m256i *)(const void *)from);
    lanes second = _mm256_loadu_si256((const __m256i *)(const void *)(from + 4));
    lanes low = _mm256_permute2x128_si256(first, second, 0x20);
    lanes high = _mm256_permute2x128_si256(first, second, 0x31);
    row_sums s = {_mm256_unpacklo_epi64(low, high), _mm256_unpackhi_epi64(low, high)};
    return s;
}

// row_sums_load's exchanges in the other order.
static inline void row_sums_store(int64_t *to, row_sums s) {
    lanes low = _mm256_unpacklo_epi64(s.even, s.odd);
    lanes high = _mm256_unpackhi_epi64(s.even, s.odd);
    _mm256_storeu_si256((__m256i *)(void *)to, _mm256_permute2x128_si256(low, high, 0x20));
    _mm256_storeu_si256((__m256i *)(void *)(to + 4), _mm256_permute2x128_si256(low, high, 0x31));
}

// s plus a * b in each of the eight sums.
static inline row_sums row_sums_add(row_sums s, lanes a, lanes b) {
    s.even = _mm256_add_epi64(s.even, _mm256_mul_epi32(a, b));
    s.odd = _mm256_add_epi64(s.odd, _mm256_mul_epi32(odd_lanes(a), odd_lanes(b)));
    return s;
}

// mld_row_reduce of each of the eight sums.
static inline lanes row_sums_reduce(row_sums s) {
    const lanes q = _mm256_set1_epi32(MLD_Q);
    const lanes qinv = _mm256_set1_epi32((int32_t)MLD_QINV);
    lanes tq_even = _mm256_mul_epi32(_mm256_mul_epi32(s.even, qinv), q);
    lanes tq_odd = _mm256_mul_epi32(_mm256_mul_epi32(s.odd, qinv), q);
    lanes even = _mm256_sub_epi32(s.even, tq_even);
    lanes odd = _mm256_sub_epi32(s.odd, tq_odd);
    return _mm256_blend_epi32(odd_lanes(even), odd, 0xAA);
}

// Each group of eight coefficients reads every operand before it writes r, so r may be an
// operand.
void mld_vector_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags) {
    for (unsigned i = 0; i < MLD_N; i += 8) {
        row_sums s =
            (flags & MLD_ROW_FIRST) != 0 ? row_sums_zero() : row_sums_load(sum->coeffs + i);
        for (unsigned k = 0; k < count; k++) {
            s = row_sums_add(s, load(a[k].coeffs + i), load(b[k].coeffs + i));
        }
        if ((flags & MLD_ROW_LAST) != 0) {
            store(r->coeffs + i, row_sums_reduce(s));
        } else {
            row_sums_store(sum->coeffs + i, s);
        }
    }
    _mm256_zeroall();
}

// The addend starts each sum, sign-extended to 64 bits: a blend of each lane beside the copy of
// its sign that VPSRAD writes, which even_lanes moves up for the even lanes.
void mld_vector_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend) {
    for (unsigned i = 0; i < MLD_N; i += 8) {
        lanes x = reduce32(load(a->coeffs + i));
        lanes z = load(addend->coeffs + i);
        lanes signs = _mm256_srai_epi32(z, 31);
        row_sums s = {_mm256_blend_epi32(z, even_lanes(signs), 0xAA),
                      _mm256_blend_epi32(odd_lanes(z), signs, 0xAA)};
        store(r->coeffs + i, row_sums_reduce(row_sums_add(s, x, load(b->coeffs + i))));
    }
    _mm256_zeroall();
}

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
