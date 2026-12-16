// mld_vector_eta_entries's lanes for x86-64 (docs/decisions.md 317):
// mldsa_vector.c's NEON entries, step for step, on SSE2, which every
// x86-64 CPU has. mldsa_vector.c alone includes this file, in an x86-64
// host object, after the pragma that turns AVX2 off again, so the
// instructions are SSE2's and a session without CH_CPU_AVX2 runs them. A
// session with the bit runs mldsa_eta_avx2.h's entries, the same steps on
// 256-bit lanes (docs/decisions.md 336). The lanes compare, add, subtract,
// shift and mask, and multiply nothing.
#ifndef CH_MLDSA_ETA_SSE2_H
#define CH_MLDSA_ETA_SSE2_H

#include <stddef.h>
#include <stdint.h>

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <emmintrin.h>

// Eight bytes, 16 half-bytes, a step, in 8-bit lanes and then in 16-bit
// lanes, as the NEON entries compute them. PUNPCKLBW puts each byte's low
// half-byte before its high one. A half-byte z under 15 gets the code
// 5 - (z mod 5), and lane k of `rejected` is all ones for a z of 15. Four
// shifted sums give each lane the count of 15s up to its own, so the count
// before it, the entry's move, is that count less its own. `carry` holds
// the count of the steps before. No branch and no address depends on a
// byte of the stream.
static inline uint32_t eta_entries_sse2(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    const __m128i zero = _mm_setzero_si128();
    const __m128i fifteen = _mm_set1_epi8(15);
    const __m128i five = _mm_set1_epi8(5);
    uint32_t carry = 0;
    for (size_t at = 0; at < bytes; at += 8) {
        __m128i in = _mm_loadl_epi64((const __m128i *)(const void *)(stream + at));
        __m128i z = _mm_unpacklo_epi8(_mm_and_si128(in, fifteen),
                                      _mm_and_si128(_mm_srli_epi16(in, 4), fifteen));
        __m128i rejected = _mm_cmpeq_epi8(z, fifteen);
        __m128i code = _mm_sub_epi8(five, z);
        code = _mm_add_epi8(code, _mm_and_si128(_mm_cmpgt_epi8(z, _mm_set1_epi8(4)), five));
        code = _mm_add_epi8(code, _mm_and_si128(_mm_cmpgt_epi8(z, _mm_set1_epi8(9)), five));
        code = _mm_andnot_si128(rejected, code);
        __m128i one = _mm_and_si128(rejected, _mm_set1_epi8(1));
        __m128i count = _mm_add_epi8(one, _mm_slli_si128(one, 1));
        count = _mm_add_epi8(count, _mm_slli_si128(count, 2));
        count = _mm_add_epi8(count, _mm_slli_si128(count, 4));
        count = _mm_add_epi8(count, _mm_slli_si128(count, 8));
        __m128i before = _mm_sub_epi8(count, one);
        __m128i kept = _mm_xor_si128(rejected, _mm_set1_epi8(-1));
        __m128i carried = _mm_set1_epi16((short)carry);
        __m128i move_low = _mm_add_epi16(_mm_unpacklo_epi8(before, zero), carried);
        __m128i move_high = _mm_add_epi16(_mm_unpackhi_epi8(before, zero), carried);
        __m128i low = _mm_or_si128(_mm_unpacklo_epi8(code, zero), _mm_slli_epi16(move_low, 3));
        __m128i high = _mm_or_si128(_mm_unpackhi_epi8(code, zero), _mm_slli_epi16(move_high, 3));
        _mm_storeu_si128((__m128i *)(void *)(entries + 2 * at),
                         _mm_and_si128(low, _mm_unpacklo_epi8(kept, kept)));
        _mm_storeu_si128((__m128i *)(void *)(entries + 2 * at + 8),
                         _mm_and_si128(high, _mm_unpackhi_epi8(kept, kept)));
        carry += (uint32_t)_mm_extract_epi16(count, 7) >> 8;
    }
    return carry;
}

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
