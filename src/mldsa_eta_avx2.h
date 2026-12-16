// mld_vector_eta_coefficients's lanes for x86-64 (docs/decisions.md 319): the ten passes of
// mldsa_sign_pack.c's eta_compact, its conversion to 8-bit entries and its read-out of the 256
// coefficients, on AVX2. Before them, the lanes of mld_vector_eta_entries_avx2, which write the
// entries from the half-bytes of the stream (docs/decisions.md 336), and that entry itself.
// mldsa_vector.c alone includes this file, in an x86-64 host object, after the pragma that turns
// AVX2 on, so every function here carries the target attribute.
//
// The array is mldsa_sign_pack.c's padded form (mldsa_vector.h): MLD_VECTOR_ETA_ROOM 16-bit
// entries, of which the first MLD_VECTOR_ETA_HALVES come from the half-bytes of the stream and
// the rest are 0. An entry holds the code of a kept half-byte in bits 0 to 2 and its move from
// bit 3 up. Each pass writes the entry mldsa_sign_pack.c's pass writes at each position, so
// the 256 coefficients are the loops' for every array of that form.
//
// The lanes AND, compare, OR, shift and pack, and multiply nothing. Each mask is a compare of
// a lane with a constant, and each choice is an AND with a mask, as in the C. So no branch and
// no address depends on an entry, and every loop bound is a constant or a public byte count.
#ifndef CH_MLDSA_ETA_AVX2_H
#define CH_MLDSA_ETA_AVX2_H

#include <stdint.h>

#include "mldsa_poly.h"
#include "mldsa_sign_pack.h"
#include "mldsa_vector.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>

// mld_vector_eta_entries_avx2's lanes: mldsa_eta_sse2.h's entries on 16 bytes, 32 half-bytes, a
// step (docs/decisions.md 336). VPERMQ puts bytes 0 to 7 in the low 128-bit half and bytes 8 to
// 15 in the high half, and VPUNPCKLBW puts each byte's low half-byte before its high one, so
// half-byte k of the step sits in byte k. A half-byte z gets the code 5 - (z mod 5) as in the
// SSE2 lanes, which gives 0 for a z of 15. Four shifted sums give each byte the count of 15s up
// to its own in its half, and the sum of the low half, from byte 15, goes to every byte of the
// high half. A count before a byte is at most 31, so the code and that count shifted by 3 fit
// one byte. The step widens those bytes to 16-bit entries, adds the count of the steps before,
// shifted by 3, and keeps 0 where z is 15. No branch and no address depends on a byte of the
// stream.
static inline uint32_t eta_entries_lanes(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    const __m256i zero = _mm256_setzero_si256();
    const __m256i fifteen = _mm256_set1_epi8(15);
    const __m256i five = _mm256_set1_epi8(5);
    const __m256i last = _mm256_set1_epi8(15);
    uint32_t carry = 0;
    for (size_t at = 0; at < bytes; at += 16) {
        __m128i in = _mm_loadu_si128((const __m128i *)(const void *)(stream + at));
        __m256i x = _mm256_permute4x64_epi64(_mm256_castsi128_si256(in), 0x50);
        __m256i z = _mm256_unpacklo_epi8(_mm256_and_si256(x, fifteen),
                                         _mm256_and_si256(_mm256_srli_epi16(x, 4), fifteen));
        __m256i rejected = _mm256_cmpeq_epi8(z, fifteen);
        __m256i code = _mm256_sub_epi8(five, z);
        code = _mm256_add_epi8(code,
                               _mm256_and_si256(_mm256_cmpgt_epi8(z, _mm256_set1_epi8(4)), five));
        code = _mm256_add_epi8(code,
                               _mm256_and_si256(_mm256_cmpgt_epi8(z, _mm256_set1_epi8(9)), five));
        __m256i one = _mm256_and_si256(rejected, _mm256_set1_epi8(1));
        __m256i count = _mm256_add_epi8(one, _mm256_slli_si256(one, 1));
        count = _mm256_add_epi8(count, _mm256_slli_si256(count, 2));
        count = _mm256_add_epi8(count, _mm256_slli_si256(count, 4));
        count = _mm256_add_epi8(count, _mm256_slli_si256(count, 8));
        __m256i half = _mm256_shuffle_epi8(count, last);
        count = _mm256_add_epi8(count, _mm256_permute2x128_si256(half, half, 0x08));
        __m256i before = _mm256_sub_epi8(count, one);
        __m256i entry =
            _mm256_andnot_si256(rejected, _mm256_or_si256(code, _mm256_slli_epi16(before, 3)));
        entry = _mm256_permute4x64_epi64(entry, 0xd8);
        const __m256i carried = _mm256_set1_epi16((short)(carry << 3));
        __m256i low = _mm256_unpacklo_epi8(entry, zero);
        __m256i high = _mm256_unpackhi_epi8(entry, zero);
        low = _mm256_andnot_si256(_mm256_cmpeq_epi16(low, zero), _mm256_add_epi16(low, carried));
        high = _mm256_andnot_si256(_mm256_cmpeq_epi16(high, zero), _mm256_add_epi16(high, carried));
        _mm256_storeu_si256((__m256i *)(void *)(entries + 2 * at), low);
        _mm256_storeu_si256((__m256i *)(void *)(entries + 2 * at + 16), high);
        carry += (uint32_t)_mm256_extract_epi8(count, 31);
    }
    return carry;
}

// The lanes hold half-bytes of the stream and their counts, so VZEROALL ends the call, as it
// ends each entry of mldsa_vector.c.
uint32_t mld_vector_eta_entries_avx2(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    uint32_t rejected = eta_entries_lanes(entries, stream, bytes);
    _mm256_zeroall();
    return rejected;
}

// The entry at each of 16 positions after a pass on 16-bit entries: the entry `above`, 2^bit
// positions up, where its move holds the bit, and the entry `here` where its move does not
// hold it. A kept entry and the entry that moves onto it never meet (docs/decisions.md 176),
// so the OR of the two masked entries is the one that remains, as eta_choose computes it.
static inline __m256i eta_choose_wide(__m256i here, __m256i above, __m256i bit) {
    __m256i moves = _mm256_cmpeq_epi16(_mm256_and_si256(above, bit), bit);
    __m256i leaves = _mm256_cmpeq_epi16(_mm256_and_si256(here, bit), bit);
    return _mm256_or_si256(_mm256_and_si256(above, moves), _mm256_andnot_si256(leaves, here));
}

// The same choice on 32 8-bit entries, as eta_choose_narrow computes it.
static inline __m256i eta_choose_narrow_lanes(__m256i here, __m256i above, __m256i bit) {
    __m256i moves = _mm256_cmpeq_epi8(_mm256_and_si256(above, bit), bit);
    __m256i leaves = _mm256_cmpeq_epi8(_mm256_and_si256(here, bit), bit);
    return _mm256_or_si256(_mm256_and_si256(above, moves), _mm256_andnot_si256(leaves, here));
}

// The pass on 16-bit entries for move bit `bit`, over positions 0 to MLD_VECTOR_ETA_SPAN - 1,
// 16 a step. Each step reads its 16 entries and the 16 entries `step` positions up before it
// writes, and the steps go up, so each read sees the entry before this pass, as in the C's
// loop. The highest read is position MLD_VECTOR_ETA_SPAN - 16 + 16 + 15, the last of the
// array. Positions MLD_VECTOR_ETA_HALVES and up hold 0, and a pass writes 0
// there, so a read from them gives the 0 that the C's second loop uses.
_Static_assert(MLD_VECTOR_ETA_SPAN % 16 == 0 && MLD_VECTOR_ETA_SPAN + 16 <= MLD_VECTOR_ETA_ROOM,
               "every read of a pass on 16-bit entries stays in the array");
static inline void eta_pass_wide_lanes(uint16_t *entries, unsigned bit) {
    const __m256i mask = _mm256_set1_epi16((short)(1U << (MLD_VECTOR_ETA_MOVE_AT + bit)));
    const size_t step = (size_t)1 << bit;
    for (size_t p = 0; p < MLD_VECTOR_ETA_SPAN; p += 16) {
        __m256i here = _mm256_loadu_si256((const __m256i *)(const void *)(entries + p));
        __m256i above = _mm256_loadu_si256((const __m256i *)(const void *)(entries + p + step));
        _mm256_storeu_si256((__m256i *)(void *)(entries + p), eta_choose_wide(here, above, mask));
    }
}

// The pass on 8-bit entries for move bit `bit`, from 5 to 9, over positions from to to - 1,
// 32 a step. The bit sits at bit - 2 of an 8-bit entry (eta_narrow). Bytes
// MLD_VECTOR_ETA_SPAN to ETA_NARROW_ZERO_END - 1 hold 0, so a read past the span gives the 0
// that the C's second loop uses.
static inline void eta_pass_narrow_lanes(uint8_t *narrow, unsigned bit, size_t from, size_t to) {
    const __m256i mask =
        _mm256_set1_epi8((char)(1U << (MLD_VECTOR_ETA_MOVE_AT + bit - MLD_VECTOR_ETA_WIDE_PASSES)));
    const size_t step = (size_t)1 << bit;
    for (size_t p = from; p < to; p += 32) {
        __m256i here = _mm256_loadu_si256((const __m256i *)(const void *)(narrow + p));
        __m256i above = _mm256_loadu_si256((const __m256i *)(const void *)(narrow + p + step));
        _mm256_storeu_si256((__m256i *)(void *)(narrow + p),
                            eta_choose_narrow_lanes(here, above, mask));
    }
}

// The 8-bit entries from position 0 to ETA_NARROW_END - 1, the span rounded up to 32, in the
// bytes of the 16-bit entries, as eta_entries_narrow writes them: the code, and the bits of
// the move from 5 up in bits 3 to 7. A step reads 32 16-bit entries, bytes 2at to 2at + 63,
// before it writes bytes at to at + 31, and every byte below 2at was read by a step before.
// PACKUSWB packs each 128-bit half apart, so VPERMQ puts the four quarters in order. Each
// 16-bit value is under 256, so the pack keeps it.
#define ETA_NARROW_END 992U
// The pass for bit 7, the longest step that runs over the whole span, reads up to byte
// ETA_NARROW_END - 32 + 128 + 31, and the passes for bits 8 and 9 read below it.
#define ETA_NARROW_ZERO_END (ETA_NARROW_END + 128U)
_Static_assert(ETA_NARROW_END % 32 == 0 && ETA_NARROW_END >= MLD_VECTOR_ETA_SPAN &&
                   ETA_NARROW_END <= MLD_VECTOR_ETA_ROOM,
               "the conversion reads the 16-bit entries inside the array");
_Static_assert(ETA_NARROW_ZERO_END <= 2 * MLD_VECTOR_ETA_ROOM,
               "the bytes past the span lie in the 16-bit entries");
static inline uint8_t *eta_entries_narrow_lanes(uint16_t *entries) {
    uint8_t *narrow = (uint8_t *)entries;
    const __m256i code = _mm256_set1_epi16(7);
    const __m256i move = _mm256_set1_epi16(0xf8);
    for (size_t at = 0; at < ETA_NARROW_END; at += 32) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(const void *)(entries + at));
        __m256i b = _mm256_loadu_si256((const __m256i *)(const void *)(entries + at + 16));
        a = _mm256_or_si256(
            _mm256_and_si256(a, code),
            _mm256_and_si256(_mm256_srli_epi16(a, MLD_VECTOR_ETA_WIDE_PASSES), move));
        b = _mm256_or_si256(
            _mm256_and_si256(b, code),
            _mm256_and_si256(_mm256_srli_epi16(b, MLD_VECTOR_ETA_WIDE_PASSES), move));
        __m256i packed = _mm256_permute4x64_epi64(_mm256_packus_epi16(a, b), 0xd8);
        _mm256_storeu_si256((__m256i *)(void *)(narrow + at), packed);
    }
    for (size_t at = MLD_VECTOR_ETA_SPAN; at < ETA_NARROW_ZERO_END; at += 16) {
        _mm_storeu_si128((__m128i *)(void *)(narrow + at), _mm_setzero_si128());
    }
    return narrow;
}

// The coefficient of each of the first 256 8-bit entries, eight a step: the code minus 3, and
// -2 for an empty position, whose code is 0, as mlds_eta_from_stream computes it.
static inline void eta_readout_lanes(mld_poly *p, const uint8_t *narrow) {
    const __m256i code = _mm256_set1_epi32(7);
    const __m256i three = _mm256_set1_epi32(MLDS_ETA + 1);
    for (size_t n = 0; n < MLD_N; n += 8) {
        __m256i c = _mm256_and_si256(
            _mm256_cvtepu8_epi32(_mm_loadl_epi64((const __m128i *)(const void *)(narrow + n))),
            code);
        __m256i empty = _mm256_cmpeq_epi32(c, _mm256_setzero_si256());
        __m256i value = _mm256_sub_epi32(_mm256_sub_epi32(c, three), empty);
        _mm256_storeu_si256((__m256i *)(void *)(p->coeffs + n), value);
    }
}

// mldsa_sign_pack.c's eta_compact and read-out, step for step: the five passes on 16-bit
// entries, the conversion to 8-bit entries, the passes on 8-bit entries over the ranges
// eta_passes_narrow names, and the 256 coefficients.
static inline void eta_coefficients_lanes(mld_poly *p, uint16_t *entries) {
    eta_pass_wide_lanes(entries, 0);
    eta_pass_wide_lanes(entries, 1);
    eta_pass_wide_lanes(entries, 2);
    eta_pass_wide_lanes(entries, 3);
    eta_pass_wide_lanes(entries, 4);
    uint8_t *narrow = eta_entries_narrow_lanes(entries);
    eta_pass_narrow_lanes(narrow, 5, 0, ETA_NARROW_END);
    eta_pass_narrow_lanes(narrow, 6, 0, ETA_NARROW_END);
    eta_pass_narrow_lanes(narrow, 7, 0, ETA_NARROW_END);
    eta_pass_narrow_lanes(narrow, 8, 0, MLD_N);
    eta_pass_narrow_lanes(narrow, 8, (size_t)2 * MLD_N, (size_t)3 * MLD_N);
    eta_pass_narrow_lanes(narrow, 9, 0, MLD_N);
    eta_readout_lanes(p, narrow);
}

#endif // CH_CPU_RUNTIME && __x86_64__

#endif
