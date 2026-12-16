// Contract in mldsa_avx2.h. On any other target this file holds nothing:
// <stdint.h> is here so that it is a translation unit still.
#include <stdint.h>

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
#include "mldsa_avx2.h"

#include <immintrin.h>

#include "keccak_avx2.h"
#include "mldsa_rejection_table.h"

_Static_assert(3 * MLD_SAMPLE_BLOCK_GROUPS == SHAKE128_RATE, "a SHAKE128 block holds whole groups");

// Every function from here to the pop below carries the target attribute
// that turns AVX2 on, as in keccak_avx2.c. The callers run them only for a
// session whose ch_cfg.cpu holds CH_CPU_AVX2.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx2"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx2")
#endif

// The eight candidates of the eight groups at buf, candidate g in 32-bit
// lane g, in the order mld_sample_groups reads them. The two loads read the
// 24 bytes of the groups and no other: bytes 0 to 15, and bytes 8 to 23,
// whose bytes 4 to 15 hold groups 4 to 7. In each 128-bit half, VPSHUFB
// writes bytes 3g, 3g + 1 and 3g + 2 of group g into the low three bytes of
// lane g, the first byte low, and zero into its high byte. The AND clears
// bit 23, so each lane holds b0 | b1 << 8 | (b2 & 0x7f) << 16, the value
// CoeffFromThreeBytes reads.
static inline __m256i mld_candidates(const uint8_t *buf) {
    const __m256i order = _mm256_setr_epi8(0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1, 4,
                                           5, 6, -1, 7, 8, 9, -1, 10, 11, 12, -1, 13, 14, 15, -1);
    __m128i first = _mm_loadu_si128((const __m128i *)(const void *)buf);
    __m128i second = _mm_loadu_si128((const __m128i *)(const void *)(buf + 8));
    __m256i bytes = _mm256_shuffle_epi8(
        _mm256_inserti128_si256(_mm256_castsi128_si256(first), second, 1), order);
    return _mm256_and_si256(bytes, _mm256_set1_epi32(0x7fffff));
}

// mld_sample_groups on AVX2: it keeps the candidates mld_sample_groups
// keeps, in its order, and returns the same count (docs/decisions.md 314).
// Eight groups a step, while eight coefficients more fit in p: VPCMPGTD
// marks each candidate below q, and VMOVMSKPS takes one bit of each mark.
// Where all eight are kept, the step stores them as they are. Otherwise
// VPERMD moves the kept candidates to the low lanes in their order, after
// the lane order of mldsa_rejection_table.h. mld_sample_groups reads the
// groups that are left, one at a time. A step stores eight lanes, so where
// fewer than 256 are kept, the coefficients from the count on are not the
// ones p held before the call. Every branch and every table index here
// reads candidates of the public seed rho, and nothing here holds a secret.
unsigned mld_sample_groups_avx2(mld_poly *p, unsigned j, const uint8_t *buf, size_t groups) {
    const __m256i q = _mm256_set1_epi32(MLD_Q);
    size_t group = 0;
    for (; group + 8 <= groups && j <= MLD_N - 8; group += 8) {
        __m256i candidates = mld_candidates(buf + 3 * group);
        __m256i below = _mm256_cmpgt_epi32(q, candidates);
        unsigned kept = (unsigned)_mm256_movemask_ps(_mm256_castsi256_ps(below));
        if (kept == 0xffU) {
            _mm256_storeu_si256((__m256i *)(void *)&p->coeffs[j], candidates);
            j += 8;
            continue;
        }
        __m256i order = _mm256_cvtepu8_epi32(
            _mm_loadl_epi64((const __m128i *)(const void *)MLD_REJECTION_ORDER[kept]));
        _mm256_storeu_si256((__m256i *)(void *)&p->coeffs[j],
                            _mm256_permutevar8x32_epi32(candidates, order));
        j += MLD_REJECTION_COUNT[kept];
    }
    return mld_sample_groups(p, j, buf + 3 * group, groups - group);
}

// The block state k holds, run through mld_sample_groups_avx2 into e[k],
// for each of the first count states whose entry does not yet hold 256
// coefficients. Returns how many of the count entries then hold 256.
static unsigned mld_sample_block(mld_poly *e, unsigned have[MLD_AVX2_X4_ENTRIES],
                                 const keccak_x4 *state, unsigned count) {
    uint8_t block[SHAKE128_RATE];
    unsigned sampled = 0;
    for (unsigned k = 0; k < count; k++) {
        if (have[k] < MLD_N) {
            keccak_avx2_block(block, state, k);
            have[k] = mld_sample_groups_avx2(&e[k], have[k], block, MLD_SAMPLE_BLOCK_GROUPS);
        }
        sampled += have[k] == MLD_N;
    }
    return sampled;
}

// mld_sample_block for the eight states of the eight-way Keccak.
static unsigned mld_sample_block_x8(mld_poly e[MLD_AVX2_ENTRIES],
                                    unsigned have[MLD_AVX2_X8_ENTRIES], const keccak_x8 *state,
                                    unsigned count) {
    uint8_t block[SHAKE128_RATE];
    unsigned sampled = 0;
    for (unsigned k = 0; k < count; k++) {
        if (have[k] < MLD_N) {
            keccak_avx512_block_x8(block, state, k);
            have[k] = mld_sample_groups_avx2(&e[k], have[k], block, MLD_SAMPLE_BLOCK_GROUPS);
        }
        sampled += have[k] == MLD_N;
    }
    return sampled;
}

// State k runs the stream of entry first + k, and a state past count runs
// the last entry's stream again, which nothing reads. Each block of each
// stream goes through mld_sample_groups_avx2, as each block of
// mld_sample_ntt's stream goes through mld_sample_groups, until every entry
// holds 256 coefficients or its stream has given MLD_SAMPLE_BLOCKS blocks.
// So each entry is the one mld_sample_ntt samples. The streams are public,
// so the loop's branches read nothing secret, and nothing here is wiped.
// This is the four-way form, for count from 1 to 4, and e holds count
// entries.
static int mld_sample_x4(mld_poly *e, const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                         unsigned count, uint32_t cpu) {
    keccak_x4 state;
    uint8_t x0[MLD_AVX2_X4_ENTRIES];
    uint8_t x1[MLD_AVX2_X4_ENTRIES];
    unsigned have[MLD_AVX2_X4_ENTRIES] = {0};
    for (unsigned k = 0; k < MLD_AVX2_X4_ENTRIES; k++) {
        x0[k] = (uint8_t)(first + (k < count ? k : count - 1));
        x1[k] = (uint8_t)i;
    }
    keccak_avx2_shake128_start(&state, rho, x0, x1, cpu);
    unsigned sampled = mld_sample_block(e, have, &state, count);
    for (unsigned n = 1; n < MLD_SAMPLE_BLOCKS && sampled < count; n++) {
        keccak_avx2_permute_cpu(&state, cpu);
        sampled = mld_sample_block(e, have, &state, count);
    }
    return sampled == count;
}

// mld_sample_x4 on the eight-way Keccak, for count from 1 to 7. The eighth
// state runs the last entry's stream again, which nothing reads.
static int mld_sample_x8(mld_poly e[MLD_AVX2_ENTRIES], const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                         unsigned first, unsigned count) {
    keccak_x8 state;
    uint8_t x0[MLD_AVX2_X8_ENTRIES];
    uint8_t x1[MLD_AVX2_X8_ENTRIES];
    unsigned have[MLD_AVX2_X8_ENTRIES] = {0};
    for (unsigned k = 0; k < MLD_AVX2_X8_ENTRIES; k++) {
        x0[k] = (uint8_t)(first + (k < count ? k : count - 1));
        x1[k] = (uint8_t)i;
    }
    keccak_avx512_shake128_start_x8(&state, rho, x0, x1);
    unsigned sampled = mld_sample_block_x8(e, have, &state, count);
    for (unsigned n = 1; n < MLD_SAMPLE_BLOCKS && sampled < count; n++) {
        keccak_avx512_permute_x8(&state);
        sampled = mld_sample_block_x8(e, have, &state, count);
    }
    return sampled == count;
}

// The eight-way Keccak where cpu holds CH_CPU_AVX512, and otherwise the
// four-way Keccak on groups of four entries and then the rest.
int mld_sample_ntt_avx2(mld_poly e[MLD_AVX2_ENTRIES], const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                        unsigned first, unsigned count, uint32_t cpu) {
    if (keccak_avx2_runs_avx512(cpu)) {
        return mld_sample_x8(e, rho, i, first, count);
    }
    int sampled = 1;
    for (unsigned at = 0; at < count; at += MLD_AVX2_X4_ENTRIES) {
        unsigned group = count - at < MLD_AVX2_X4_ENTRIES ? count - at : MLD_AVX2_X4_ENTRIES;
        sampled &= mld_sample_x4(&e[at], rho, i, first + at, group, cpu);
    }
    return sampled;
}

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

void mlds_shake256_avx2(uint8_t *const out[MLDS_AVX2_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_AVX2_STREAMS], size_t n, unsigned count,
                        uint32_t cpu) {
    if (keccak_avx2_runs_avx512(cpu)) {
        keccak_avx512_shake256_x8(out, blocks, in, n);
        return;
    }
    for (unsigned first = 0; first < count; first += MLD_AVX2_X4_ENTRIES) {
        keccak_avx2_shake256(out + first, blocks, in + first, n, cpu);
    }
}

#endif // CH_CPU_RUNTIME && __x86_64__
