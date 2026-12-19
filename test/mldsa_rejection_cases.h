// The cases that hold a vector rejection step of ML-DSA-87's matrix A to mld_sample_groups:
// test/mldsa_avx2_equiv_test.c's for mld_sample_groups_avx2 (docs/decisions.md 314) and
// test/keccak_neon_equiv_test.c's for mld_sample_groups_neon (docs/decisions.md 346). The
// includer defines rng_bytes, and the macros MLD_REJECTION_STEP, the step under test, and
// MLD_REJECTION_CHECK(same, what), its check, before it includes this header, and includes it
// once.
#ifndef CH_TEST_MLDSA_REJECTION_CASES_H
#define CH_TEST_MLDSA_REJECTION_CASES_H

// Candidates on each side of q: the two lowest and the two highest kept,
// and the two lowest and the two highest dropped.
static const uint32_t MLD_KEPT[] = {0, 1, MLD_Q - 2, MLD_Q - 1};
static const uint32_t MLD_DROPPED[] = {MLD_Q, MLD_Q + 1, (1U << 23) - 2, (1U << 23) - 1};

// A group's three bytes: a value below q where kept is 1, and a value from
// q to 2^23 - 1 where it is 0. Half the groups take one of the four values
// on their side of q, and the others a random value. Bit 23, which
// CoeffFromThreeBytes drops, is random in both.
static void mld_put_group(uint8_t *buf, size_t group, int kept) {
    uint8_t r[4];
    rng_bytes(r, sizeof r);
    uint32_t random = (uint32_t)r[0] | (uint32_t)r[1] << 8 | (uint32_t)r[2] << 16;
    uint32_t span = kept ? MLD_Q : (1U << 23) - MLD_Q;
    uint32_t value = (kept ? 0 : MLD_Q) + random % span;
    if (r[3] & 0x40U) {
        value = kept ? MLD_KEPT[r[3] & 3U] : MLD_DROPPED[r[3] & 3U];
    }
    buf[3 * group] = (uint8_t)value;
    buf[3 * group + 1] = (uint8_t)(value >> 8);
    buf[3 * group + 2] = (uint8_t)((value >> 16) | (r[3] & 0x80U));
}

// MLD_REJECTION_STEP against mld_sample_groups over groups groups at buf,
// from count j. Both start from the same random coefficients, and each
// must give the same count and the same coefficients below it.
static void mld_compare_rejection(const uint8_t *buf, size_t groups, unsigned j) {
    mld_poly portable;
    mld_poly vector;
    rng_bytes((uint8_t *)portable.coeffs, sizeof portable.coeffs);
    vector = portable;
    unsigned count = mld_sample_groups(&portable, j, buf, groups);
    unsigned count_vector = MLD_REJECTION_STEP(&vector, j, buf, groups);
    MLD_REJECTION_CHECK(count == count_vector && memcmp(portable.coeffs, vector.coeffs,
                                                        sizeof portable.coeffs[0] * count) == 0,
                        "the vector rejection step of ML-DSA-87's A");
}

// The first count at which a step of eight stops, MLD_N - 8 + 1, is the
// boundary: 248 runs a step of eight groups and 249 none.
#define MLD_START_CASES 13
static const unsigned MLD_STARTS[MLD_START_CASES] = {0,   1,   2,   100, 224, 239, 240,
                                                     247, 248, 249, 250, 255, 256};
#define MLD_GROUP_CASES 11
static const size_t MLD_GROUP_COUNTS[MLD_GROUP_CASES] = {0, 1, 7, 8, 9, 15, 16, 17, 48, 55, 56};

// The groups that the rejection cases hand to the step.
static uint8_t mld_rejection_buf[3 * MLD_SAMPLE_BLOCK_GROUPS];

// Every pattern of kept and dropped candidates in a step: step s of mask m
// keeps candidate k where bit k of m + 37 s is set, so each mask meets
// others in one block. Each pattern runs from every count in MLD_STARTS on
// every count of groups in MLD_GROUP_COUNTS.
static void mld_rejection_patterns(void) {
    for (unsigned mask = 0; mask < 256; mask++) {
        for (size_t step = 0; step < MLD_SAMPLE_BLOCK_GROUPS / 8; step++) {
            unsigned kept = (mask + 37 * (unsigned)step) & 0xffU;
            for (unsigned k = 0; k < 8; k++) {
                mld_put_group(mld_rejection_buf, 8 * step + k, (int)((kept >> k) & 1U));
            }
        }
        for (size_t s = 0; s < MLD_START_CASES; s++) {
            for (size_t g = 0; g < MLD_GROUP_CASES; g++) {
                mld_compare_rejection(mld_rejection_buf, MLD_GROUP_COUNTS[g], MLD_STARTS[s]);
            }
        }
    }
}

// Random blocks of 56 groups, as a row sampler hands over, from random
// counts, and blocks of groups that are each kept with a probability of
// one half.
static void mld_rejection_random(void) {
    for (int c = 0; c < 8000; c++) {
        uint8_t start;
        rng_bytes(&start, 1);
        if (c < 4000) {
            rng_bytes(mld_rejection_buf, sizeof mld_rejection_buf);
        } else {
            for (size_t g = 0; g < MLD_SAMPLE_BLOCK_GROUPS; g++) {
                uint8_t coin;
                rng_bytes(&coin, 1);
                mld_put_group(mld_rejection_buf, g, coin & 1);
            }
        }
        mld_compare_rejection(mld_rejection_buf, MLD_SAMPLE_BLOCK_GROUPS, start);
    }
}

#endif
