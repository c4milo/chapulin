// The checks of keccak_neon.c's three states, of mlk_sample_x3_neon and of
// mld_sample_ntt_neon for bin/keccak_neon_equiv_test (docs/decisions.md 343).
// test/keccak_neon_equiv_test.c alone includes this file, after it defines check, rng_bytes,
// shake128_entry, compare_mldsa, STREAM_CASES, SAMPLE_CASES, STREAM_BLOCKS, CPU_X3, CPU_X3_SVE2 and
// sve2_present. cases_x3
// runs them all, on a CPU with the SHA-3 instructions: ML-DSA-87's entries under CPU_X3 and
// under CH_CPU_CONSTANT_TIME_SHA3, whose single entries run on sha3_hw.c where clang compiled
// the object.
#ifndef CH_TEST_KECCAK_NEON_X3_CASES_H
#define CH_TEST_KECCAK_NEON_X3_CASES_H

// The three streams keccak_neon.c starts for seed and the index pairs, block by block, against
// sha3.c's.
static void compare_streams_x3(const uint8_t seed[32], const uint8_t x0[3], const uint8_t x1[3]) {
    static uint8_t expected[MLK_NEON_ENTRIES][STREAM_BLOCKS * SHAKE128_RATE];
    for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
        shake s;
        shake128_entry(&s, seed, x0[k], x1[k]);
        shake_squeeze(&s, expected[k], sizeof expected[k]);
    }
    keccak_x3 state;
    keccak_neon_shake128_start_x3(&state, seed, x0, x1);
    for (unsigned block = 0; block < STREAM_BLOCKS; block++) {
        if (block > 0) {
            keccak_neon_permute_x3(&state);
        }
        for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
            uint8_t got[SHAKE128_RATE];
            keccak_neon_block_x3(got, &state, k);
            check(memcmp(got, expected[k] + (size_t)block * SHAKE128_RATE, SHAKE128_RATE) == 0,
                  "a block of a three-state SHAKE128 stream", CPU_X3);
        }
    }
}

// Each permutation of three states on three states of random lanes, against the plain form on
// the pair and on a pair that holds the third state twice: keccak_neon_permute_x3_cpu under the
// SHA-3 bit, which runs keccak_neon_permute_x3, under the EOR3 bit alone, which runs
// keccak_neon_permute_x3_eor3 (docs/decisions.md 347), and on a CPU with SVE2 under the EOR3 bit
// and CH_CPU_SVE2, which runs keccak_neon_permute_x3_sve2 where the object holds it
// (docs/decisions.md 359). A stream reads the 21 lanes of the rate, so this compares the four
// lanes of the capacity as well.
static void compare_permutation_x3(void) {
    static const uint32_t forms[3] = {CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA3, CPU_X3,
                                      CPU_X3_SVE2};
    int form_count = sve2_present ? 3 : 2;
    for (int c = 0; c < form_count * STREAM_CASES; c++) {
        uint32_t cpu = forms[c % form_count];
        keccak_x3 got;
        rng_bytes((uint8_t *)(void *)&got, sizeof got);
        keccak_x2 pair = got.pair;
        keccak_x2 third;
        for (size_t i = 0; i < 25; i++) {
            third.lane[i][0] = got.lane[i];
            third.lane[i][1] = got.lane[i];
        }
        keccak_neon_permute_x3_cpu(&got, cpu);
        keccak_neon_permute(&pair);
        keccak_neon_permute(&third);
        check(memcmp(got.pair.lane, pair.lane, sizeof pair.lane) == 0,
              "the pair of a permutation of three states", cpu);
        int same = 1;
        for (size_t i = 0; i < 25; i++) {
            same &= got.lane[i] == third.lane[i][0];
        }
        check(same, "the third state of a permutation of three states", cpu);
    }
}

// The three entries first to first + 2 of row i of the matrix seed expands to, or of its
// transpose, against mlk_sample_ntt's.
static void compare_mlkem_x3(const uint8_t seed[32], unsigned i, int transposed, unsigned first) {
    mlk_poly got[MLK_NEON_ENTRIES];
    mlk_sample_x3_neon(got, seed, i, transposed, first);
    for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
        uint8_t x0 = transposed ? (uint8_t)i : (uint8_t)(first + k);
        uint8_t x1 = transposed ? (uint8_t)(first + k) : (uint8_t)i;
        mlk_poly want;
        mlk_sample_ntt(0, &want, seed, x0, x1);
        check(memcmp(&got[k], &want, sizeof want) == 0, "an entry of ML-KEM's matrix", CPU_X3);
    }
}

// Each three entries of a row of the rank x rank matrix that seed expands to, and of its
// transpose, from each first entry that leaves three.
static void compare_rows_x3(const uint8_t seed[32], unsigned rank) {
    for (unsigned i = 0; i < rank; i++) {
        for (int transposed = 0; transposed < 2; transposed++) {
            for (unsigned first = 0; first + MLK_NEON_ENTRIES <= rank; first++) {
                compare_mlkem_x3(seed, i, transposed, first);
            }
        }
    }
}

static void cases_x3(void) {
    for (int c = 0; c < STREAM_CASES; c++) {
        uint8_t seed[32];
        uint8_t x0[MLK_NEON_ENTRIES];
        uint8_t x1[MLK_NEON_ENTRIES];
        rng_bytes(seed, sizeof seed);
        rng_bytes(x0, sizeof x0);
        rng_bytes(x1, sizeof x1);
        compare_streams_x3(seed, x0, x1);
    }
    compare_permutation_x3();
    for (int c = 0; c < SAMPLE_CASES; c++) {
        uint8_t seed[32];
        rng_bytes(seed, sizeof seed);
        compare_rows_x3(seed, 3);
        compare_rows_x3(seed, 4);
        compare_mldsa(CPU_X3, seed);
        compare_mldsa(CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA3, seed);
    }
}

#endif
