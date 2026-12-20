// The checks of keccak_neon.c's four states for bin/keccak_neon_equiv_test (docs/decisions.md
// 352): the four SHAKE128 streams that A's rows start, the two forms of the permutation, and
// keccak_neon_shake256_x4, the entry that squeezes four of ML-DSA-87's secret streams.
// test/keccak_neon_equiv_test.c alone includes this file, after keccak_neon_secret_cases.h, so
// check, rng_bytes, shake128_entry, compared, failures, STREAM_CASES, STREAM_BLOCKS, CPU_X3,
// SECRET_CASES, SECRET_BLOCKS_MAX and the two headers of that file are defined. cases_x4 runs
// them all, on a CPU with the SHA-3 instructions, under each form: CH_CPU_CONSTANT_TIME_SHA3,
// which runs the four SHA-3 instructions on the pair, and CH_CPU_CONSTANT_TIME_EOR3 alone,
// which runs EOR3 and plain NEON on it.
#ifndef CH_TEST_KECCAK_NEON_X4_CASES_H
#define CH_TEST_KECCAK_NEON_X4_CASES_H

// The four streams keccak_neon.c starts for seed and the index pairs, block by block, against
// sha3.c's.
static void compare_streams_x4(const uint8_t seed[32], const uint8_t x0[4], const uint8_t x1[4]) {
    static uint8_t expected[KECCAK_NEON_STREAMS_X4][STREAM_BLOCKS * SHAKE128_RATE];
    for (unsigned k = 0; k < KECCAK_NEON_STREAMS_X4; k++) {
        shake s;
        shake128_entry(&s, seed, x0[k], x1[k]);
        shake_squeeze(&s, expected[k], sizeof expected[k]);
    }
    keccak_neon_x4 state;
    keccak_neon_shake128_start_x4(&state, seed, x0, x1);
    for (unsigned block = 0; block < STREAM_BLOCKS; block++) {
        if (block > 0) {
            keccak_neon_permute_x4(&state);
        }
        for (unsigned k = 0; k < KECCAK_NEON_STREAMS_X4; k++) {
            uint8_t got[SHAKE128_RATE];
            keccak_neon_block_x4(got, &state, k);
            check(memcmp(got, expected[k] + (size_t)block * SHAKE128_RATE, SHAKE128_RATE) == 0,
                  "a block of a four-state SHAKE128 stream", CPU_X3);
        }
    }
}

// Each permutation of four states on four states of random lanes, against the plain form on
// the pair and on a second pair that holds states 2 and 3: keccak_neon_permute_x4_cpu under the
// SHA-3 bit, which runs keccak_neon_permute_x4, and under the EOR3 bit alone, which runs
// keccak_neon_permute_x4_eor3. A stream reads the 21 lanes of the rate, so this compares the
// four lanes of the capacity as well.
static void compare_permutation_x4(void) {
    static const uint32_t forms[2] = {CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA3, CPU_X3};
    for (int c = 0; c < 2 * STREAM_CASES; c++) {
        uint32_t cpu = forms[c % 2];
        keccak_neon_x4 got;
        rng_bytes((uint8_t *)(void *)&got, sizeof got);
        keccak_x2 pair = got.pair;
        keccak_x2 rest;
        for (size_t i = 0; i < 25; i++) {
            rest.lane[i][0] = got.lane[0][i];
            rest.lane[i][1] = got.lane[1][i];
        }
        keccak_neon_permute_x4_cpu(&got, cpu);
        keccak_neon_permute(&pair);
        keccak_neon_permute(&rest);
        check(memcmp(got.pair.lane, pair.lane, sizeof pair.lane) == 0,
              "the pair of a permutation of four states", cpu);
        int same = 1;
        for (size_t i = 0; i < 25; i++) {
            same &= got.lane[0][i] == rest.lane[i][0] && got.lane[1][i] == rest.lane[i][1];
        }
        check(same, "states 2 and 3 of a permutation of four states", cpu);
    }
}

// The secret streams keccak_neon_shake256_x4 squeezes, against sha3.c's SHAKE256 over the same
// bytes. Every fourth case gives the four states the same input.
static void secret_stream_cases_x4(uint32_t cpu) {
    static uint8_t input[KECCAK_NEON_STREAMS_X4][SHAKE256_RATE];
    static uint8_t expected[KECCAK_NEON_STREAMS_X4][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    static uint8_t got[KECCAK_NEON_STREAMS_X4][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    for (int c = 0; c < SECRET_CASES; c++) {
        uint8_t draw[2];
        rng_bytes(draw, sizeof draw);
        size_t n = draw[0] % SHAKE256_RATE;
        size_t blocks = 1 + (size_t)draw[1] % SECRET_BLOCKS_MAX;
        for (unsigned k = 0; k < KECCAK_NEON_STREAMS_X4; k++) {
            if (k > 0 && c % 4 == 3) {
                memcpy(input[k], input[0], n);
            } else {
                rng_bytes(input[k], n);
            }
            shake s;
            shake256_init(&s);
            shake_absorb(&s, input[k], n);
            shake_squeeze(&s, expected[k], blocks * SHAKE256_RATE);
        }
        uint8_t *out[KECCAK_NEON_STREAMS_X4] = {got[0], got[1], got[2], got[3]};
        const uint8_t *in[KECCAK_NEON_STREAMS_X4] = {input[0], input[1], input[2], input[3]};
        keccak_neon_shake256_x4(cpu, out, blocks, in, n);
        for (unsigned k = 0; k < KECCAK_NEON_STREAMS_X4; k++) {
            check(memcmp(got[k], expected[k], blocks * SHAKE256_RATE) == 0,
                  "a SHAKE256 stream of keccak_neon_shake256_x4", cpu);
        }
    }
}

// keccak_neon_shake256_x4 through test/neon_registers.h's block. secret_registers ran the
// block with no call first, so this run tests the call alone.
static void secret_registers_x4(uint32_t cpu) {
    static uint8_t input[KECCAK_NEON_STREAMS_X4][66];
    static uint8_t got[KECCAK_NEON_STREAMS_X4][5 * SHAKE256_RATE];
    static uint8_t *out[KECCAK_NEON_STREAMS_X4] = {got[0], got[1], got[2], got[3]};
    static const uint8_t *in[KECCAK_NEON_STREAMS_X4] = {input[0], input[1], input[2], input[3]};
    rng_bytes(input[0], sizeof input);
    size_t at = 0;
    neon_call c = {
        (neon_function)keccak_neon_shake256_x4,
        {cpu, (uintptr_t)out, 5, (uintptr_t)in, sizeof input[0], 0}
    };
    neon_set_call_store(&c);
    compared++;
    if (!neon_registers_wiped(&at)) {
        failures++;
        (void)fprintf(stderr,
                      "keccak neon equivalence: registers: v%zu word %zu holds 0x%016llx after "
                      "keccak_neon_shake256_x4 under 0x%x\n",
                      at / NEON_REGISTER_WORDS, at % NEON_REGISTER_WORDS,
                      (unsigned long long)neon_register_word(at), (unsigned)cpu);
    }
}

// Two sets of secret inputs for test/keccak_secret_residue.h, four states each, and the copy
// a run takes, so the pointers the call takes are the same in each run. residue_cpu holds the
// value the runs take.
static uint8_t residue_input_x4[2][KECCAK_NEON_STREAMS_X4][66];
static uint8_t residue_live_x4[KECCAK_NEON_STREAMS_X4][66];
static uint8_t residue_out_x4[KECCAK_NEON_STREAMS_X4][5 * SHAKE256_RATE];

static __attribute__((noinline)) void residue_load_x4(int which) {
    memcpy(residue_live_x4, residue_input_x4[which], sizeof residue_live_x4);
}

static __attribute__((noinline)) void residue_entry_x4(void) {
    uint8_t *out[KECCAK_NEON_STREAMS_X4] = {residue_out_x4[0], residue_out_x4[1], residue_out_x4[2],
                                            residue_out_x4[3]};
    const uint8_t *in[KECCAK_NEON_STREAMS_X4] = {residue_live_x4[0], residue_live_x4[1],
                                                 residue_live_x4[2], residue_live_x4[3]};
    keccak_neon_shake256_x4(residue_cpu, out, 5, in, sizeof residue_input_x4[0][0]);
}

static __attribute__((noinline)) void residue_body_on_frame_x4(void) {
    uint8_t *out[KECCAK_NEON_STREAMS_X4] = {residue_out_x4[0], residue_out_x4[1], residue_out_x4[2],
                                            residue_out_x4[3]};
    const uint8_t *in[KECCAK_NEON_STREAMS_X4] = {residue_live_x4[0], residue_live_x4[1],
                                                 residue_live_x4[2], residue_live_x4[3]};
    keccak_neon_x4 state;
    keccak_neon_shake256_squeeze_x4(&state, residue_cpu, out, 5, in, sizeof residue_input_x4[0][0]);
}

static __attribute__((noinline)) void residue_body_x4(void) {
    uint8_t *out[KECCAK_NEON_STREAMS_X4] = {residue_out_x4[0], residue_out_x4[1], residue_out_x4[2],
                                            residue_out_x4[3]};
    const uint8_t *in[KECCAK_NEON_STREAMS_X4] = {residue_live_x4[0], residue_live_x4[1],
                                                 residue_live_x4[2], residue_live_x4[3]};
    static keccak_neon_x4 state;
    keccak_neon_shake256_squeeze_x4(&state, residue_cpu, out, 5, in, sizeof residue_input_x4[0][0]);
}

static void secret_stack_x4(uint32_t cpu) {
    rng_bytes(residue_input_x4[0][0], sizeof residue_input_x4);
    residue_cpu = cpu;
    compared++;
    failures +=
        secret_residue_check(cpu == CPU_X3 ? "keccak neon equivalence: keccak_neon_shake256_x4 "
                                             "under the EOR3 bit"
                                           : "keccak neon equivalence: keccak_neon_shake256_x4 "
                                             "under the SHA-3 bit",
                             residue_load_x4, residue_entry_x4, residue_body_on_frame_x4,
                             residue_body_x4, KECCAK_NEON_BELOW_LEN);
}

static void cases_x4(void) {
    for (int c = 0; c < STREAM_CASES; c++) {
        uint8_t seed[32];
        uint8_t x0[KECCAK_NEON_STREAMS_X4];
        uint8_t x1[KECCAK_NEON_STREAMS_X4];
        rng_bytes(seed, sizeof seed);
        rng_bytes(x0, sizeof x0);
        rng_bytes(x1, sizeof x1);
        compare_streams_x4(seed, x0, x1);
    }
    compare_permutation_x4();
    static const uint32_t forms[2] = {CPU_X3, CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA3};
    for (unsigned f = 0; f < 2; f++) {
        secret_stream_cases_x4(forms[f]);
        secret_registers_x4(forms[f]);
        secret_stack_x4(forms[f]);
    }
}

#endif
