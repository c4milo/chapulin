// The cases of ML-DSA-87's secret streams under CH_CPU_AVX512, which test/mldsa_avx2_equiv_test.c
// alone includes, after its generator, its counters, SECRET_CASES and its four-way residue calls.
// They run where the CPU has what CH_CPU_AVX512 names:
//   - the registers after keccak_avx2_shake256 under keccak_avx512.c's four-way form
//     (docs/decisions.md 311);
//   - the streams of keccak_avx512_shake256_x8, the eight-way Keccak's entry for the streams of
//     y, s1 and s2, against sha3.c's, the registers after a call, and the stack below a call
//     (test/keccak_secret_residue.h, docs/decisions.md 337).
#ifndef CH_TEST_MLDSA_AVX2_SECRET_AVX512_H
#define CH_TEST_MLDSA_AVX2_SECRET_AVX512_H

// The secret streams keccak_avx512_shake256_x8 squeezes, against sha3.c's SHAKE256 over the
// same bytes, for inputs of 0 to 135 bytes (docs/decisions.md 337). Every fourth case gives all
// eight states the same input.
static void secret_stream_cases_x8(void) {
    static uint8_t input[8][SHAKE256_RATE];
    static uint8_t expected[8][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    static uint8_t got[8][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    uint8_t *out[8];
    const uint8_t *in[8];
    for (unsigned k = 0; k < 8; k++) {
        out[k] = got[k];
        in[k] = input[k];
    }
    for (int c = 0; c < SECRET_CASES + SHAKE256_RATE; c++) {
        uint8_t draw[2];
        rng_bytes(draw, sizeof draw);
        size_t n = c < SHAKE256_RATE ? (size_t)c : draw[0] % SHAKE256_RATE;
        size_t blocks = 1 + (size_t)draw[1] % SECRET_BLOCKS_MAX;
        for (unsigned k = 0; k < 8; k++) {
            if (c % 4 == 3 && k > 0) {
                memcpy(input[k], input[0], n);
            } else {
                rng_bytes(input[k], n);
            }
            shake s;
            shake256_init(&s);
            shake_absorb(&s, input[k], n);
            shake_squeeze(&s, expected[k], blocks * SHAKE256_RATE);
        }
        memset(got, 0, sizeof got);
        keccak_avx512_shake256_x8(out, blocks, in, n);
        for (unsigned k = 0; k < 8; k++) {
            check(memcmp(got[k], expected[k], blocks * SHAKE256_RATE) == 0,
                  "a SHAKE256 stream of keccak_avx512_shake256_x8");
        }
    }
}

// keccak_avx2_shake256 under keccak_avx512.c's form through
// test/avx512_registers.h's avx512_call_clears: zmm0 to zmm31 and k1 to k7
// must read zero, which avx512_wipe_registers writes (docs/decisions.md
// 311). The sanitizer lane skips the read, as secret_registers does.
static void secret_registers_avx512(void) {
    static uint8_t input[4][66];
    static uint8_t got[4][5 * SHAKE256_RATE];
    static uint8_t *out[4] = {got[0], got[1], got[2], got[3]};
    static const uint8_t *in[4] = {input[0], input[1], input[2], input[3]};
    rng_bytes(input[0], sizeof input);
#ifdef TEST_ADDRESS_SANITIZER
    (void)printf("SKIP mldsa avx2 equivalence, the registers after keccak_avx2_shake256 under "
                 "CH_CPU_AVX512: this binary runs under AddressSanitizer\n");
    return;
#endif
    avx512_call c = {
        (avx512_function)keccak_avx2_shake256,
        {(uintptr_t)out, 5, (uintptr_t)in, sizeof input[0], form_values[1], 0}
    };
    compared++;
    failures += avx512_call_clears(c, "mldsa avx2 equivalence: registers: keccak_avx2_shake256 "
                                      "under CH_CPU_AVX512");
}

// The same read after keccak_avx512_shake256_x8.
static void secret_registers_x8(void) {
    static uint8_t input[4][66];
    static uint8_t got[8][5 * SHAKE256_RATE];
    static uint8_t *out[8];
    static const uint8_t *in[8];
    rng_bytes(input[0], sizeof input);
    for (unsigned k = 0; k < 8; k++) {
        out[k] = got[k];
        in[k] = input[k % 4];
    }
#ifdef TEST_ADDRESS_SANITIZER
    (void)printf("SKIP mldsa avx2 equivalence, the registers after keccak_avx512_shake256_x8: "
                 "this binary runs under AddressSanitizer\n");
    return;
#endif
    avx512_call c = {
        (avx512_function)keccak_avx512_shake256_x8,
        {(uintptr_t)out, 5, (uintptr_t)in, sizeof input[0], 0, 0}
    };
    compared++;
    failures += avx512_call_clears(c, "mldsa avx2 equivalence: registers: "
                                      "keccak_avx512_shake256_x8");
}

// The same three calls on the eight-way Keccak, whose states take the four inputs twice
// (docs/decisions.md 337).
static uint8_t residue_out_x8[8][5 * SHAKE256_RATE];

static __attribute__((noinline)) void residue_entry_x8(void) {
    uint8_t *out[8];
    const uint8_t *in[8];
    for (unsigned k = 0; k < 8; k++) {
        out[k] = residue_out_x8[k];
        in[k] = residue_live[k % 4];
    }
    keccak_avx512_shake256_x8(out, 5, in, sizeof residue_input[0][0]);
}

static __attribute__((noinline)) void residue_body_on_frame_x8(void) {
    uint8_t *out[8];
    const uint8_t *in[8];
    for (unsigned k = 0; k < 8; k++) {
        out[k] = residue_out_x8[k];
        in[k] = residue_live[k % 4];
    }
    keccak_x8 state;
    keccak_avx512_shake256_squeeze_x8(&state, out, 5, in, sizeof residue_input[0][0]);
}

static __attribute__((noinline)) void residue_body_x8(void) {
    uint8_t *out[8];
    const uint8_t *in[8];
    for (unsigned k = 0; k < 8; k++) {
        out[k] = residue_out_x8[k];
        in[k] = residue_live[k % 4];
    }
    static keccak_x8 state;
    keccak_avx512_shake256_squeeze_x8(&state, out, 5, in, sizeof residue_input[0][0]);
}

static void secret_cases_avx512(void) {
    secret_registers_avx512();
    secret_stream_cases_x8();
    secret_registers_x8();
    compared++;
    failures += secret_residue_check("mldsa avx2 equivalence: keccak_avx512_shake256_x8",
                                     residue_load, residue_entry_x8, residue_body_on_frame_x8,
                                     residue_body_x8, KECCAK_AVX512_BELOW_LEN);
}

#endif
