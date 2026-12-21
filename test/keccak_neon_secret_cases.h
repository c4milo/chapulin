// The checks of keccak_neon_shake256, the entry that squeezes ML-DSA-87's secret streams on the
// three states, for bin/keccak_neon_equiv_test (docs/decisions.md 309 and 347).
// test/keccak_neon_equiv_test.c alone includes this file, after it defines check, rng_bytes,
// compared and failures, and includes it once. secret_cases runs them all, on a CPU with the
// SHA-3 instructions, under each form of the pair: CH_CPU_CONSTANT_TIME_SHA3, which runs the
// four SHA-3 instructions, CH_CPU_CONSTANT_TIME_EOR3 alone, which runs EOR3 and plain NEON, and on
// a CPU with SVE2 that bit and CH_CPU_SVE2, which run SVE2's XAR and BCAX where the object holds
// that form (docs/decisions.md 359). That form's XAR and BCAX write whole SVE registers. Each
// input of one is a NEON value or the output of another, and a write of a NEON register sets the
// bits above 128 of its SVE register to zero, so those bits hold zero at every vector length.
// v0 to v31 are then all of the state that the check of the registers reads.
#ifndef CH_TEST_KECCAK_NEON_SECRET_CASES_H
#define CH_TEST_KECCAK_NEON_SECRET_CASES_H

#include "keccak_secret_residue.h"
#include "neon_registers.h"

// The secret streams keccak_neon_shake256 squeezes, against sha3.c's SHAKE256 over the same
// bytes. Every fourth case gives the three states the same input.
#define SECRET_CASES 100
#define SECRET_BLOCKS_MAX 6

static void secret_stream_cases(uint32_t cpu) {
    static uint8_t input[KECCAK_NEON_STREAMS][SHAKE256_RATE];
    static uint8_t expected[KECCAK_NEON_STREAMS][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    static uint8_t got[KECCAK_NEON_STREAMS][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    for (int c = 0; c < SECRET_CASES; c++) {
        uint8_t draw[2];
        rng_bytes(draw, sizeof draw);
        size_t n = draw[0] % SHAKE256_RATE;
        size_t blocks = 1 + (size_t)draw[1] % SECRET_BLOCKS_MAX;
        for (unsigned k = 0; k < KECCAK_NEON_STREAMS; k++) {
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
        uint8_t *out[KECCAK_NEON_STREAMS] = {got[0], got[1], got[2]};
        const uint8_t *in[KECCAK_NEON_STREAMS] = {input[0], input[1], input[2]};
        keccak_neon_shake256(cpu, out, blocks, in, n);
        for (unsigned k = 0; k < KECCAK_NEON_STREAMS; k++) {
            check(memcmp(got[k], expected[k], blocks * SHAKE256_RATE) == 0,
                  "a SHAKE256 stream of keccak_neon_shake256", cpu);
        }
    }
}

// keccak_neon_shake256 through test/neon_registers.h's block, after the block with no call.
static void secret_registers(uint32_t cpu) {
    static uint8_t input[KECCAK_NEON_STREAMS][66];
    static uint8_t got[KECCAK_NEON_STREAMS][5 * SHAKE256_RATE];
    static uint8_t *out[KECCAK_NEON_STREAMS] = {got[0], got[1], got[2]};
    static const uint8_t *in[KECCAK_NEON_STREAMS] = {input[0], input[1], input[2]};
    rng_bytes(input[0], sizeof input);
    size_t at = 0;
    neon_call c = {
        NULL, {0, 0, 0, 0, 0, 0}
    };
    neon_set_call_store(&c);
    compared++;
    if (!neon_registers_hold(UINT64_MAX, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "keccak neon equivalence: registers: the block of assembly left v%zu word "
                      "%zu unset, so it tests nothing\n",
                      at / NEON_REGISTER_WORDS, at % NEON_REGISTER_WORDS);
        return;
    }
    c = (neon_call){
        (neon_function)keccak_neon_shake256,
        {cpu, (uintptr_t)out, 5, (uintptr_t)in, sizeof input[0], 0}
    };
    neon_set_call_store(&c);
    compared++;
    if (!neon_registers_wiped(&at)) {
        failures++;
        (void)fprintf(stderr,
                      "keccak neon equivalence: registers: v%zu word %zu holds 0x%016llx after "
                      "keccak_neon_shake256 under 0x%x\n",
                      at / NEON_REGISTER_WORDS, at % NEON_REGISTER_WORDS,
                      (unsigned long long)neon_register_word(at), (unsigned)cpu);
    }
}

// Two sets of secret inputs for test/keccak_secret_residue.h, three states each, and the value
// the runs take.
static uint8_t residue_input[2][KECCAK_NEON_STREAMS][66];
static uint32_t residue_cpu;
// The set a run takes, copied here, so the pointers the call takes are the same in each run.
static uint8_t residue_live[KECCAK_NEON_STREAMS][66];
static uint8_t residue_out[KECCAK_NEON_STREAMS][5 * SHAKE256_RATE];

static __attribute__((noinline)) void residue_load(int which) {
    memcpy(residue_live, residue_input[which], sizeof residue_live);
}

static __attribute__((noinline)) void residue_entry(void) {
    uint8_t *out[KECCAK_NEON_STREAMS] = {residue_out[0], residue_out[1], residue_out[2]};
    const uint8_t *in[KECCAK_NEON_STREAMS] = {residue_live[0], residue_live[1], residue_live[2]};
    keccak_neon_shake256(residue_cpu, out, 5, in, sizeof residue_input[0][0]);
}

static __attribute__((noinline)) void residue_body_on_frame(void) {
    uint8_t *out[KECCAK_NEON_STREAMS] = {residue_out[0], residue_out[1], residue_out[2]};
    const uint8_t *in[KECCAK_NEON_STREAMS] = {residue_live[0], residue_live[1], residue_live[2]};
    keccak_x3 state;
    keccak_neon_shake256_squeeze(&state, residue_cpu, out, 5, in, sizeof residue_input[0][0]);
}

static __attribute__((noinline)) void residue_body(void) {
    uint8_t *out[KECCAK_NEON_STREAMS] = {residue_out[0], residue_out[1], residue_out[2]};
    const uint8_t *in[KECCAK_NEON_STREAMS] = {residue_live[0], residue_live[1], residue_live[2]};
    static keccak_x3 state;
    keccak_neon_shake256_squeeze(&state, residue_cpu, out, 5, in, sizeof residue_input[0][0]);
}

static void secret_stack(uint32_t cpu) {
    rng_bytes(residue_input[0][0], sizeof residue_input);
    residue_cpu = cpu;
    compared++;
    const char *what = "keccak neon equivalence: keccak_neon_shake256 under the SHA-3 bit";
    if (cpu == CPU_X3) {
        what = "keccak neon equivalence: keccak_neon_shake256 under the EOR3 bit";
    } else if (cpu == CPU_X3_SVE2) {
        what = "keccak neon equivalence: keccak_neon_shake256 under the EOR3 bit and CH_CPU_SVE2";
    }
    failures += secret_residue_check(what, residue_load, residue_entry, residue_body_on_frame,
                                     residue_body, KECCAK_NEON_BELOW_LEN);
}

static void secret_cases(void) {
    static const uint32_t forms[3] = {CPU_X3, CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA3,
                                      CPU_X3_SVE2};
    unsigned form_count = sve2_present ? 3 : 2;
    for (unsigned f = 0; f < form_count; f++) {
        secret_stream_cases(forms[f]);
        secret_registers(forms[f]);
        secret_stack(forms[f]);
    }
}

#endif
