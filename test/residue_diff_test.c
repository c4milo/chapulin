// The differential residue check (test/residue_diff.h, docs/decisions.md
// 269): each row's call runs twice from the same code, with two secrets
// and the same public inputs, and no byte of the dead stack below its
// caller may differ between the two runs, but where the row names why it
// still does.
//
// A device build runs each row once. A host build runs each row under
// each value residue_cpu_values gives: the portable code, the widening
// multiply's copies, and the CPU's kernels, each bit the CPU running this
// binary has. Four canary rows hold the check itself: a call that leaves
// its secret in its frame must be found, and three must not: one that
// wipes the copy it made, one that leaves bytes that differ in every run
// whatever the secret, and one that keeps a copy of its public output.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "ct.h"
#include "residue_diff.h"

#ifdef CH_CPU_RUNTIME
#include "cpu_cfg.h"
#include "hash_instructions_cpu.h"
#include "sve2_cpu.h"
#include "x86_kernels_cpu.h"
#endif

#define CANARY_LEN 64
#define CPU_VALUES_MAX 8

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// A call that copies its secret into its frame and wipes nothing.
static __attribute__((noinline)) void canary_kept(void) {
    uint8_t copy[CANARY_LEN];
    memcpy(copy, residue_secret, CANARY_LEN);
    residue_diff_escape(copy);
}

// A call that copies its secret into its frame and wipes the copy.
static __attribute__((noinline)) void canary_wiped(void) {
    uint8_t copy[CANARY_LEN];
    memcpy(copy, residue_secret, CANARY_LEN);
    for (size_t i = 0; i < CANARY_LEN; i++) {
        residue_secret_output[i] = (uint8_t)(copy[i] ^ 0x36);
    }
    ct_wipe(copy, sizeof copy);
}

// A call that writes a public output and keeps a copy of it in its frame,
// which is not residue: an observer sees the output.
static __attribute__((noinline)) void canary_output(void) {
    uint8_t copy[CANARY_LEN];
    for (size_t i = 0; i < CANARY_LEN; i++) {
        copy[i] = (uint8_t)(residue_secret[i] ^ 0x36);
        residue_output[i] = copy[i];
    }
    residue_diff_escape(copy);
}

// A call whose frame holds a count of its runs, which differs between any
// two runs whatever the secret: the noise of test/residue_diff.h, which
// the pair of runs with one secret must find.
static unsigned canary_runs;

static __attribute__((noinline)) void canary_noise(void) {
    uint8_t count[CANARY_LEN];
    for (size_t i = 0; i < CANARY_LEN; i++) {
        count[i] = (uint8_t)((size_t)canary_runs * 37 + i * 11);
    }
    residue_diff_escape(count);
    canary_runs++;
}

const residue_row residue_rows_canary[] = {
    {"residue_canary_kept",   "a copy of the secret, never wiped", canary_kept,   0,          NULL, 1},
    {"residue_canary_wiped",  "a copy of the secret, wiped",       canary_wiped,  0,          NULL, 0},
    {"residue_canary_noise",  "a count of the runs",               canary_noise,  0,          NULL, 0},
    {"residue_canary_output", "a copy of its public output",       canary_output, CANARY_LEN, NULL, 0},
};
const size_t residue_rows_canary_count = sizeof residue_rows_canary / sizeof residue_rows_canary[0];

static int run_tables(void) {
    int failures = 0;
    failures += residue_diff_run(residue_rows_canary, residue_rows_canary_count);
    failures += residue_diff_run(residue_rows_hash, residue_rows_hash_count);
    failures += residue_diff_run(residue_rows_aead, residue_rows_aead_count);
    failures += residue_diff_run(residue_rows_kex, residue_rows_kex_count);
    return failures;
}

#ifdef CH_CPU_RUNTIME
// The bits of the CPU running this binary, beside CH_CPU_PROBED: each one
// a host object defines and this CPU has.
static uint32_t residue_cpu_has(void) {
    uint32_t bits = CH_CPU_CONSTANT_TIME_MULTIPLY;
#ifdef __x86_64__
    if (__builtin_cpu_supports("aes") && __builtin_cpu_supports("pclmul")) {
        bits |= CH_CPU_CONSTANT_TIME_AES;
    }
    bits |= x86_cpu_has_avx2() ? CH_CPU_AVX2 : 0;
    bits |= x86_cpu_has_vaes() ? CH_CPU_VAES : 0;
    bits |= x86_cpu_has_avx512() ? CH_CPU_AVX512 : 0;
    bits |= x86_cpu_has_avx512_ifma() ? CH_CPU_AVX512_IFMA : 0;
    bits |= x86_cpu_has_bmi2_adx() ? CH_CPU_BMI2_ADX : 0;
    bits |= x86_cpu_has_bmi1() ? CH_CPU_BMI1 : 0;
#else
    bits |= CH_CPU_CONSTANT_TIME_AES;
    bits |= cpu_has_sha512_instructions() ? CH_CPU_CONSTANT_TIME_SHA512 : 0;
    bits |= cpu_has_sha3_instructions() ? CH_CPU_CONSTANT_TIME_SHA3 | CH_CPU_CONSTANT_TIME_EOR3 : 0;
    bits |= cpu_has_sve2() ? CH_CPU_SVE2 : 0;
#endif
    bits |= cpu_has_sha256_instructions() ? CH_CPU_CONSTANT_TIME_SHA256 : 0;
    return bits;
}

// The values each row runs under: the portable code; the widening
// multiply's copies; every bit this CPU has; on x86-64 every bit but the
// 512-bit kernels', so each AVX2 kernel runs too; and on arm64 every bit
// but the SHA-3 bit, so the secret streams run on EOR3 and plain NEON, as
// an Arm Neoverse N2's caller states it (docs/decisions.md 244 and 347).
static size_t residue_cpu_values(uint32_t values[CPU_VALUES_MAX]) {
    uint32_t has = residue_cpu_has();
    size_t count = 0;
    values[count++] = CH_CPU_PROBED;
    values[count++] = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
    values[count++] = CH_CPU_PROBED | has;
#ifdef __x86_64__
    if ((has & (CH_CPU_AVX512 | CH_CPU_AVX512_IFMA)) != 0) {
        values[count++] = CH_CPU_PROBED | (has & ~(uint32_t)(CH_CPU_AVX512 | CH_CPU_AVX512_IFMA));
    }
#else
    if ((has & CH_CPU_CONSTANT_TIME_EOR3) != 0) {
        values[count++] = CH_CPU_PROBED | (has & ~(uint32_t)CH_CPU_CONSTANT_TIME_SHA3);
    }
#endif
    return count;
}
#endif

int main(void) {
    const char *unsearched = residue_diff_unsearched();
    if (unsearched != NULL) {
        (void)printf("residue_diff_test: skipped: %s\n", unsearched);
        return 0;
    }
    int failures = 0;
#ifdef CH_CPU_RUNTIME
    uint32_t values[CPU_VALUES_MAX];
    size_t count = residue_cpu_values(values);
    for (size_t i = 0; i < count; i++) {
        residue_cpu = values[i];
        (void)printf("residue_diff_test: ch_cfg.cpu 0x%x\n", (unsigned)residue_cpu);
        failures += run_tables();
    }
#else
    (void)printf("residue_diff_test: a device object\n");
    failures += run_tables();
#endif
    if (failures != 0) {
        (void)printf("residue_diff_test: %d rows failed\n", failures);
        return 1;
    }
    (void)printf("residue_diff_test: every row holds\n");
    return 0;
}
