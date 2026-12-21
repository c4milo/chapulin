// bin/mlkem_hw_equiv_test: holds ML-KEM-768, or ML-KEM-1024 in bin/mlkem_hw_equiv_test_1024
// (-DCH_MLKEM_1024), with its SHA-3 and SHAKE calls on sha3_hw.c, to the same calls on sha3.c,
// the code CBMC proves (docs/decisions.md 99, 217 and 339). mlkem.c hands each call the
// session's ch_cfg.cpu through sha3.h's _cpu calls, so one text runs on either path. This binary
// checks that each value sends every call to the path it names, and that the two paths write the
// same bytes.
//
// For random seeds, and under each answer a compression runs under (widemul.h), it runs the
// three calls under each value of its list. It compares these with the same calls under 0: the
// encapsulation key and the decapsulation key; the ciphertext and the shared secret; the secret
// a decapsulation recovers; and the secret a decapsulation writes for a ciphertext with one bit
// changed, which is FIPS 203's implicit rejection.
//
// The list holds 0 and CH_CPU_PROBED, which name sha3.c, and a value that names sha3_hw.c: the
// SHA-3 bit on arm64, and CH_CPU_BMI1 with CH_CPU_BMI2_ADX on x86-64. On arm64 it also holds the
// EOR3 bit, which names sha3.c for the hashes and the three Keccak states for the matrix, with and
// without CH_CPU_SVE2, which names the SVE2 form of the three states for the noise. On an
// x86-64 CPU with AVX2 it also holds CH_CPU_AVX2 with and without the two bits, so mlkem_avx2.c's
// copy runs too.
//
// test/sha3_route_count.c and test/sha3_hw_route_count.c link in place of sha3.c and sha3_hw.c.
// Each compiles its file with the four calls that run the permutation under second names, and
// counts the calls into them. So each path runs its own code, and the binary reads which path
// each call took. Under a value that names sha3_hw.c no call may run sha3.c, and under any other
// value no call may run sha3_hw.c.
//
// On arm64 the binary links test/keccak_neon_count.c in keccak_neon.c's place (docs/decisions.md
// 198 and 343). Under the SHA-3 bit or the EOR3 bit each call that expands the matrix must start
// MLKEM_K threes of streams on the three Keccak states, one a row, run at least three
// permutations of them for each, and start no pair. Under the same bits each call must squeeze
// its noise on keccak_neon_shake256, once for each three of its nonces and once for a last two,
// with one permutation a call: on EOR3 and plain NEON under the EOR3 bit alone, on SVE2's XAR and
// BCAX under the EOR3 bit and CH_CPU_SVE2 where the object holds that form, and on the SHA-3
// instructions under the SHA-3 bit (docs/decisions.md 347, 357 and 359). Under any other value it
// must make no call there: it samples one entry at a time and draws each nonce on one state in
// general registers (docs/decisions.md 309). The count runs the plain form.
//
// test/mlkem_noise_residue.h then searches the stack below each of the three calls for the PRF
// streams of the noise and for their seed, under the value that names sha3_hw.c, under
// CH_CPU_PROBED, and on arm64 under the EOR3 bit.
//
// An object holds sha3_hw.c's Keccak where clang compiled it for arm64 (CH_KECCAK_INSTRUCTIONS,
// cpu_cfg.h), and in every x86-64 host object. In any other object this binary says so and
// passes, and on a CPU without the instructions it skips: FEAT_SHA3 on arm64, and BMI1 and BMI2
// on x86-64. Under CH_REQUIRE_HASH_INSTRUCTIONS=1 it fails in either case instead
// (test/hash_instructions_cpu.h), so a run that must test the instructions cannot pass by testing
// nothing.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hash_instructions_cpu.h"
#include "keccak_neon_count.h"
#include "mlkem.h"
#include "sha3_route_count.h"
#include "x86_kernels_cpu.h"

#ifndef CH_CPU_RUNTIME
#error "bin/mlkem_hw_equiv_test links a host object's ML-KEM sources: -DCH_CPU_RUNTIME"
#endif

#if !defined(CH_KECCAK_INSTRUCTIONS) && !defined(__x86_64__)

int main(void) {
    if (hash_instructions_required()) {
        (void)fprintf(stderr,
                      "mlkem sha3 route equivalence: this object holds no Keccak on the "
                      "SHA-3 instructions (cpu_cfg.h), and CH_REQUIRE_HASH_INSTRUCTIONS is 1\n");
        return 1;
    }
    (void)printf("SKIP mlkem sha3 route equivalence: this object holds no Keccak on the SHA-3 "
                 "instructions (cpu_cfg.h)\n");
    return 0;
}

#else

// xorshift64 from a fixed seed, so a run replays the same cases.
static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static void rng_bytes(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        out[i] = (uint8_t)(rng_state >> 32);
    }
}

static unsigned long compared = 0;
static int failures = 0;

#define CASES 100
// The two answers a compression runs under, widemul.h's WIDEMUL_CONSTANT_TIME
// and WIDEMUL_NOT_STATED.
#define ANSWER_NATIVE 1
#define ANSWER_DECOMPOSED 2

// The value that names sha3_hw.c.
#ifdef __x86_64__
#define CPU_SHA3_HW (CH_CPU_PROBED | CH_CPU_BMI1 | CH_CPU_BMI2_ADX)
#else
#define CPU_SHA3_HW (CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA3)
#endif

// Whether a value names sha3_hw.c: the SHA-3 bit on arm64, and both BMI bits on x86-64.
static int names_hw(uint32_t cpu) {
#ifdef __x86_64__
    return (cpu & CH_CPU_BMI1) != 0 && (cpu & CH_CPU_BMI2_ADX) != 0;
#else
    return (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0;
#endif
}

#define VALUES_MAX 5
static uint32_t values[VALUES_MAX];
static size_t value_count;

static void expect_same(const char *what, int at, uint32_t cpu, const void *got, const void *want,
                        size_t n) {
    compared++;
    if (memcmp(got, want, n) != 0) {
        failures++;
        (void)fprintf(stderr,
                      "mlkem sha3 route equivalence: case %d under 0x%x: %s differ from the "
                      "ones under 0\n",
                      at, (unsigned)cpu, what);
    }
}

// The SHA-3 calls since the last check: all on the path the value names, and at least one. Then
// the counts start again.
static void expect_routes(const char *what, int at, uint32_t cpu) {
    const sha3_route_calls *got = &sha3_route_counted;
    int hw = names_hw(cpu);
    unsigned long taken = hw ? got->hw : got->portable;
    unsigned long left = hw ? got->portable : got->hw;
    compared++;
    if (taken == 0 || left != 0) {
        failures++;
        (void)fprintf(stderr,
                      "mlkem sha3 route equivalence: case %d, %s under 0x%x made %lu SHA-3 calls "
                      "on sha3.c and %lu on sha3_hw.c\n",
                      at, what, (unsigned)cpu, got->portable, got->hw);
    }
    sha3_route_counted = (sha3_route_calls){0, 0};
}

#ifdef CH_KECCAK_INSTRUCTIONS
// The threes of streams one expansion of the matrix starts: MLKEM_K rows of MLKEM_K / 3 threes,
// the fourth entry of an ML-KEM-1024 row on mlk_sample_ntt.
#define MATRIX_STARTS ((unsigned long)MLKEM_K * (MLKEM_K / 3))

// Whether a value samples the matrix on the three states: the SHA-3 bit or the EOR3 bit, written
// apart from keccak_neon.h's keccak_neon_runs_x3.
static int names_x3(uint32_t cpu) {
    return (cpu & (CH_CPU_CONSTANT_TIME_SHA3 | CH_CPU_CONSTANT_TIME_EOR3)) != 0;
}

// The calls of keccak_neon_shake256 a K-PKE call makes for its nonces, under a value that names
// the three states: one for each three of them and one for a last two. A last nonce alone runs on
// one state. Written apart from mlkem_noise.h's refill, so a change to its rule fails here.
static unsigned long noise_calls(unsigned nonces) {
    unsigned long calls = 0;
    for (unsigned left = nonces; left >= 2; left -= left < 3 ? left : 3) {
        calls++;
    }
    return calls;
}

// The calls into keccak_neon.c since the last check, for a call that draws nonces noise
// polynomials. Under a value that names the three states: MATRIX_STARTS threes and at least three
// permutations for each, and noise_calls(nonces) calls of keccak_neon_shake256, each of one
// permutation on the SVE2 form under CH_CPU_SVE2 without the SHA-3 bit, where the object holds
// it, on the form of EOR3 and plain NEON under the EOR3 bit otherwise, and on neither under the
// SHA-3 bit. Without such a value, none. No pair starts under either. Then the counts start again.
static void expect_form(const char *what, int at, uint32_t cpu, unsigned nonces) {
    const keccak_neon_calls *got = &keccak_neon_counted;
    unsigned long starts = names_x3(cpu) ? MATRIX_STARTS : 0;
    unsigned long streams = names_x3(cpu) ? noise_calls(nonces) : 0;
    unsigned long secret = (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0 ? 0 : streams;
    unsigned long sve2 = keccak_neon_count_on_sve2(cpu) ? secret : 0;
    unsigned long eor3 = secret - sve2;
    int wrong =
        got->starts != 0 || got->plain != 0 || got->sha3 != 0 || (starts == 0 && got->x3 != 0);
    compared++;
    if (got->starts_x3 != starts || wrong || got->x3 < 3 * starts || got->shake256 != streams ||
        got->x3_eor3 != eor3 || got->x3_sve2 != sve2) {
        failures++;
        (void)fprintf(stderr,
                      "mlkem sha3 route equivalence: case %d, %s under 0x%x started %lu threes "
                      "of streams, not %lu, ran %lu permutations of three states, and started "
                      "%lu pairs. It squeezed %lu threes of noise streams, not %lu, and ran %lu "
                      "permutations on EOR3 and plain NEON, not %lu, and %lu on SVE2, not %lu\n",
                      at, what, (unsigned)cpu, got->starts_x3, starts, got->x3, got->starts,
                      got->shake256, streams, got->x3_eor3, eor3, got->x3_sve2, sve2);
    }
    keccak_neon_counted = (keccak_neon_calls){0, 0, 0, 0, 0, 0, 0, 0};
}
#else
static void expect_form(const char *what, int at, uint32_t cpu, unsigned nonces) {
    (void)what;
    (void)at;
    (void)cpu;
    (void)nonces;
}
#endif

// The noise polynomials of a key generation, and of an encryption, which an encapsulation and a
// decapsulation each run once: FIPS 203 Algorithms 13 and 14.
#define KEYGEN_NONCES (2 * MLKEM_K)
#define ENCRYPT_NONCES (2 * MLKEM_K + 1)

// What the three calls write under one value. Index 0 holds the calls under 0.
typedef struct {
    uint8_t ek[MLKEM_EK_LEN];
    uint8_t dk[MLKEM_DK_LEN];
    uint8_t ct[MLKEM_CT_LEN];
    uint8_t ss[MLKEM_SS_LEN];
    uint8_t back[MLKEM_SS_LEN];
    int refused;
} written;

static written out[VALUES_MAX];

// Every third case changes one bit of its ciphertext, in a byte that moves on from case to
// case. Counters name the case and the byte: INV-23 keeps the division and modulo operators
// out of every file named for ML-KEM, this one too.
static int tampered_next = 0;
static size_t tampered_byte = 0;

// The three calls of one case under one value. A tampered case changes the same bit under each.
static void run_value(int at, uint32_t cpu, uint8_t widemul, int tampered, const uint8_t d[32],
                      const uint8_t z[32], const uint8_t m[32], written *w) {
    mlkem_keygen_derand(cpu, w->ek, w->dk, d, z);
    expect_routes("mlkem_keygen_derand", at, cpu);
    expect_form("mlkem_keygen_derand", at, cpu, KEYGEN_NONCES);
    w->refused = mlkem_encaps_derand(cpu, widemul, w->ct, w->ss, w->ek, m);
    expect_routes("mlkem_encaps_derand", at, cpu);
    expect_form("mlkem_encaps_derand", at, cpu, ENCRYPT_NONCES);
    if (tampered) {
        w->ct[tampered_byte] ^= 1;
    }
    mlkem_decaps(cpu, widemul, w->back, w->ct, w->dk);
    expect_routes("mlkem_decaps", at, cpu);
    expect_form("mlkem_decaps", at, cpu, ENCRYPT_NONCES);
}

static void one_case(int at) {
    uint8_t d[32];
    uint8_t z[32];
    uint8_t m[32];
    uint8_t widemul = (at & 1) != 0 ? ANSWER_NATIVE : ANSWER_DECOMPOSED;
    int tampered = at == tampered_next;
    rng_bytes(d, sizeof d);
    rng_bytes(z, sizeof z);
    rng_bytes(m, sizeof m);
    sha3_route_counted = (sha3_route_calls){0, 0};
    keccak_neon_counted = (keccak_neon_calls){0, 0, 0, 0, 0, 0, 0, 0};
    for (size_t v = 0; v < value_count; v++) {
        run_value(at, values[v], widemul, tampered, d, z, m, &out[v]);
    }
    for (size_t v = 1; v < value_count; v++) {
        uint32_t cpu = values[v];
        expect_same("the encapsulation keys", at, cpu, out[v].ek, out[0].ek, MLKEM_EK_LEN);
        expect_same("the decapsulation keys", at, cpu, out[v].dk, out[0].dk, MLKEM_DK_LEN);
        expect_same("the verdicts on the key", at, cpu, &out[v].refused, &out[0].refused,
                    sizeof out[0].refused);
        expect_same("the ciphertexts", at, cpu, out[v].ct, out[0].ct, MLKEM_CT_LEN);
        expect_same("the shared secrets", at, cpu, out[v].ss, out[0].ss, MLKEM_SS_LEN);
        expect_same("the secrets a decapsulation writes", at, cpu, out[v].back, out[0].back,
                    MLKEM_SS_LEN);
    }
    if (tampered) {
        tampered_next += 3;
        tampered_byte += 5;
        if (tampered_byte >= MLKEM_CT_LEN) {
            tampered_byte = 0;
        }
    }
}

// The names test/mlkem_noise_residue.h calls and prints: mlkem.h's rank calls, which run the copy
// for the four-way Keccak where the value holds CH_CPU_AVX2.
#define NOISE_RESIDUE_ENTRY(name) name
#define NOISE_RESIDUE_TEST "mlkem sha3 route equivalence"
#include "mlkem_noise_residue.h"

// Whether this CPU has the instructions sha3_hw.c runs: FEAT_SHA3 on arm64, and on x86-64 BMI1 and
// BMI2, which a value with CH_CPU_BMI1 and CH_CPU_BMI2_ADX states.
static int cpu_runs_sha3_hw(void) {
#ifdef __x86_64__
    return x86_cpu_has_bmi1_bmi2();
#else
    return cpu_has_sha3_instructions();
#endif
}

int main(void) {
    if (!cpu_runs_sha3_hw()) {
        if (hash_instructions_required()) {
            (void)fprintf(stderr, "mlkem sha3 route equivalence: this CPU lacks the instructions "
                                  "of sha3_hw.c, and CH_REQUIRE_HASH_INSTRUCTIONS is 1\n");
            return 1;
        }
        (void)printf("SKIP mlkem sha3 route equivalence: this CPU lacks the instructions of "
                     "sha3_hw.c\n");
        return 0;
    }
    values[value_count++] = 0;
    values[value_count++] = CH_CPU_PROBED;
    values[value_count++] = CPU_SHA3_HW;
#ifdef __aarch64__
    values[value_count++] = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_EOR3;
    values[value_count++] = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_EOR3 | CH_CPU_SVE2;
#endif
#ifdef __x86_64__
    if (x86_cpu_has_avx2()) {
        values[value_count++] = CH_CPU_PROBED | CH_CPU_AVX2;
        values[value_count++] = CPU_SHA3_HW | CH_CPU_AVX2;
    }
#endif
    for (int at = 0; at < CASES; at++) {
        one_case(at);
    }
    failures += noise_residue_check(CPU_SHA3_HW, rng_bytes);
    failures += noise_residue_check(CH_CPU_PROBED, rng_bytes);
#ifdef __aarch64__
    failures += noise_residue_check(CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_EOR3, rng_bytes);
#endif
    if (failures != 0) {
        (void)fprintf(stderr, "mlkem sha3 route equivalence: %d failure(s)\n", failures);
        return 1;
    }
    (void)printf("mlkem sha3 route equivalence: under %zu values, %lu values agree with the "
                 "calls under 0, and each SHA-3 call ran on the path its value names\n",
                 value_count, compared);
    return 0;
}

#endif // CH_KECCAK_INSTRUCTIONS || __x86_64__
