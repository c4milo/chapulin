// bin/keccak_neon_equiv_test: holds keccak_neon.c, an arm64 host object's multi-state Keccak,
// and the two samplers over it, mlkem_neon.c and mldsa_neon.c, to sha3.c, mlk_sample_ntt and
// mld_sample_ntt, the code CBMC proves (docs/decisions.md 198 and 343). It runs the checks of
// the two-way Keccak once for each form of its permutation: plain NEON, and the form on the
// SHA-3 instructions where the object holds it (CH_KECCAK_INSTRUCTIONS) and the CPU has them.
// It runs the checks of the three states, which every arm64 host object holds, where the CPU has
// the SHA-3 instructions, and under CH_CPU_SVE2 too where it also has SVE2 (docs/decisions.md 359).
//
// It also holds mlk_sample_groups_neon, the rejection step on NEON that mlk_sample_ntt and
// mlkem_neon.c run in an arm64 host object, to mlk_sample_groups, which CBMC proves
// (docs/decisions.md 342), through test/mlkem_rejection_cases.h: the count and the coefficients
// below it, for every pattern of kept and dropped candidates in each half of a step, candidates
// at 0, 1, q - 2, q - 1, q, q + 1, 4094 and 4095, from counts on both sides of 240, the last
// count at which a step runs, and on counts of groups that leave a tail; then random blocks. It
// computes each entry of mlkem_rejection_table.h by the rule the header states. It holds
// mld_sample_groups_neon, the step that mld_sample_ntt and mldsa_neon.c run on ML-DSA-87's A, to
// mld_sample_groups (docs/decisions.md 346), through test/mldsa_rejection_cases.h: every
// pattern of kept and dropped candidates in a step, from counts on both sides of 248, the last
// count at which a step runs, and on counts of groups that leave a tail; then random blocks.
//
// For random seeds it compares:
//
//   - the two SHAKE128 streams keccak_neon.c starts, ten blocks of each, the most a sampler
//     reads, with sha3.c's SHAKE128 over the same 34 bytes. Each case gives each state an
//     index pair of its own, drawn at random;
//   - the two forms of the permutation on two states of random lanes, all 25 lanes of each;
//   - each entry mlk_sample_ntt samples, a block a squeeze on NEON, for each row and column of
//     ML-KEM-768's and ML-KEM-1024's matrices, and each entry mld_sample_ntt samples for each of
//     ML-DSA-87's A, with the entry that mlk_sample_groups or mld_sample_groups gives from
//     sha3.c's stream one group at a time;
//   - in the pass of the three states: the three SHAKE128 streams keccak_neon.c starts, ten
//     blocks of each, with sha3.c's; keccak_neon_permute_x3 on three states of random lanes with
//     the plain form on each; each three entries mlk_sample_x3_neon samples, for each row and
//     each first entry of ML-KEM-768's and ML-KEM-1024's matrices and of their transposes, with
//     mlk_sample_ntt's; and each entry mld_sample_ntt_neon samples, one to three a call, from
//     each entry of ML-DSA-87's A in row order, calls that run on into the next row among them,
//     with mld_sample_ntt's, and the result each call returns (docs/decisions.md 354);
//   - in the pass of the three states, under the EOR3 bit, the SHA-3 bit and, on a CPU with SVE2,
//     the EOR3 bit with CH_CPU_SVE2: the three SHAKE256 streams keccak_neon_shake256 squeezes on
//     secret input, with sha3.c's SHAKE256 over the same bytes, for inputs of 0 to 135 bytes and
//     1 to 6 blocks (docs/decisions.md 309). Then it sets
//     every bit of v0 to v31, calls keccak_neon_shake256 and reads the registers back
//     (test/neon_registers.h): each word must hold zero, but the lower half of v8 to v15, which the
//     call restores to the caller's ones. It also searches the stack below the call for a byte that
//     depends on the secret (test/keccak_secret_residue.h).
//
// ML-KEM's sampler reads a fourth block of an entry's stream for about one entry in a hundred.
// The binary counts the entries its cases sample that need one, and fails if none did, so the
// cases run that path.
//
// On another architecture this binary says so and passes. On a CPU without the SHA-3
// instructions it runs the plain form alone, unless CH_REQUIRE_HASH_INSTRUCTIONS is 1
// (test/hash_instructions_cpu.h). On a CPU without SVE2 it skips the values with CH_CPU_SVE2,
// unless CH_REQUIRE_SVE2 is 1 (test/sve2_cpu.h).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hash_instructions_cpu.h"
#include "sha3.h"
#include "sve2_cpu.h"

#ifndef CH_CPU_RUNTIME
#error "bin/keccak_neon_equiv_test links a host object's Keccak sources: -DCH_CPU_RUNTIME"
#endif

#ifndef __aarch64__

int main(void) {
    (void)printf("SKIP keccak neon equivalence: an arm64 host object alone holds the two-way "
                 "Keccak (keccak_neon.h)\n");
    return 0;
}

#else

#include "keccak_neon.h"
#include "mldsa_neon.h"
#include "mldsa_poly.h"
#include "mlkem_neon.h"
#include "mlkem_poly.h"

#define STREAM_CASES 200
#define SAMPLE_CASES 40
// The value the three states run under in a session: the EOR3 bit, as on an Arm Neoverse N2.
#define CPU_X3 (CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_EOR3)
// The same with CH_CPU_SVE2, as an N2's caller states it too, under which the secret streams run
// keccak_neon_permute_x3_sve2 where the object holds it (docs/decisions.md 359).
#define CPU_X3_SVE2 (CPU_X3 | CH_CPU_SVE2)
// The most blocks of one stream a sampler reads: the tenth carries the last of
// mlk_sample_ntt's MLK_SAMPLE_GROUPS groups, and MLD_SAMPLE_BLOCKS is smaller.
#define STREAM_BLOCKS 10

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

static int failures = 0;
static unsigned long compared = 0;
// Whether this CPU runs SVE2, so the cases of the three states run under CPU_X3_SVE2 too.
static int sve2_present = 0;

static void check(int same, const char *what, uint32_t cpu) {
    compared++;
    if (!same) {
        failures++;
        (void)fprintf(stderr,
                      "keccak neon equivalence: %s differs from the portable path, "
                      "ch_cfg.cpu 0x%x\n",
                      what, (unsigned)cpu);
    }
}

static void shake128_entry(shake *s, const uint8_t seed[32], uint8_t x0, uint8_t x1) {
    const uint8_t index[2] = {x0, x1};
    shake128_init(s);
    shake_absorb(s, seed, 32);
    shake_absorb(s, index, 2);
}

#include "mlkem_rejection_table.h"
#define REJECTION_STEP mlk_sample_groups_neon
#define REJECTION_CHECK(same, what) check(same, what, 0)
#include "mlkem_rejection_cases.h"
#define MLD_REJECTION_STEP mld_sample_groups_neon
#define MLD_REJECTION_CHECK(same, what) check(same, what, 0)
#include "mldsa_rejection_cases.h"

// The two streams keccak_neon.c starts for seed and the index pairs, block by block, against
// sha3.c's.
static void compare_streams(uint32_t cpu, const uint8_t seed[32], const uint8_t x0[2],
                            const uint8_t x1[2]) {
    static uint8_t expected[2][STREAM_BLOCKS * SHAKE128_RATE];
    for (unsigned k = 0; k < 2; k++) {
        shake s;
        shake128_entry(&s, seed, x0[k], x1[k]);
        shake_squeeze(&s, expected[k], sizeof expected[k]);
    }
    keccak_x2 state;
    keccak_neon_shake128_start(&state, seed, x0, x1, cpu);
    for (unsigned block = 0; block < STREAM_BLOCKS; block++) {
        if (block > 0) {
            keccak_neon_permute_cpu(&state, cpu);
        }
        for (unsigned k = 0; k < 2; k++) {
            uint8_t got[SHAKE128_RATE];
            keccak_neon_block(got, &state, k);
            check(memcmp(got, expected[k] + (size_t)block * SHAKE128_RATE, SHAKE128_RATE) == 0,
                  "a block of a two-way SHAKE128 stream", cpu);
        }
    }
}

static void stream_cases(uint32_t cpu) {
    for (int c = 0; c < STREAM_CASES; c++) {
        uint8_t seed[32];
        uint8_t x0[2];
        uint8_t x1[2];
        rng_bytes(seed, sizeof seed);
        rng_bytes(x0, sizeof x0);
        rng_bytes(x1, sizeof x1);
        compare_streams(cpu, seed, x0, x1);
    }
}

// The two forms on the same two states of random lanes. A stream reads the 21 lanes of the
// rate, so this compares the four lanes of the capacity as well.
#ifdef CH_KECCAK_INSTRUCTIONS
static void compare_forms(void) {
    for (int c = 0; c < STREAM_CASES; c++) {
        keccak_x2 plain;
        rng_bytes((uint8_t *)(void *)plain.lane, sizeof plain.lane);
        keccak_x2 sha3 = plain;
        keccak_neon_permute(&plain);
        keccak_neon_permute_sha3(&sha3);
        check(memcmp(plain.lane, sha3.lane, sizeof plain.lane) == 0,
              "a permutation on the SHA-3 instructions", CH_CPU_CONSTANT_TIME_SHA3);
    }
}
#endif

static unsigned long fourth_block_entries = 0;

// The entry that mlk_sample_groups's rule gives into p: the stream sha3.c squeezes, run through
// mlk_sample_groups one group at a time until the entry holds 256 coefficients. Returns the
// bytes of the stream it read.
static size_t mlk_entry_portable(mlk_poly *p, const uint8_t seed[32], uint8_t x0, uint8_t x1) {
    shake s;
    unsigned j = 0;
    size_t read = 0;
    memset(p, 0, sizeof *p);
    shake128_entry(&s, seed, x0, x1);
    while (j < 256 && read < 3 * (size_t)MLK_SAMPLE_GROUPS) {
        uint8_t group[3];
        shake_squeeze(&s, group, sizeof group);
        j = mlk_sample_groups(p, j, group, 1);
        read += sizeof group;
    }
    return read;
}

// Each entry of the rank x rank matrix that seed expands to, as mlk_sample_ntt samples it,
// against the entry mlk_sample_groups's rule gives.
static void compare_mlkem(const uint8_t seed[32], unsigned rank) {
    for (unsigned i = 0; i < rank; i++) {
        for (unsigned j = 0; j < rank; j++) {
            mlk_poly want;
            mlk_poly portable;
            mlk_sample_ntt(0, &want, seed, (uint8_t)j, (uint8_t)i);
            size_t read = mlk_entry_portable(&portable, seed, (uint8_t)j, (uint8_t)i);
            check(memcmp(&want, &portable, sizeof want) == 0, "an entry mlk_sample_ntt samples", 0);
            if (read > 3 * (size_t)SHAKE128_RATE) {
                fourth_block_entries++;
            }
        }
    }
}

// Each entry of ML-DSA-87's A that rho expands to, as mld_sample_ntt samples it, against the
// entry that mld_sample_groups's rule gives from sha3.c's stream one group at a time, up to the
// MLD_SAMPLE_BLOCKS blocks of the cap. In this object mld_sample_ntt runs each block through
// mld_sample_groups_neon, so this holds the step in the sampler.
static void compare_mldsa_stream(const uint8_t rho[MLD_RHO_BYTES]) {
    for (unsigned i = 0; i < MLD_K; i++) {
        for (unsigned j = 0; j < MLD_L; j++) {
            mld_poly want;
            mld_poly portable;
            shake s;
            unsigned have = 0;
            memset(&want, 0, sizeof want);
            memset(&portable, 0, sizeof portable);
            int ok = mld_sample_ntt(&want, rho, (uint8_t)j, (uint8_t)i);
            shake128_entry(&s, rho, (uint8_t)j, (uint8_t)i);
            for (size_t g = 0; g < MLD_SAMPLE_BLOCKS * MLD_SAMPLE_BLOCK_GROUPS && have < MLD_N;
                 g++) {
                uint8_t group[3];
                shake_squeeze(&s, group, sizeof group);
                have = mld_sample_groups(&portable, have, group, 1);
            }
            check(memcmp(&want, &portable, sizeof want) == 0 && ok == (have == MLD_N),
                  "an entry mld_sample_ntt samples", 0);
        }
    }
}

// Each entry of A that seed expands to, sampled one to three a call from each entry in row order,
// so a call may run on from one row into the next (docs/decisions.md 354): three on the three
// states, which need the SHA-3 instructions, so cases_x3 alone calls this. Each entry is held to
// mld_sample_ntt at its own row and column, which the test steps itself.
static void compare_mldsa(uint32_t cpu, const uint8_t rho[MLD_RHO_BYTES]) {
    for (unsigned at = 0; at < MLD_ENTRIES; at++) {
        for (unsigned count = 1; count <= MLD_NEON_ENTRIES && at + count <= MLD_ENTRIES; count++) {
            mld_poly got[MLD_NEON_ENTRIES];
            int ok = mld_sample_ntt_neon(cpu, got, rho, at / MLD_L, at % MLD_L, count);
            int want_ok = 1;
            for (unsigned k = 0; k < count; k++) {
                mld_poly want;
                unsigned entry = at + k;
                want_ok &=
                    mld_sample_ntt(&want, rho, (uint8_t)(entry % MLD_L), (uint8_t)(entry / MLD_L));
                check(memcmp(&got[k], &want, sizeof want) == 0, "an entry of ML-DSA-87's A", cpu);
            }
            check(ok == want_ok, "the result of mld_sample_ntt_neon", cpu);
        }
    }
}

static void sample_cases(uint32_t cpu) {
    for (int c = 0; c < SAMPLE_CASES; c++) {
        uint8_t seed[32];
        rng_bytes(seed, sizeof seed);
        if (cpu == 0) {
            compare_mlkem(seed, 3);
            compare_mlkem(seed, 4);
            compare_mldsa_stream(seed);
        }
    }
}

#include "keccak_neon_x3_cases.h"

#include "keccak_neon_secret_cases.h"

static void run_form(uint32_t cpu) {
    stream_cases(cpu);
    sample_cases(cpu);
}

// Whether the SHA-3 instructions run here: 1 where they do, 0 where the binary skips their
// checks, and -1 where they must run and cannot.
static int sha3_instructions_run(void) {
    if (cpu_has_sha3_instructions()) {
        return 1;
    }
    return hash_instructions_required() ? -1 : 0;
}

// The checks of the forms on the SHA-3 instructions: the three states in every arm64 host
// object, and the two-way form where the object holds it.
static void instruction_cases(void) {
    cases_x3();
    secret_cases();
#ifdef CH_KECCAK_INSTRUCTIONS
    run_form(CH_CPU_CONSTANT_TIME_SHA3);
    compare_forms();
#else
    (void)printf("SKIP keccak neon equivalence: the two-way form on the SHA-3 instructions, "
                 "which clang alone compiles\n");
#endif
}

int main(void) {
    int sha3 = sha3_instructions_run();
    if (sha3 < 0) {
        (void)fprintf(stderr, "keccak neon equivalence: the SHA-3 instructions cannot run here, "
                              "and CH_REQUIRE_HASH_INSTRUCTIONS is 1\n");
        return 1;
    }
    sve2_present = cpu_has_sve2();
    if (!sve2_present && sve2_required()) {
        (void)fprintf(stderr, "keccak neon equivalence: this CPU lacks SVE2, and CH_REQUIRE_SVE2 "
                              "is 1\n");
        return 1;
    }
    if (!sve2_present) {
        (void)printf("SKIP keccak neon equivalence: the three states under CH_CPU_SVE2, whose "
                     "form runs SVE2 instructions this CPU lacks\n");
    }
    table_cases();
    block_cases();
    rejection_cases();
    mld_rejection_patterns();
    mld_rejection_random();
    run_form(0);
    if (sha3 == 1) {
        instruction_cases();
    } else {
        (void)printf("SKIP keccak neon equivalence: the forms on the SHA-3 instructions, which "
                     "this CPU lacks\n");
    }
    if (fourth_block_entries == 0) {
        failures++;
        (void)fprintf(stderr, "keccak neon equivalence: no ML-KEM entry read a fourth block\n");
    }
    if (failures != 0) {
        (void)fprintf(stderr, "keccak neon equivalence: %d failure(s)\n", failures);
        return 1;
    }
    (void)printf("keccak neon equivalence: %lu values agree with sha3.c, mlk_sample_groups, "
                 "mld_sample_groups, mlk_sample_ntt and mld_sample_ntt, %lu ML-KEM entries "
                 "read a fourth block\n",
                 compared, fourth_block_entries);
    return 0;
}

#endif // __aarch64__
