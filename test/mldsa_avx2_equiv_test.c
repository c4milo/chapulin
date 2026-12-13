// bin/mldsa_avx2_equiv_test: holds mldsa_avx2.c, an x86-64 host object's
// sampler of ML-DSA-87's matrix A on several Keccak states, to
// mld_sample_ntt, the code CBMC proves (docs/decisions.md 178).
// bin/mlkem_avx2_equiv_test holds the four-way Keccak to sha3.c. The
// four-way Keccak has two forms, keccak_avx2.c's and keccak_avx512.c's,
// which keccak_avx2.h picks on CH_CPU_AVX512 (docs/decisions.md 311), and
// the sampler runs keccak_avx512.c's eight-way Keccak under that bit
// (docs/decisions.md 318). Each check below runs under each form the CPU
// runs: a value with CH_CPU_AVX2, and one with CH_CPU_AVX512 beside it
// where the CPU has what that bit names (test/x86_kernels_cpu.h).
//
// It compares each entry of mldsa_rejection_table.h with the rule the
// header states, and mld_sample_groups_avx2, the rejection step, with
// mld_sample_groups: every pattern of kept and dropped candidates in a
// step, from counts on each side of the last count a step of eight takes,
// and random blocks (docs/decisions.md 314). For random seeds rho it
// compares:
//
//   - each entry mld_sample_ntt_avx2 samples, for every row i, every first
//     entry and every count a call takes, with the entry mld_sample_ntt
//     samples, coefficient for coefficient, and the two results;
//   - mldsa87_keygen_cpu, mldsa87_sign_cpu and mldsa87_verify_cpu under
//     each value the bits CH_CPU_AVX2 and CH_CPU_CONSTANT_TIME_MULTIPLY
//     make beside CH_CPU_PROBED, and each value with CH_CPU_AVX2 with
//     CH_CPU_AVX512 beside it, with the calls that take no value: the
//     keys, the signature, the verdict, and the verdict on the signature
//     with one bit changed. Under CH_CPU_AVX2 the signer squeezes y, s1
//     and s2 four streams at a time (docs/decisions.md 309);
//   - the four SHAKE256 streams keccak_avx2_shake256 squeezes on secret
//     input, with sha3.c's SHAKE256 over the same bytes, for inputs of 0
//     to 135 bytes and 1 to 6 blocks. Then it sets every bit of ymm0 to
//     ymm15, calls keccak_avx2_shake256 and reads the sixteen registers
//     back (test/avx2_registers.h): each word must hold zero. Under the
//     AVX-512VL form it does the same for zmm0 to zmm31 and k1 to k7
//     (test/avx512_registers.h). It also searches the stack below the call
//     for a byte that depends on the secret (test/keccak_secret_residue.h).
//
// Four SHAKE128 blocks hold 224 groups, fewer than 256, so every entry
// reads a fifth block, and the loop that permutes the four states runs
// in every call. An entry needs a sixth block when more than 24 of its
// 280 groups fall at or above q, which is far too rare for a test to
// reach: no case here reads one.
//
// On another architecture this binary says so and passes. On an x86-64 CPU
// without AVX2 it skips, unless CH_REQUIRE_X86_KERNELS is 1
// (test/x86_kernels_cpu.h), which CI's x86-64 kernel job sets. On one
// without what CH_CPU_AVX512 names it skips the AVX-512VL form, unless
// CH_REQUIRE_AVX512 is 1, which the nightly's job under Intel SDE sets.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "x86_kernels_cpu.h"

#if !defined(CH_CPU_RUNTIME) || !defined(CH_MLDSA_SIGN_TEST)
#error                                                                                             \
    "bin/mldsa_avx2_equiv_test links a host object's signer: -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#ifndef __x86_64__

int main(void) {
    (void)printf("SKIP mldsa avx2 equivalence: an x86-64 host object alone holds the four-way "
                 "sampler (mldsa_avx2.h)\n");
    return 0;
}

#else

#include "avx2_registers.h"
#include "avx512_registers.h"
#include "keccak_avx2.h"
#include "keccak_secret_residue.h"
#include "mldsa.h"
#include "mldsa_avx2.h"
#include "mldsa_poly.h"
#include "mldsa_rejection_table.h"
#include "mldsa_signer.h"
#include "sha3.h"

#define SAMPLE_CASES 40
#define SIGN_CASES 8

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

// The ch_cfg.cpu value of each form of the four-way Keccak the CPU runs:
// keccak_avx2.c's, then keccak_avx512.c's where the CPU has what
// CH_CPU_AVX512 names. main fills it.
static uint32_t form_values[2];
static unsigned form_count = 0;

static void check(int same, const char *what) {
    compared++;
    if (!same) {
        failures++;
        (void)fprintf(stderr, "mldsa avx2 equivalence: %s differs from the portable path\n", what);
    }
}

// Every call the callers can make for row i of the matrix rho expands to,
// under the form cpu picks.
static void compare_row(uint32_t cpu, const uint8_t rho[MLD_RHO_BYTES], unsigned i) {
    for (unsigned first = 0; first < MLD_L; first++) {
        unsigned most = MLD_L - first < MLD_AVX2_ENTRIES ? MLD_L - first : MLD_AVX2_ENTRIES;
        for (unsigned count = 1; count <= most; count++) {
            mld_poly room[MLD_AVX2_ENTRIES];
            int sampled = mld_sample_ntt_avx2(room, rho, i, first, count, cpu);
            check(sampled == 1, "mld_sample_ntt_avx2's result");
            for (unsigned k = 0; k < count; k++) {
                mld_poly want;
                int want_sampled = mld_sample_ntt(&want, rho, (uint8_t)(first + k), (uint8_t)i);
                check(want_sampled == 1 && memcmp(&want, &room[k], sizeof want) == 0,
                      "an entry of A");
            }
        }
    }
}

static void sample_cases(void) {
    for (int c = 0; c < SAMPLE_CASES; c++) {
        uint8_t rho[MLD_RHO_BYTES];
        rng_bytes(rho, sizeof rho);
        for (unsigned i = 0; i < MLD_K; i++) {
            for (unsigned f = 0; f < form_count; f++) {
                compare_row(form_values[f], rho, i);
            }
        }
    }
}

// A group's three bytes: a random value below q where kept is 1, and a
// random value from q to 2^23 - 1 where it is 0. Bit 23, which
// CoeffFromThreeBytes drops, is random in both.
static void put_group(uint8_t *buf, size_t group, int kept) {
    uint8_t r[4];
    rng_bytes(r, sizeof r);
    uint32_t random = (uint32_t)r[0] | (uint32_t)r[1] << 8 | (uint32_t)r[2] << 16;
    uint32_t span = kept ? MLD_Q : (1U << 23) - MLD_Q;
    uint32_t value = (kept ? 0 : MLD_Q) + random % span;
    buf[3 * group] = (uint8_t)value;
    buf[3 * group + 1] = (uint8_t)(value >> 8);
    buf[3 * group + 2] = (uint8_t)((value >> 16) | (r[3] & 0x80U));
}

// mld_sample_groups_avx2 against mld_sample_groups over groups groups at
// buf, from count j. Both start from the same random coefficients, and
// each must give the same count and the same coefficients below it.
static void compare_rejection(const uint8_t *buf, size_t groups, unsigned j) {
    mld_poly portable;
    mld_poly vector;
    rng_bytes((uint8_t *)portable.coeffs, sizeof portable.coeffs);
    vector = portable;
    unsigned count = mld_sample_groups(&portable, j, buf, groups);
    unsigned count_avx2 = mld_sample_groups_avx2(&vector, j, buf, groups);
    check(count == count_avx2 &&
              memcmp(portable.coeffs, vector.coeffs, sizeof portable.coeffs[0] * count) == 0,
          "the rejection step on AVX2");
}

// The first count at which the AVX2 step stops, MLD_N - 8 + 1, is the
// boundary: 248 runs a step of eight groups and 249 none.
#define START_CASES 13
static const unsigned STARTS[START_CASES] = {0,   1,   2,   100, 224, 239, 240,
                                             247, 248, 249, 250, 255, 256};
#define GROUP_CASES 11
static const size_t GROUP_COUNTS[GROUP_CASES] = {0, 1, 7, 8, 9, 15, 16, 17, 48, 55, 56};

// The groups that the rejection cases hand to the step.
static uint8_t rejection_buf[3 * MLD_SAMPLE_BLOCK_GROUPS];

// Every pattern of kept and dropped candidates in a step: step s of mask m
// keeps candidate k where bit k of m + 37 s is set, so each mask meets
// others in one block. Each pattern runs from every count in STARTS on
// every count of groups in GROUP_COUNTS.
static void rejection_patterns(void) {
    for (unsigned mask = 0; mask < 256; mask++) {
        for (size_t step = 0; step < MLD_SAMPLE_BLOCK_GROUPS / 8; step++) {
            unsigned kept = (mask + 37 * (unsigned)step) & 0xffU;
            for (unsigned k = 0; k < 8; k++) {
                put_group(rejection_buf, 8 * step + k, (int)((kept >> k) & 1U));
            }
        }
        for (size_t s = 0; s < START_CASES; s++) {
            for (size_t g = 0; g < GROUP_CASES; g++) {
                compare_rejection(rejection_buf, GROUP_COUNTS[g], STARTS[s]);
            }
        }
    }
}

// Random blocks of 56 groups, as the row sampler hands over, from random
// counts, and blocks of groups that are each kept with a probability of
// one half.
static void rejection_random(void) {
    for (int c = 0; c < 8000; c++) {
        uint8_t start;
        rng_bytes(&start, 1);
        if (c < 4000) {
            rng_bytes(rejection_buf, sizeof rejection_buf);
        } else {
            for (size_t g = 0; g < MLD_SAMPLE_BLOCK_GROUPS; g++) {
                uint8_t coin;
                rng_bytes(&coin, 1);
                put_group(rejection_buf, g, coin & 1);
            }
        }
        compare_rejection(rejection_buf, MLD_SAMPLE_BLOCK_GROUPS, start);
    }
}

// Each entry of mldsa_rejection_table.h against the rule its comment
// states: the index of each kept candidate in turn, then 0, and the count
// of set bits.
static void table_cases(void) {
    for (unsigned mask = 0; mask < 256; mask++) {
        uint8_t order[8] = {0};
        size_t kept = 0;
        for (unsigned k = 0; k < 8; k++) {
            if ((mask >> k) & 1U) {
                order[kept] = (uint8_t)k;
                kept++;
            }
        }
        check(memcmp(order, MLD_REJECTION_ORDER[mask], sizeof order) == 0 &&
                  kept == MLD_REJECTION_COUNT[mask],
              "an entry of mldsa_rejection_table.h");
    }
}

static uint8_t sk[MLDSA87_SK_LEN];
static uint8_t pk[MLDSA87_PK_LEN];
static uint8_t sk_cpu[MLDSA87_SK_LEN];
static uint8_t pk_cpu[MLDSA87_PK_LEN];
static uint8_t sig[MLDSA87_SIG_LEN];
static uint8_t sig_cpu[MLDSA87_SIG_LEN];

// One key, one signature and its verification under cpu, against the
// calls that take no value.
static void compare_calls(uint32_t cpu, const uint8_t seed[MLDSA87_SEED_LEN],
                          const uint8_t rnd[MLDSA87_RND_LEN], const uint8_t msg[32]) {
    check(mldsa87_keygen(sk, pk, seed) == 1 && mldsa87_keygen_cpu(cpu, sk_cpu, pk_cpu, seed) == 1,
          "the key generation's result");
    check(memcmp(sk, sk_cpu, sizeof sk) == 0 && memcmp(pk, pk_cpu, sizeof pk) == 0, "the keys");
    check(mldsa87_sign(sig, sk, sizeof sk, pk, sizeof pk, msg, 32, NULL, 0, rnd) == 1 &&
              mldsa87_sign_cpu(cpu, sig_cpu, sk, sizeof sk, pk, sizeof pk, msg, 32, NULL, 0, rnd) ==
                  1,
          "the signature's result");
    check(memcmp(sig, sig_cpu, sizeof sig) == 0, "the signature");
    check(mldsa87_verify_cpu(cpu, pk, sizeof pk, msg, 32, NULL, 0, sig, sizeof sig) == 1,
          "the verdict on the signature");
    sig[msg[0] % MLDSA87_SIG_LEN] ^= 0x01;
    check(mldsa87_verify_cpu(cpu, pk, sizeof pk, msg, 32, NULL, 0, sig, sizeof sig) == 0,
          "the verdict on a changed signature");
}

static void sign_cases(void) {
    const uint32_t values[6] = {
        CH_CPU_PROBED | CH_CPU_AVX2 | CH_CPU_CONSTANT_TIME_MULTIPLY,
        CH_CPU_PROBED | CH_CPU_AVX2,
        CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY,
        CH_CPU_PROBED,
        CH_CPU_PROBED | CH_CPU_AVX2 | CH_CPU_AVX512 | CH_CPU_CONSTANT_TIME_MULTIPLY,
        CH_CPU_PROBED | CH_CPU_AVX2 | CH_CPU_AVX512,
    };
    unsigned value_count = form_count == 2 ? 6 : 4;
    for (int c = 0; c < SIGN_CASES; c++) {
        uint8_t seed[MLDSA87_SEED_LEN];
        uint8_t rnd[MLDSA87_RND_LEN];
        uint8_t msg[32];
        rng_bytes(seed, sizeof seed);
        rng_bytes(rnd, sizeof rnd);
        rng_bytes(msg, sizeof msg);
        for (unsigned v = 0; v < value_count; v++) {
            compare_calls(values[v], seed, rnd, msg);
        }
    }
}

// The secret streams keccak_avx2_shake256 squeezes, against sha3.c's
// SHAKE256 over the same bytes. Every fourth case gives all four states the
// same input.
#define SECRET_CASES 100
#define SECRET_BLOCKS_MAX 6

static void secret_stream_cases(void) {
    static uint8_t input[4][SHAKE256_RATE];
    static uint8_t expected[4][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    static uint8_t got[4][SECRET_BLOCKS_MAX * SHAKE256_RATE];
    for (int c = 0; c < SECRET_CASES; c++) {
        uint8_t draw[2];
        rng_bytes(draw, sizeof draw);
        size_t n = draw[0] % SHAKE256_RATE;
        size_t blocks = 1 + (size_t)draw[1] % SECRET_BLOCKS_MAX;
        for (unsigned k = 0; k < 4; k++) {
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
        uint8_t *out[4] = {got[0], got[1], got[2], got[3]};
        const uint8_t *in[4] = {input[0], input[1], input[2], input[3]};
        for (unsigned f = 0; f < form_count; f++) {
            memset(got, 0, sizeof got);
            keccak_avx2_shake256(out, blocks, in, n, form_values[f]);
            for (unsigned k = 0; k < 4; k++) {
                check(memcmp(got[k], expected[k], blocks * SHAKE256_RATE) == 0,
                      "a SHAKE256 stream of keccak_avx2_shake256");
            }
        }
    }
}

// keccak_avx2_shake256 under keccak_avx2.c's form through
// test/avx2_registers.h's block, after the block with no call. The
// sanitizer lane skips the read, as test/sha2_equiv_residue512_avx2.h
// states why.
static void secret_registers(void) {
    static uint8_t input[4][66];
    static uint8_t got[4][5 * SHAKE256_RATE];
    static uint8_t *out[4] = {got[0], got[1], got[2], got[3]};
    static const uint8_t *in[4] = {input[0], input[1], input[2], input[3]};
    rng_bytes(input[0], sizeof input);
    size_t at = 0;
    avx2_call c = {
        NULL, {0, 0, 0, 0, 0, 0}
    };
    avx2_set_call_store(&c, 0);
    compared++;
    if (!avx2_registers_hold(UINT64_MAX, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa avx2 equivalence: registers: the block of assembly left ymm%zu word "
                      "%zu unset, so it tests nothing\n",
                      at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS);
        return;
    }
#ifdef TEST_ADDRESS_SANITIZER
    (void)printf("SKIP mldsa avx2 equivalence, the registers after keccak_avx2_shake256: this "
                 "binary runs under AddressSanitizer, whose code at a return writes a vector "
                 "register after VZEROALL\n");
    return;
#endif
    c = (avx2_call){
        (avx2_function)keccak_avx2_shake256,
        {(uintptr_t)out, 5, (uintptr_t)in, sizeof input[0], form_values[0], 0}
    };
    avx2_set_call_store(&c, 0);
    compared++;
    if (!avx2_registers_hold(0, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa avx2 equivalence: registers: ymm%zu word %zu holds 0x%016llx after "
                      "keccak_avx2_shake256\n",
                      at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS,
                      (unsigned long long)avx2_register_word(at));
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

// Two sets of secret inputs for test/keccak_secret_residue.h, four states
// each.
static uint8_t residue_input[2][4][66];
// The set a run takes, copied here, so the pointers the call takes are the same in each run.
static uint8_t residue_live[4][66];
static uint8_t residue_out[4][5 * SHAKE256_RATE];
// The value of the form under test.
static uint32_t residue_cpu;

static __attribute__((noinline)) void residue_load(int which) {
    memcpy(residue_live, residue_input[which], sizeof residue_live);
}

static __attribute__((noinline)) void residue_entry(void) {
    uint8_t *out[4] = {residue_out[0], residue_out[1], residue_out[2], residue_out[3]};
    const uint8_t *in[4] = {residue_live[0], residue_live[1], residue_live[2], residue_live[3]};
    keccak_avx2_shake256(out, 5, in, sizeof residue_input[0][0], residue_cpu);
}

static __attribute__((noinline)) void residue_body_on_frame(void) {
    uint8_t *out[4] = {residue_out[0], residue_out[1], residue_out[2], residue_out[3]};
    const uint8_t *in[4] = {residue_live[0], residue_live[1], residue_live[2], residue_live[3]};
    keccak_x4 state;
    keccak_avx2_shake256_squeeze(&state, out, 5, in, sizeof residue_input[0][0], residue_cpu);
}

static __attribute__((noinline)) void residue_body(void) {
    uint8_t *out[4] = {residue_out[0], residue_out[1], residue_out[2], residue_out[3]};
    const uint8_t *in[4] = {residue_live[0], residue_live[1], residue_live[2], residue_live[3]};
    static keccak_x4 state;
    keccak_avx2_shake256_squeeze(&state, out, 5, in, sizeof residue_input[0][0], residue_cpu);
}

static void secret_stack(void) {
    static const char *const names[2] = {
        "mldsa avx2 equivalence: keccak_avx2_shake256",
        "mldsa avx2 equivalence: keccak_avx2_shake256 under CH_CPU_AVX512",
    };
    rng_bytes(residue_input[0][0], sizeof residue_input);
    for (unsigned f = 0; f < form_count; f++) {
        residue_cpu = form_values[f];
        compared++;
        failures +=
            secret_residue_check(names[f], residue_load, residue_entry, residue_body_on_frame,
                                 residue_body, KECCAK_AVX2_BELOW_LEN);
    }
}

int main(void) {
    if (!x86_cpu_has_avx2()) {
        if (x86_kernels_required()) {
            (void)fprintf(stderr, "mldsa avx2 equivalence: this CPU lacks AVX2, and "
                                  "CH_REQUIRE_X86_KERNELS is 1\n");
            return 1;
        }
        (void)printf("SKIP mldsa avx2 equivalence: this CPU lacks AVX2\n");
        return 0;
    }
    table_cases();
    rejection_patterns();
    rejection_random();
    form_values[form_count++] = CH_CPU_PROBED | CH_CPU_AVX2;
    if (x86_cpu_has_avx512()) {
        form_values[form_count++] = CH_CPU_PROBED | CH_CPU_AVX2 | CH_CPU_AVX512;
    } else if (x86_avx512_required()) {
        (void)fprintf(stderr, "mldsa avx2 equivalence: this CPU lacks what CH_CPU_AVX512 names, "
                              "and CH_REQUIRE_AVX512 is 1\n");
        return 1;
    } else {
        (void)printf("SKIP mldsa avx2 equivalence, the AVX-512VL form: this CPU lacks what "
                     "CH_CPU_AVX512 names\n");
    }
    sample_cases();
    sign_cases();
    secret_stream_cases();
    secret_registers();
    if (form_count == 2) {
        secret_registers_avx512();
    }
    secret_stack();
    if (failures != 0) {
        (void)fprintf(stderr, "mldsa avx2 equivalence: %d of %lu comparisons differ\n", failures,
                      compared);
        return 1;
    }
    (void)printf("mldsa avx2 equivalence: %lu comparisons of the four-way sampler, the keys, the "
                 "signatures and the verdicts under %u forms of the four-way Keccak match the "
                 "portable path\n",
                 compared, form_count);
    return 0;
}

#endif // __x86_64__
