// The calls test/mldsa_runtime_test.c requires of ML-DSA-87's signer for its secret streams of y,
// s1 and s2, on the multi-state Keccak (docs/decisions.md 309), apart from the test's other
// counts. keccak_neon_count.h and mldsa_avx2_count.h give the counts it reads.
#ifndef CH_TEST_MLDSA_STREAM_COUNT_H
#define CH_TEST_MLDSA_STREAM_COUNT_H

#include <stdint.h>
#include <stdio.h>

#include "cpu_cfg.h"
#include "keccak_neon_count.h"
#include "mldsa_avx2_count.h"
#include "mldsa_poly.h"

#ifdef __aarch64__
// Whether A runs on the three states for cpu, written apart from
// keccak_neon_runs_x3: under either bit that states FEAT_SHA3, in an object
// that gcc or clang compiled (docs/decisions.md 343).
static int neon_x3_expected(uint32_t cpu) {
    return (cpu & (CH_CPU_CONSTANT_TIME_SHA3 | CH_CPU_CONSTANT_TIME_EOR3)) != 0;
}
#endif

// The starts that the states make for the eight rows of A: one start of four streams for
// entries 0 to 3 and one start of three for entries 4 to 6 in each row (docs/decisions.md 352).
#define NEON_ROW_STARTS ((unsigned long)MLD_K)

// Whether rows rows of A made rows times NEON_ROW_STARTS starts of four streams and as many
// starts of three on arm64 where neon_x3_expected names the multi-state Keccak, each start
// with at least one permutation, and no start and no permutation of three or four elsewhere.
// No row starts a pair of streams or runs a permutation of a pair. It prints the row where
// they did not.
static int mldsa_neon_rows_match(const char *row, uint32_t cpu, unsigned long rows) {
    const keccak_neon_calls *got = &keccak_neon_counted;
#ifdef __aarch64__
    const unsigned long starts = (unsigned long)neon_x3_expected(cpu) * rows * NEON_ROW_STARTS;
    const int permuted =
        starts == 0 ? got->x3 == 0 && got->x4 == 0 : got->x3 >= starts && got->x4 >= starts;
#else
    const unsigned long starts = 0 * rows;
    const int permuted = got->x3 == 0 && got->x4 == 0;
#endif
    int match = got->starts_x3 == starts && got->starts_x4 == starts && permuted &&
                got->starts == 0 && got->plain == 0 && got->sha3 == 0;
    if (!match) {
        (void)fprintf(stderr,
                      "mldsa runtime: %s under 0x%x started %lu threes and %lu fours of streams "
                      "and ran %lu permutations of three and %lu of four, not %lu starts of "
                      "each, and started %lu pairs and ran %lu and %lu permutations of a pair, "
                      "not 0\n",
                      row, (unsigned)cpu, got->starts_x3, got->starts_x4, got->x3, got->x4, starts,
                      got->starts, got->plain, got->sha3);
    }
    return match;
}

#if defined(__x86_64__) || defined(__aarch64__)
// The signer's secret streams (docs/decisions.md 309): key generation
// squeezes the seven of s1 and the eight of s2, and each round the seven
// of y once, in mlds_commit (docs/decisions.md 313). A group of
// STREAM_STATES streams, or of fewer but more than one, takes one call of
// the multi-state kernel; a group of one runs mlds_expand_mask or
// mlds_sample_eta on one state. On arm64 a group of four takes
// keccak_neon_shake256_x4, and a group of three keccak_neon_shake256
// (docs/decisions.md 352).
#ifdef __x86_64__
#define STREAM_STATES 8UL
#else
#define STREAM_STATES 4UL
#endif

static unsigned long stream_calls_of(unsigned long n) {
    return n / STREAM_STATES + (n % STREAM_STATES > 1);
}

static unsigned long streams_of(unsigned long n) {
    return n - (n % STREAM_STATES == 1);
}

// Whether the signer squeezes its secret streams on the multi-state kernel
// for cpu, written apart from mlds_wide_streams_run: on x86-64 under
// CH_CPU_AVX2, and on arm64 on the four and three states, where A runs on
// them (docs/decisions.md 347 and 352).
static int streams_expected(uint32_t cpu) {
#ifdef __x86_64__
    return (cpu & CH_CPU_AVX2) != 0;
#else
    return neon_x3_expected(cpu);
#endif
}

#ifdef __aarch64__
// Whether the secret streams ran the form of the multi-state Keccak that
// cpu states the timing of, written apart from keccak_neon_x3_on_sha3: on
// the four SHA-3 instructions under CH_CPU_CONSTANT_TIME_SHA3, so no
// permutation of three or four states on EOR3 and plain NEON, and under
// CH_CPU_CONSTANT_TIME_EOR3 alone on EOR3 and plain NEON, at least one
// permutation for each call. A is public and runs on the SHA-3
// instructions under either bit.
static unsigned long neon_eor3_permutations(void) {
    return keccak_neon_counted.x3_eor3 + keccak_neon_counted.x4_eor3;
}

static int neon_form_matches(uint32_t cpu, unsigned long calls) {
    if ((cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0 || calls == 0) {
        return neon_eor3_permutations() == 0;
    }
    return neon_eor3_permutations() >= calls;
}
#endif

// Whether keygens key generations and rounds rounds of the signer made the
// calls of the multi-state kernel for their secret streams that cpu names,
// and on x86-64, where the stand-in counts them, the streams. It prints the
// row where they did not.
static int mldsa_streams_match(const char *row, uint32_t cpu, unsigned long keygens,
                               unsigned long rounds) {
    unsigned long run = (unsigned long)streams_expected(cpu);
    unsigned long calls = run * (keygens * (stream_calls_of(MLD_L) + stream_calls_of(MLD_K)) +
                                 rounds * stream_calls_of(MLD_L));
    unsigned long streams =
        run * (keygens * (streams_of(MLD_L) + streams_of(MLD_K)) + rounds * streams_of(MLD_L));
#ifdef __x86_64__
    unsigned long got_calls = mldsa_avx2_counted.stream_calls;
    unsigned long got_streams = mldsa_avx2_counted.streams;
    int match = got_calls == calls && got_streams == streams;
#else
    // The multi-state stand-in counts the calls and the forms, and not the streams.
    unsigned long got_calls = keccak_neon_counted.shake256 + keccak_neon_counted.shake256_x4;
    unsigned long got_streams = streams;
    int match = got_calls == calls;
    if (!neon_form_matches(cpu, calls)) {
        match = 0;
        (void)fprintf(stderr,
                      "mldsa runtime: %s under 0x%x ran %lu permutations of three or four on "
                      "EOR3 and plain NEON for %lu calls\n",
                      row, (unsigned)cpu, neon_eor3_permutations(), calls);
    }
#endif
    if (!match) {
        (void)fprintf(stderr,
                      "mldsa runtime: %s under 0x%x made %lu calls of the multi-state kernel for "
                      "%lu secret streams, not %lu for %lu\n",
                      row, (unsigned)cpu, got_calls, got_streams, calls, streams);
    }
    return match;
}
#else
// No multi-state kernel exists on another architecture, and no stand-in counts one.
static int mldsa_streams_match(const char *row, uint32_t cpu, unsigned long keygens,
                               unsigned long rounds) {
    (void)row;
    (void)cpu;
    (void)keygens;
    (void)rounds;
    return 1;
}
#endif

#endif
