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
// Whether the two-way Keccak runs on the SHA-3 instructions for cpu,
// written apart from keccak_neon_runs_sha3.
static int neon_sha3_expected(uint32_t cpu) {
#ifdef CH_KECCAK_INSTRUCTIONS
    return (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0;
#else
    (void)cpu;
    return 0;
#endif
}
#endif

#if defined(__x86_64__) || defined(__aarch64__)
// The signer's secret streams (docs/decisions.md 309): key generation
// squeezes the seven of s1 and the eight of s2, and each round the seven
// of y twice, once in mlds_commit and once in mlds_response. A group of
// STREAM_STATES streams, or of fewer but more than one, takes one call of
// the multi-state kernel; a group of one runs mlds_expand_mask or
// mlds_sample_eta on one state.
#ifdef __x86_64__
#define STREAM_STATES 4UL
#else
#define STREAM_STATES 2UL
#endif

static unsigned long stream_calls_of(unsigned long n) {
    return n / STREAM_STATES + (n % STREAM_STATES > 1);
}

static unsigned long streams_of(unsigned long n) {
    return n - (n % STREAM_STATES == 1);
}

// Whether the signer squeezes its secret streams on the multi-state kernel
// for cpu, written apart from mlds_wide_streams_run: on x86-64 under
// CH_CPU_AVX2, and on arm64 where the two-way Keccak runs on the SHA-3
// instructions.
static int streams_expected(uint32_t cpu) {
#ifdef __x86_64__
    return (cpu & CH_CPU_AVX2) != 0;
#else
    return neon_sha3_expected(cpu);
#endif
}

// Whether keygens key generations and rounds rounds of the signer made the
// calls of the multi-state kernel for their secret streams that cpu names,
// and on x86-64, where the stand-in counts them, the streams. It prints the
// row where they did not.
static int mldsa_streams_match(const char *row, uint32_t cpu, unsigned long keygens,
                               unsigned long rounds) {
    unsigned long run = (unsigned long)streams_expected(cpu);
    unsigned long calls = run * (keygens * (stream_calls_of(MLD_L) + stream_calls_of(MLD_K)) +
                                 rounds * 2UL * stream_calls_of(MLD_L));
    unsigned long streams = run * (keygens * (streams_of(MLD_L) + streams_of(MLD_K)) +
                                   rounds * 2UL * streams_of(MLD_L));
#ifdef __x86_64__
    unsigned long got_calls = mldsa_avx2_counted.stream_calls;
    unsigned long got_streams = mldsa_avx2_counted.streams;
    int match = got_calls == calls && got_streams == streams;
#else
    // The two-way stand-in counts the calls and not the streams.
    unsigned long got_calls = keccak_neon_counted.shake256;
    unsigned long got_streams = streams;
    int match = got_calls == calls;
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
