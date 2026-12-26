// The calls of a host object's ML-DSA-87 into mldsa_vector.c's lanes, for bin/mldsa_runtime_test
// alone, which includes this file after test/mldsa_stream_count.h and test/mldsa_vector_count.h.
// Each count is the test's own statement of the calls one operation makes, written apart from
// mldsa_vector.h and mldsa_sign_poly.h (docs/decisions.md 172, 174 and 349).
#ifndef CH_TEST_MLDSA_RUNTIME_CALLS_H
#define CH_TEST_MLDSA_RUNTIME_CALLS_H

#include <stdint.h>

#include "cpu_cfg.h"
#include "mldsa_poly.h"
#include "mldsa_stream_count.h"
#include "mldsa_vector_count.h"

// The calls into the row sums that one row of A makes (docs/decisions.md 349): one for each
// group of entries that the sampler of several entries gives, and one for each entry where it
// does not run. On x86-64 that sampler gives the whole row, seven
// entries. On arm64 it takes A in groups of three in row order, and each row meets three
// groups, the first of which may hold entries that the row before sampled
// (docs/decisions.md 354). The verifier keeps a buffer of the group's entries whether or
// not the sampler runs, and the signer's key generation samples one entry at a time without it.
// This is the test's own statement, written apart from mld_wide_runs.
static unsigned long row_groups(uint32_t cpu, int verifier) {
#ifdef __x86_64__
    const unsigned long wide = 1;
    const int sampler = (cpu & CH_CPU_AVX2) != 0;
#elif defined(__aarch64__)
    const unsigned long wide = 3;
    const int sampler = neon_x3_expected(cpu);
#else
    const unsigned long wide = MLD_L;
    const int sampler = 0;
#endif
    return verifier || sampler ? wide : (unsigned long)MLD_L;
}

// Key generation: NTT(s1), seven transforms, then each of the eight rows of
// A s1, its groups of products, and one inverse transform.
static mldsa_vector_calls keygen_calls(uint32_t cpu) {
    mldsa_vector_calls calls = {MLD_L, MLD_K, 0, MLD_K * row_groups(cpu, 0), 0, 0};
    return calls;
}

// mlds_expand, once for each signature (docs/decisions.md 191): the NTT
// of each of the seven polynomials of s1 and of the eight of s2 and of t0.
static const mldsa_vector_calls EXPAND_CALLS = {MLD_L + 2UL * MLD_K, 0, 0, 0, 0, 0};

// One round of the rejection loop. mlds_commit: NTT(y), seven transforms,
// one row call for each of the eight rows of A NTT(y) on the expanded A,
// and NTT(c). mlds_response: for each of the seven polynomials of s1, the
// fused product c s1[j] + NTT(y[j]) and one inverse transform.
// mlds_hint_row: for each of the eight rows, a pointwise product and an
// inverse transform for s2[i] and then for t0[i].
static const mldsa_vector_calls ROUND_CALLS = {
    MLD_L + 1, MLD_K + MLD_L + 2UL * MLD_K, 2UL * MLD_K, MLD_K, MLD_L, 0,
};

// mldsa87_challenge, which mldsa87_verify runs whole: NTT(z), seven
// transforms, and NTT(c), then for each of the eight rows NTT(t1[i] 2^d),
// the groups of the row of A z, whose first group also sums the product of
// -NTT(c) and NTT(t1[i] 2^d), and one inverse transform. The verifier makes
// no pointwise product (docs/decisions.md 349 as amended).
static mldsa_vector_calls challenge_calls(uint32_t cpu) {
    mldsa_vector_calls calls = {
        MLD_L + 1 + MLD_K, MLD_K, 0, MLD_K * row_groups(cpu, 1), 0, 0,
    };
    return calls;
}

#endif
