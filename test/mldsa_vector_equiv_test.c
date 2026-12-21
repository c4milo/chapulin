// bin/mldsa_vector_equiv_test: holds mldsa_vector.c, a host object's
// ML-DSA-87 NTT arithmetic on 32-bit lanes, NEON's four on arm64 and
// AVX2's eight on x86-64, to the loops CBMC proves: the verifier's in
// mldsa_poly.c and the signer's in mldsa_sign_poly.c (docs/decisions.md
// 172 and 174). CBMC cannot read an intrinsic, so this binary is what
// holds the vector path.
//
// Each case runs a function on the lanes, on the verifier's loop and on
// the signer's loop over the same coefficients, and compares the three
// results coefficient for coefficient. The NTT and the product take every
// int32 value, and the inverse NTT each value in [-2^23, 2^23), the bound
// MLD_INVERSE_MAX sets (mldsa_poly.h). Every lane formula in mldsa_vector.c
// is exact over those inputs, so the cases draw from all of int32, as
// proof/mldsa_ntt_harness.c does, and a case outside the inverse's bound
// runs the NTT alone. The inputs, for each transform:
//
//   - every coefficient at 0 or at one edge value: 1, -1, INT32_MAX,
//     INT32_MIN, q, -q, 2^22, -2^22, 2^22 - 1 and -2^22 - 1, where the
//     rounding of mld_reduce32 changes, and 2^23 - 1, -2^23, 2^23 and
//     -2^23 - 1, the ends of the inverse's bound and the values past them;
//   - one coefficient at an edge value and the rest at 0, at each of the
//     256 positions, so every position's path through the passes runs
//     alone;
//   - CASES polynomials over all of int32, CASES over [0, q), the range of
//     a sampled entry of A, CASES over (-q/2, q/2], a centered value,
//     CASES over [-2^27, 2^27], the range of an NTT's output, and CASES
//     over [-2^23, 2^23), the inverse's bound.
//
// And for the product: every pair of the edge values, each filling a
// whole polynomial; one coefficient of a at an edge value at each
// position; CASES pairs over all of int32 and CASES over [0, q) and
// [-2^27, 2^27]; and the output written over an operand, the aliases
// mldsa.c and the signer pass.
//
// The row sums and the fused product of docs/decisions.md 349 take bounds
// of their own, and test/mldsa_row_cases.h draws their cases.
//
// A host object also holds mld_vector_eta_entries, RejBoundedPoly's entries on lanes, on x86-64
// mld_vector_eta_entries_avx2, the same entries on AVX2, and mld_vector_eta_coefficients, its
// passes on AVX2 or NEON (docs/decisions.md 313, 319, 321 and 336, test/mldsa_eta_cases.h).
// The binary holds them to mldsa_sign_pack.c's loops, entry for entry and coefficient for
// coefficient, over CASES random streams, streams of one byte value for all 256 values, streams
// whose half-bytes are 15 at a rate of one in two, one in four and every one, and streams that
// keep one half-byte in two, three, four and eight.
//
// On x86-64 the lanes run only on a CPU with AVX2. Without AVX2 the binary
// compares the two loops alone and says so, unless CH_REQUIRE_X86_KERNELS
// is 1 in its environment, which makes it fail (test/x86_kernels_cpu.h).
// With AVX2 it also reads ymm0 to ymm15 back as zero after each entry,
// because the signer's lanes hold secrets there (test/avx2_registers.h).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mldsa_poly.h"
#include "mldsa_sign_pack.h"
#include "mldsa_sign_poly.h"
#include "mldsa_vector.h"
#include "mldsa_zetas.h"
#include "mldsa_zetas_qinv.h"
#include "x86_kernels_cpu.h"

#ifndef CH_CPU_RUNTIME
#error "bin/mldsa_vector_equiv_test links a host object's ML-DSA sources: -DCH_CPU_RUNTIME"
#endif

#define CASES 2000

// xorshift64 from a fixed seed, so a run replays the same cases.
static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static unsigned long compared = 0;
static int failures = 0;

enum operation { NTT, INVNTT, POINTWISE };

static const char *const OPERATION_NAMES[] = {"ntt", "invntt_tomont", "pointwise"};

typedef void (*transform_fn)(mld_poly *p);
typedef void (*product_fn)(mld_poly *r, const mld_poly *a, const mld_poly *b);

// Each function on the verifier's loop (path 0), the signer's (path 1)
// and, where the object holds them, the lanes (path 2).
static const transform_fn NTTS[] = {
    mld_poly_ntt,
    mlds_poly_ntt,
#if MLD_VECTOR
    mld_vector_ntt,
#endif
#if MLD_VECTOR && defined(__x86_64__)
    mld_avx512_ntt,
#endif
};
static const transform_fn INVNTTS[] = {
    mld_poly_invntt_tomont,
    mlds_poly_invntt_tomont,
#if MLD_VECTOR
    mld_vector_invntt_tomont,
#endif
#if MLD_VECTOR && defined(__x86_64__)
    mld_avx512_invntt_tomont,
#endif
};
static const product_fn POINTWISES[] = {
    mld_poly_pointwise,
    mlds_poly_pointwise,
#if MLD_VECTOR
    mld_vector_pointwise,
#endif
#if MLD_VECTOR && defined(__x86_64__)
    mld_avx512_pointwise,
#endif
};
// The operation on one path.
static void run(int path, enum operation op, mld_poly *out, const mld_poly *a, const mld_poly *b) {
    switch (op) {
    case NTT:
        *out = *a;
        NTTS[path](out);
        break;
    case INVNTT:
        *out = *a;
        INVNTTS[path](out);
        break;
    case POINTWISE:
        POINTWISES[path](out, a, b);
        break;
    }
}

// The paths this run compares: 3 where the object holds the lanes and
// this CPU runs them, 4 on x86-64 where this CPU also has what
// CH_CPU_AVX512 names, and 2 elsewhere. main sets it.
static int paths = 2;
static const char *const PATH_NAMES[] = {"the verifier's loop", "the signer's loop", "the lanes",
                                         "the sixteen lanes"};

static int coefficient_matches(enum operation op, int path, int32_t got, int32_t want) {
#ifdef MLD_NEON_BARRETT_EXPERIMENT // Not for main: mod q, in mld_reduce32's bound + 8 (q - 1) or q.
    long bound = op == NTT ? 6283009 + 8 * (MLD_Q - 1) : MLD_Q;
    int congruent = ((int64_t)got - want) % MLD_Q == 0 && labs(got) < bound;
    return op != POINTWISE && path == 2 ? congruent : got == want;
#endif
    (void)op;
    (void)path;
    return got == want;
}

// Runs op on every path from the same inputs and compares each result with
// the verifier's loop.
static void compare(const char *what, enum operation op, const mld_poly *a, const mld_poly *b) {
    mld_poly want;
    run(0, op, &want, a, b);
    for (int path = 1; path < paths; path++) {
        mld_poly got;
        run(path, op, &got, a, b);
        compared++;
        for (size_t i = 0; i < MLD_N; i++) {
            if (!coefficient_matches(op, path, got.coeffs[i], want.coeffs[i])) {
                failures++;
                (void)fprintf(stderr,
                              "mldsa vector equivalence: %s %s: coefficient %zu is %d on %s and "
                              "%d on %s\n",
                              OPERATION_NAMES[op], what, i, got.coeffs[i], PATH_NAMES[path],
                              want.coeffs[i], PATH_NAMES[0]);
                break;
            }
        }
    }
}

#if MLD_VECTOR_ROUND && !defined(__x86_64__)
// An arm64 host object's inverse NTT that centers or freezes each coefficient as it stores it,
// against the verifier's loop and then mlds_center or mlds_freeze on each coefficient
// (docs/decisions.md 352).
static void compare_finishes(const char *what, const mld_poly *p) {
    mld_poly want = *p;
    mld_poly_invntt_tomont(&want);
    mld_poly centered = *p;
    mld_poly frozen = *p;
    mld_vector_invntt_center(&centered);
    mld_vector_invntt_freeze(&frozen);
    compared += 2;
    for (size_t i = 0; i < MLD_N; i++) {
        int32_t center = mlds_center(want.coeffs[i]);
        int32_t freeze = mlds_freeze(want.coeffs[i]);
        if (centered.coeffs[i] != center || frozen.coeffs[i] != freeze) {
            failures++;
            (void)fprintf(stderr,
                          "mldsa vector equivalence: invntt %s: coefficient %zu is %d centered "
                          "and %d frozen on the lanes, and %d and %d on the loops\n",
                          what, i, centered.coeffs[i], frozen.coeffs[i], center, freeze);
            break;
        }
    }
}
#endif

#if MLD_VECTOR_ROUND && !defined(__x86_64__)
// The values of a coefficient at a bound of the center and the freeze, mod q.
static const int32_t FINISH_BOUNDS[] = {
    0, 1, -1, (MLD_Q - 1) / 2, (MLD_Q + 1) / 2, -(MLD_Q - 1) / 2, -(MLD_Q + 1) / 2, MLD_Q - 1};
#define FINISH_BOUND_COUNT (sizeof FINISH_BOUNDS / sizeof FINISH_BOUNDS[0])

// Inverse NTTs whose coefficients are congruent to the bounds, each bound at each position
// class. mld_poly_invntt_tomont multiplies by 2^32 mod q, so the NTT of y 2^-32, which
// mld_montgomery_reduce gives, comes back as y mod q. A coefficient that does not is a failure
// of this case itself.
static void finish_bound_cases(void) {
    for (size_t shift = 0; shift < FINISH_BOUND_COUNT; shift++) {
        mld_poly p;
        for (size_t i = 0; i < MLD_N; i++) {
            p.coeffs[i] = mld_montgomery_reduce(FINISH_BOUNDS[(i + shift) % FINISH_BOUND_COUNT]);
        }
        mld_poly_ntt(&p);
        // The NTT writes up to 2^27, past the inverse's bound, and a value congruent mod q
        // gives the same inverse.
        for (size_t i = 0; i < MLD_N; i++) {
            p.coeffs[i] = mld_reduce32(p.coeffs[i]);
        }
        mld_poly back = p;
        mld_poly_invntt_tomont(&back);
        for (size_t i = 0; i < MLD_N; i++) {
            int32_t bound = FINISH_BOUNDS[(i + shift) % FINISH_BOUND_COUNT];
            if (mlds_freeze(back.coeffs[i]) != mlds_freeze(bound)) {
                failures++;
                (void)fprintf(stderr, "mldsa vector equivalence: the bound case misses %d\n",
                              bound);
                break;
            }
        }
        compare_finishes("at the bounds of the center and the freeze", &p);
    }
}
#endif

// Whether each coefficient of p lies in the inverse NTT's bound, [-2^23, 2^23).
static int in_inverse_bound(const mld_poly *p) {
    int in = 1;
    for (size_t i = 0; i < MLD_N; i++) {
        in &= p->coeffs[i] >= -MLD_INVERSE_MAX - 1 && p->coeffs[i] <= MLD_INVERSE_MAX;
    }
    return in;
}

static void compare_transforms(const char *what, const mld_poly *p) {
    compare(what, NTT, p, p);
    if (!in_inverse_bound(p)) {
        return;
    }
    compare(what, INVNTT, p, p);
#if MLD_VECTOR_ROUND && !defined(__x86_64__)
    if (paths >= 3) {
        compare_finishes(what, p);
    }
#endif
}

// The product with its output written over an operand, on every path.
static void compare_aliases(const mld_poly *a, const mld_poly *b) {
    mld_poly want_r;
    mld_poly_pointwise(&want_r, a, b);
    for (int path = 0; path < paths; path++) {
        mld_poly over_a = *a;
        mld_poly over_b = *b;
        // r = a o b with r at a, then at b.
        POINTWISES[path](&over_a, &over_a, b);
        POINTWISES[path](&over_b, a, &over_b);
        compared += 2;
        if (memcmp(&over_a, &want_r, sizeof want_r) != 0 ||
            memcmp(&over_b, &want_r, sizeof want_r) != 0) {
            failures++;
            (void)fprintf(stderr,
                          "mldsa vector equivalence: a product written over an operand differs "
                          "on %s\n",
                          PATH_NAMES[path]);
        }
    }
}

static void fill(mld_poly *p, int32_t value) {
    for (size_t i = 0; i < MLD_N; i++) {
        p->coeffs[i] = value;
    }
}

static const int32_t EDGES[] = {1,
                                -1,
                                INT32_MAX,
                                INT32_MIN,
                                MLD_Q,
                                -MLD_Q,
                                1 << 22,
                                -(1 << 22),
                                (1 << 22) - 1,
                                -(1 << 22) - 1,
                                MLD_INVERSE_MAX,
                                -MLD_INVERSE_MAX - 1,
                                MLD_INVERSE_MAX + 1,
                                -MLD_INVERSE_MAX - 2};
#define EDGE_COUNT (sizeof EDGES / sizeof EDGES[0])

static void constant_cases(void) {
    mld_poly p;
    fill(&p, 0);
    compare_transforms("all zero", &p);
    for (size_t e = 0; e < EDGE_COUNT; e++) {
        fill(&p, EDGES[e]);
        compare_transforms("every coefficient at one edge value", &p);
    }
}

static void single_coefficient_cases(void) {
    for (size_t e = 0; e < EDGE_COUNT; e++) {
        for (size_t position = 0; position < MLD_N; position++) {
            mld_poly p;
            fill(&p, 0);
            p.coeffs[position] = EDGES[e];
            compare_transforms("one coefficient at an edge value", &p);
        }
    }
}

// A 32-bit draw times n keeps its top bits: a value in [0, n), with no
// division (INV-23).
static int32_t below(uint64_t draw, uint32_t n) {
    return (int32_t)(((uint64_t)(uint32_t)draw * n) >> 32);
}

static void random_cases(void) {
    for (int c = 0; c < CASES; c++) {
        mld_poly wide;
        fill(&wide, 0);
        mld_poly reduced;
        fill(&reduced, 0);
        mld_poly centered;
        fill(&centered, 0);
        mld_poly transformed;
        fill(&transformed, 0);
        mld_poly bounded;
        fill(&bounded, 0);
        for (size_t i = 0; i < MLD_N; i++) {
            uint64_t draw = rng_next();
            uint64_t second = rng_next();
            wide.coeffs[i] = (int32_t)(uint32_t)draw;
            reduced.coeffs[i] = below(draw >> 32, MLD_Q);
            centered.coeffs[i] = below(second, MLD_Q) - (MLD_Q - 1) / 2;
            transformed.coeffs[i] = below(second >> 32, (1U << 28) + 1) - (1 << 27);
            bounded.coeffs[i] = below(rng_next(), 1U << 24) - (1 << 23);
        }
        compare_transforms("over all of int32", &wide);
        compare_transforms("over [0, q)", &reduced);
        compare_transforms("over (-q/2, q/2]", &centered);
        compare_transforms("over [-2^27, 2^27]", &transformed);
        compare_transforms("over [-2^23, 2^23)", &bounded);
    }
}

static void product_edge_cases(void) {
    mld_poly a;
    mld_poly b;
    for (size_t i = 0; i <= EDGE_COUNT; i++) {
        for (size_t j = 0; j <= EDGE_COUNT; j++) {
            fill(&a, i == EDGE_COUNT ? 0 : EDGES[i]);
            fill(&b, j == EDGE_COUNT ? 0 : EDGES[j]);
            compare("constant polynomials", POINTWISE, &a, &b);
        }
    }
    for (size_t e = 0; e < EDGE_COUNT; e++) {
        fill(&b, EDGES[EDGE_COUNT - 1 - e]);
        for (size_t position = 0; position < MLD_N; position++) {
            fill(&a, 0);
            a.coeffs[position] = EDGES[e];
            compare("one coefficient at an edge value", POINTWISE, &a, &b);
        }
    }
}

static void product_random_cases(void) {
    for (int c = 0; c < CASES; c++) {
        mld_poly a_wide;
        fill(&a_wide, 0);
        mld_poly b_wide;
        fill(&b_wide, 0);
        mld_poly a_entry;
        fill(&a_entry, 0);
        mld_poly b_transformed;
        fill(&b_transformed, 0);
        for (size_t i = 0; i < MLD_N; i++) {
            uint64_t draw = rng_next();
            uint64_t second = rng_next();
            a_wide.coeffs[i] = (int32_t)(uint32_t)draw;
            b_wide.coeffs[i] = (int32_t)(uint32_t)(draw >> 32);
            a_entry.coeffs[i] = below(second >> 32, MLD_Q);
            b_transformed.coeffs[i] = below(draw, (1U << 28) + 1) - (1 << 27);
        }
        compare("over all of int32", POINTWISE, &a_wide, &b_wide);
        compare("over an entry of A and an NTT's output", POINTWISE, &a_entry, &b_transformed);
        compare_aliases(&a_wide, &b_wide);
        compare_aliases(&a_entry, &b_transformed);
    }
}

#include "mldsa_eta_cases.h"

#include "mldsa_row_cases.h"

#include "mldsa_vector_registers.h"

#include "mldsa_round_cases.h"

// Whether this run compares the lanes: where the object holds them, and on
// x86-64 where this CPU has AVX2. Returns -1 where the environment
// requires the lanes and this CPU lacks AVX2.
static int lanes_run(void) {
#if MLD_VECTOR && defined(__x86_64__)
    if (x86_cpu_has_avx2()) {
        return 1;
    }
    if (x86_kernels_required()) {
        (void)fprintf(stderr, "mldsa vector equivalence: this CPU lacks AVX2, and "
                              "CH_REQUIRE_X86_KERNELS is 1\n");
        return -1;
    }
    printf("mldsa vector equivalence: SKIP the AVX2 lanes: this CPU lacks AVX2\n");
    return 0;
#else
    return MLD_VECTOR;
#endif
}

// The paths a run that passed compared, for its last line.
static const char *paths_named(int lanes) {
    if (paths == 4) {
        return "the sixteen lanes, the lanes and both loops";
    }
    return lanes ? "the lanes and both loops" : "both loops (this run has no lanes)";
}

int main(void) {
    int lanes = lanes_run();
    if (lanes < 0) {
        return 1;
    }
    paths = lanes ? 3 : 2;
#if MLD_VECTOR && defined(__x86_64__)
    if (lanes) {
        avx2_registers_cases();
    }
    int wide = lanes ? avx512_run() : 0;
    if (wide < 0) {
        return 1;
    }
    if (wide) {
        paths = 4;
        avx512_registers_cases();
    }
#endif
    zetas_qinv_cases();
    pack_cases();
    constant_cases();
    single_coefficient_cases();
    random_cases();
#if MLD_VECTOR_ROUND && !defined(__x86_64__)
    if (paths >= 3) {
        finish_bound_cases();
    }
#endif
    product_edge_cases();
    product_random_cases();
    row_cases();
#if MLD_VECTOR_ETA
#if MLD_VECTOR_ETA_PASSES
    eta_passes = lanes;
#endif
    eta_cases();
#endif
#if MLD_VECTOR_ROUND
    if (lanes) {
        round_cases();
    }
#endif
    if (failures != 0) {
        (void)fprintf(stderr,
                      "mldsa vector equivalence: %d of %lu transforms and products differ\n",
                      failures, compared);
        return 1;
    }
    (void)printf("mldsa vector equivalence: %lu transforms and products, the same coefficients on "
                 "%s\n",
                 compared, paths_named(lanes));
    return 0;
}
