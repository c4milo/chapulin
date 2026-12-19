// bin/mlkem_vector_equiv_test: holds mlkem_vector.c, a host object's NTT arithmetic on eight 16-bit
// lanes, to mlkem_poly.c's loops: CBMC proves the loops and cannot read an intrinsic.
// mlkem_poly.c compiles to the same code in a host or a device object (test/widemul-builds.sh).
//
// Each case runs a transform or a product both ways on the same coefficients and compares the
// results coefficient for coefficient. Every lane formula in mlkem_vector.c is exact for every
// int16 input, so the cases draw from all of int16, wider than any caller passes, as
// proof/mlkem_ntt_harness.c does. The inputs, for the forward and the inverse transform each:
//
//   - every coefficient at 0, 1, -1, INT16_MAX and INT16_MIN;
//   - one coefficient at 1, -1, INT16_MAX or INT16_MIN and the rest at 0, at each of the 256
//     positions, so every position's path through the three passes runs alone;
//   - CASES polynomials with every coefficient drawn from all of int16, CASES from [0, q), the
//     range a decoded or sampled polynomial holds, and CASES from [-2, 2], the range of the noise.
//
// And for the products, rows of MLKEM_K_MAX terms within mlkem_poly.h's bounds, a from
// [0, MLK_SUMS_A_MAX] and b from [-MLK_SUMS_B_MAX, MLK_SUMS_B_MAX] (docs/decisions.md 344): every
// pair of the two ranges' edge values, each filling a whole polynomial; one coefficient of a at an
// edge value at each position, against a b at another; and CASES rows from the two ranges and
// CASES with a from [0, q), a sampled matrix entry's. Each b's cache, each term's sums and the
// row's reduction must be the same on both paths, and within mlkem_poly.h's bounds. The reduction
// also runs alone on sums whose low 16 bits take every value, at the bounds' largest magnitude.
//
// And for the sum: pairs from all of int16 and from (-q/2, q/2] and [0, q), with the output apart
// from both operands, on the first and on the second, which is how mlkem.c calls it.
//
// And for the reduction: mlk_vector_reduce against mlk_poly_reduce on every int16 value, 256
// polynomials whose coefficients run through all 65,536 in turn; and for the message expansion:
// mlk_vector_frommsg against mlk_poly_frommsg on 256 messages, the kth of which holds byte value
// k + i at each position i, so each position takes every value (docs/decisions.md 232).
//
// And for the noise: mlk_vector_noise over the PRF stream of each of NOISE_SEEDS random seeds and
// each of the 256 nonces, against mlk_sample_cbd on the same seed and nonce (docs/decisions.md
// 225). Each pair of coefficients comes from one byte of the stream, so the binary requires that
// the streams held every byte value at every one of the MLK_CBD_BYTES positions.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mlkem_poly.h"
#include "mlkem_vector.h"
#include "sha3.h"

#ifndef CH_CPU_RUNTIME
#error "bin/mlkem_vector_equiv_test links a host object's ML-KEM sources: -DCH_CPU_RUNTIME"
#endif

#define CASES 2000
#define NOISE_SEEDS 100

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

// Runs one transform both ways on p and compares the results.
static void compare(const char *what, const mlk_poly *p, int forward) {
    mlk_poly portable = *p;
    mlk_poly vector = *p;
    if (forward) {
        mlk_poly_ntt(&portable);
        mlk_vector_ntt(&vector);
    } else {
        mlk_poly_invntt(&portable);
        mlk_vector_invntt(&vector);
    }
    compared++;
    for (size_t i = 0; i < MLKEM_N; i++) {
        if (portable.coeffs[i] != vector.coeffs[i]) {
            failures++;
            (void)fprintf(stderr,
                          "mlkem vector equivalence: %s %s: coefficient %zu is %d on the "
                          "vector path and %d on the portable loops\n",
                          forward ? "ntt" : "invntt", what, i, vector.coeffs[i],
                          portable.coeffs[i]);
            return;
        }
    }
}

static void compare_both(const char *what, const mlk_poly *p) {
    compare(what, p, 1);
    compare(what, p, 0);
}

// The bound of term j's sums, and of the reduction of a row's sums.
static int sums_within(const mlk_poly_sums *sums, unsigned terms) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        int64_t value = sums->coeffs[i];
        if (value > (int64_t)terms * MLK_SUMS_TERM_MAX ||
            value < -(int64_t)terms * MLK_SUMS_TERM_MAX) {
            return 0;
        }
    }
    return 1;
}

static int reduced_within(const mlk_poly *r) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        if (r->coeffs[i] > MLK_SUMS_R_MAX || r->coeffs[i] < -MLK_SUMS_R_MAX) {
            return 0;
        }
    }
    return 1;
}

static void product_failure(const char *what, const char *step, size_t i, long vector,
                            long portable) {
    failures++;
    (void)fprintf(stderr,
                  "mlkem vector equivalence: products %s, %s: coefficient %zu is %ld on the vector "
                  "path and %ld on the portable loop\n",
                  what, step, i, vector, portable);
}

static int same_sums(const char *what, const mlk_poly_sums *portable, const mlk_poly_sums *vector) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        if (portable->coeffs[i] != vector->coeffs[i]) {
            product_failure(what, "a term's sums", i, vector->coeffs[i], portable->coeffs[i]);
            return 0;
        }
    }
    return 1;
}

// Computes b's cache both ways and requires the same entries, each within MLK_SUMS_B_ZETA_MAX.
static int same_cache(const char *what, const mlk_poly *b, mlk_poly_mulcache *portable,
                      mlk_poly_mulcache *vector) {
    mlk_poly_mulcache_compute(portable, b);
    mlk_vector_mulcache_compute(vector, b);
    for (size_t i = 0; i < 128; i++) {
        int16_t entry = portable->coeffs[i];
        if (entry != vector->coeffs[i] || entry > MLK_SUMS_B_ZETA_MAX ||
            entry < -MLK_SUMS_B_ZETA_MAX) {
            product_failure(what, "b's cache", i, vector->coeffs[i], entry);
            return 0;
        }
    }
    return 1;
}

// Runs a row of terms products both ways, a[j] o b[j] with b[j]'s cache from each path, and
// compares each cache, the sums after each term and the row's reduction, each within bounds.
static void compare_row(const char *what, const mlk_poly *a, const mlk_poly *b, unsigned terms) {
    mlk_poly_sums portable_sums;
    mlk_poly_sums vector_sums;
    mlk_poly_mulcache portable_cache;
    mlk_poly_mulcache vector_cache;
    memset(&portable_sums, 0x5a, sizeof portable_sums);
    memset(&vector_sums, 0xa5, sizeof vector_sums);
    compared++;
    for (unsigned j = 0; j < terms; j++) {
        if (!same_cache(what, &b[j], &portable_cache, &vector_cache)) {
            return;
        }
        mlk_poly_basemul_sums(&portable_sums, &a[j], &b[j], &portable_cache, j);
        mlk_vector_basemul_sums(&vector_sums, &a[j], &b[j], &vector_cache, j);
        if (!same_sums(what, &portable_sums, &vector_sums)) {
            return;
        }
        if (!sums_within(&portable_sums, j + 1)) {
            failures++;
            (void)fprintf(stderr,
                          "mlkem vector equivalence: products %s: term %u's sums pass "
                          "MLK_SUMS_TERM_MAX\n",
                          what, j);
            return;
        }
    }
    mlk_poly portable;
    mlk_poly vector;
    mlk_poly_sums_reduce(&portable, &portable_sums);
    mlk_vector_sums_reduce(&vector, &vector_sums);
    for (size_t i = 0; i < MLKEM_N; i++) {
        if (portable.coeffs[i] != vector.coeffs[i]) {
            product_failure(what, "the reduction", i, vector.coeffs[i], portable.coeffs[i]);
            return;
        }
    }
    if (!reduced_within(&portable)) {
        failures++;
        (void)fprintf(stderr,
                      "mlkem vector equivalence: products %s: a reduction passes MLK_SUMS_R_MAX\n",
                      what);
    }
}

static void require_same(const char *what, const char *shape, const mlk_poly *portable,
                         const mlk_poly *vector) {
    compared++;
    for (size_t i = 0; i < MLKEM_N; i++) {
        if (portable->coeffs[i] != vector->coeffs[i]) {
            failures++;
            (void)fprintf(stderr,
                          "mlkem vector equivalence: %s, %s: coefficient %zu is %d on the "
                          "vector path and %d on the portable loop\n",
                          what, shape, i, vector->coeffs[i], portable->coeffs[i]);
            return;
        }
    }
}

// Runs the sum both ways on a and b, in each shape mlkem.c calls it, and
// compares the results.
static void compare_sum(const char *what, const mlk_poly *a, const mlk_poly *b) {
    mlk_poly portable;
    mlk_poly vector;
    memset(&portable, 0, sizeof portable);
    memset(&vector, 0, sizeof vector);
    mlk_poly_add(&portable, a, b);
    mlk_vector_add(&vector, a, b);
    require_same(what, "sum, output apart", &portable, &vector);
    vector = *a;
    mlk_vector_add(&vector, &vector, b);
    require_same(what, "sum, output on the first operand", &portable, &vector);
    vector = *b;
    mlk_vector_add(&vector, a, &vector);
    require_same(what, "sum, output on the second operand", &portable, &vector);
}

// Every int16 value through both reductions: polynomial k holds the 256 values from 256 k - 32768
// up.
static void reduce_cases(void) {
    for (int k = 0; k < 256; k++) {
        mlk_poly portable;
        mlk_poly vector;
        for (size_t i = 0; i < MLKEM_N; i++) {
            portable.coeffs[i] = (int16_t)(256 * k + (int)i - 32768);
            vector.coeffs[i] = portable.coeffs[i];
        }
        mlk_poly_reduce(&portable);
        mlk_vector_reduce(&vector);
        require_same("every int16 value", "reduction", &portable, &vector);
    }
}

// Each byte value at each of the 32 positions of a message, through both expansions.
static void message_cases(void) {
    for (int k = 0; k < 256; k++) {
        uint8_t msg[32];
        for (size_t i = 0; i < sizeof msg; i++) {
            msg[i] = (uint8_t)(k + (int)i);
        }
        mlk_poly portable;
        mlk_poly vector;
        mlk_poly_frommsg(&portable, msg);
        mlk_vector_frommsg(&vector, msg);
        require_same("every byte at every position", "message expansion", &portable, &vector);
    }
}

static void fill(mlk_poly *p, int16_t value) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        p->coeffs[i] = value;
    }
}

static const int16_t EDGES[] = {1, -1, INT16_MAX, INT16_MIN};
#define EDGE_COUNT (sizeof EDGES / sizeof EDGES[0])

static void constant_cases(void) {
    mlk_poly p;
    memset(&p, 0, sizeof p);
    compare_both("all zero", &p);
    for (size_t e = 0; e < EDGE_COUNT; e++) {
        fill(&p, EDGES[e]);
        compare_both("every coefficient at one edge value", &p);
    }
}

static void single_coefficient_cases(void) {
    for (size_t e = 0; e < EDGE_COUNT; e++) {
        for (size_t position = 0; position < MLKEM_N; position++) {
            mlk_poly p;
            memset(&p, 0, sizeof p);
            p.coeffs[position] = EDGES[e];
            compare_both("one coefficient at an edge value", &p);
        }
    }
}

// The edge values of a and of b within mlkem_poly.h's bounds.
static const int16_t A_VALUES[] = {0, 1, MLKEM_Q - 1, MLK_SUMS_A_MAX};
#define A_VALUE_COUNT (sizeof A_VALUES / sizeof A_VALUES[0])
static const int16_t B_VALUES[] = {0, 1, -1, MLK_SUMS_B_MAX, -MLK_SUMS_B_MAX};
#define B_VALUE_COUNT (sizeof B_VALUES / sizeof B_VALUES[0])

// Every pair of constant polynomials at the edge values.
static void product_constant_cases(void) {
    mlk_poly a[MLKEM_K_MAX];
    mlk_poly b[MLKEM_K_MAX];
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    for (size_t i = 0; i < A_VALUE_COUNT; i++) {
        for (size_t k = 0; k < B_VALUE_COUNT; k++) {
            for (unsigned j = 0; j < MLKEM_K_MAX; j++) {
                fill(&a[j], A_VALUES[i]);
                fill(&b[j], B_VALUES[k]);
            }
            compare_row("of two constant polynomials", a, b, MLKEM_K_MAX);
        }
    }
}

// One coefficient of a at an edge value, at each position, against constant entries of b.
static void product_edge_cases(void) {
    product_constant_cases();
    mlk_poly a[MLKEM_K_MAX];
    mlk_poly b[MLKEM_K_MAX];
    for (size_t e = 0; e < A_VALUE_COUNT; e++) {
        for (unsigned j = 0; j < MLKEM_K_MAX; j++) {
            // e + j is at most 6, so one subtraction keeps it below B_VALUE_COUNT, with no
            // modulo (INV-23).
            size_t index = e + j;
            if (index >= B_VALUE_COUNT) {
                index -= B_VALUE_COUNT;
            }
            fill(&b[j], B_VALUES[B_VALUE_COUNT - 1 - index]);
        }
        for (size_t position = 0; position < MLKEM_N; position++) {
            for (unsigned j = 0; j < MLKEM_K_MAX; j++) {
                fill(&a[j], 0);
                a[j].coeffs[position] = A_VALUES[e];
            }
            compare_row("of one coefficient at an edge value", a, b, MLKEM_K_MAX);
        }
    }
}

// A 16-bit draw times n keeps its top bits: a value in [0, n), with no division (INV-23).
static int16_t below(uint64_t draw, uint32_t n) {
    return (int16_t)(((uint32_t)(uint16_t)draw * n) >> 16);
}

static void product_random_cases(void) {
    for (int c = 0; c < CASES; c++) {
        mlk_poly a_wide[MLKEM_K_MAX];
        mlk_poly a_sampled[MLKEM_K_MAX];
        mlk_poly b[MLKEM_K_MAX];
        memset(a_wide, 0, sizeof a_wide);
        memset(a_sampled, 0, sizeof a_sampled);
        memset(b, 0, sizeof b);
        for (unsigned j = 0; j < MLKEM_K_MAX; j++) {
            for (size_t i = 0; i < MLKEM_N; i++) {
                uint64_t draw = rng_next();
                a_wide[j].coeffs[i] = below(draw, MLK_SUMS_A_MAX + 1);
                a_sampled[j].coeffs[i] = below(draw >> 16, MLKEM_Q);
                b[j].coeffs[i] =
                    (int16_t)(below(draw >> 32, 2 * MLK_SUMS_B_MAX + 1) - MLK_SUMS_B_MAX);
            }
        }
        compare_row("of a ByteDecode_12 output and an NTT's", a_wide, b, MLKEM_K_MAX);
        compare_row("of a matrix entry and an NTT's output", a_sampled, b, MLKEM_K_MAX);
    }
}

// The reduction alone, on sums whose low 16 bits take every value: block k of 256 sums holds
// the low halves 256 k to 256 k + 255, each beside a high half that puts the sum at most
// MLKEM_K_MAX · MLK_SUMS_TERM_MAX from 0, of either sign.
static void reduction_cases(void) {
    int32_t bound = MLKEM_K_MAX * MLK_SUMS_TERM_MAX;
    for (int sign = -1; sign <= 1; sign += 2) {
        for (int32_t k = 0; k < 256; k++) {
            mlk_poly_sums sums;
            for (size_t i = 0; i < MLKEM_N; i++) {
                int32_t low = 256 * k + (int32_t)i;
                int32_t high = (bound >> 16) - 1 - (int32_t)(i & 7);
                sums.coeffs[i] = sign * (high * 65536 + low);
            }
            mlk_poly portable;
            mlk_poly vector;
            mlk_poly_sums_reduce(&portable, &sums);
            mlk_vector_sums_reduce(&vector, &sums);
            require_same("every low half at the bound of the sums", "reduction", &portable,
                         &vector);
        }
    }
}

static void sum_random_cases(void) {
    for (int c = 0; c < CASES; c++) {
        mlk_poly a_wide;
        mlk_poly b_wide;
        mlk_poly a_centered;
        mlk_poly b_reduced;
        memset(&a_wide, 0, sizeof a_wide);
        memset(&b_wide, 0, sizeof b_wide);
        memset(&a_centered, 0, sizeof a_centered);
        memset(&b_reduced, 0, sizeof b_reduced);
        for (size_t i = 0; i < MLKEM_N; i++) {
            uint64_t draw = rng_next();
            a_wide.coeffs[i] = (int16_t)(uint16_t)draw;
            b_wide.coeffs[i] = (int16_t)(uint16_t)(draw >> 16);
            // [0, q) less 1664, (q - 1) / 2: the range (-q/2, q/2].
            a_centered.coeffs[i] = (int16_t)(below(draw >> 32, MLKEM_Q) - 1664);
            b_reduced.coeffs[i] = below(draw >> 48, MLKEM_Q);
        }
        compare_sum("over all of int16", &a_wide, &b_wide);
        compare_sum("over an NTT's output and a matrix entry", &a_centered, &b_reduced);
    }
}

static void random_cases(void) {
    for (int c = 0; c < CASES; c++) {
        mlk_poly wide;
        mlk_poly reduced;
        mlk_poly noise;
        memset(&wide, 0, sizeof wide);
        memset(&reduced, 0, sizeof reduced);
        memset(&noise, 0, sizeof noise);
        for (size_t i = 0; i < MLKEM_N; i++) {
            uint64_t draw = rng_next();
            wide.coeffs[i] = (int16_t)(uint16_t)draw;
            reduced.coeffs[i] = below(draw >> 16, MLKEM_Q);
            noise.coeffs[i] = (int16_t)(below(draw >> 32, 5) - 2);
        }
        compare_both("over all of int16", &wide);
        compare_both("over [0, q)", &reduced);
        compare_both("over [-2, 2]", &noise);
    }
}

// mlk_sample_cbd's PRF stream for seed and nonce: SHAKE256(seed || nonce).
static void noise_stream(uint8_t out[MLK_CBD_BYTES], const uint8_t seed[32], uint8_t nonce) {
    shake s;
    shake256_init(&s);
    shake_absorb(&s, seed, 32);
    shake_absorb(&s, &nonce, 1);
    shake_squeeze(&s, out, MLK_CBD_BYTES);
}

static uint8_t noise_seen[MLK_CBD_BYTES][256];

static void noise_cases(void) {
    for (int c = 0; c < NOISE_SEEDS; c++) {
        uint8_t seed[32];
        for (size_t i = 0; i < sizeof seed; i++) {
            seed[i] = (uint8_t)rng_next();
        }
        for (unsigned nonce = 0; nonce < 256; nonce++) {
            uint8_t stream[MLK_CBD_BYTES];
            mlk_poly portable;
            mlk_poly vector;
            noise_stream(stream, seed, (uint8_t)nonce);
            for (size_t i = 0; i < MLK_CBD_BYTES; i++) {
                noise_seen[i][stream[i]] = 1;
            }
            memset(&portable, 0, sizeof portable);
            memset(&vector, 0x5a, sizeof vector);
            mlk_sample_cbd(0, &portable, seed, (uint8_t)nonce);
            mlk_vector_noise(&vector, stream);
            require_same("the noise of a random seed", "one nonce", &portable, &vector);
        }
    }
    for (size_t i = 0; i < MLK_CBD_BYTES; i++) {
        for (size_t value = 0; value < 256; value++) {
            if (!noise_seen[i][value]) {
                (void)fprintf(stderr,
                              "mlkem vector equivalence: no stream held byte value %zu at "
                              "position %zu; raise NOISE_SEEDS\n",
                              value, i);
                failures++;
                return;
            }
        }
    }
}

int main(void) {
    constant_cases();
    single_coefficient_cases();
    random_cases();
    product_edge_cases();
    product_random_cases();
    reduction_cases();
    sum_random_cases();
    reduce_cases();
    message_cases();
    noise_cases();
    if (failures != 0) {
        (void)fprintf(stderr,
                      "mlkem vector equivalence: %d of %lu transforms, products, sums, "
                      "reductions, messages and noise polynomials differ\n",
                      failures, compared);
        return 1;
    }
    (void)printf("mlkem vector equivalence: %lu transforms, products, sums, reductions, messages "
                 "and noise polynomials, the same coefficients on the vector path and the portable "
                 "loops\n",
                 compared);
    return 0;
}
