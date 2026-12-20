// The row sums of docs/decisions.md 349, for bin/mldsa_vector_equiv_test alone, which includes
// this file after its counters, rng_next, below, fill and paths. mld_poly_row and its copies take
// an entry of A and a transform's output under mld_mul_bounded's bounds, so the cases draw from
// those ranges and their edges, never from all of int32:
//
//   - every entry at q - 1 or at -(q - 1), and every coefficient of the vector at MLD_NTT_MAX or
//     at -MLD_NTT_MAX, for each of the four sign pairs and each count from 1 to MLD_ROW_PRODUCTS,
//     the verifier's eight, or to MLD_L on the signer's loop: the largest sums a row reaches;
//   - CASES rows of entries in [0, q) and vectors in [-MLD_NTT_MAX, MLD_NTT_MAX], for each count;
//   - each of those rows in calls of one to four entries that keep their sums in memory. Each
//     path's sums must equal mld_poly_row's after each call, and its last reduction the row's;
//   - the row written over its first entry and over its first coefficient of the vector.
//
// mlds_poly_product_plus takes every int32 value, so its cases draw from all of int32 and from
// the edges of mldsa_vector_equiv_test.c. Each path's first loop must equal a loop of
// mlds_mul_plus, and the dispatcher's whole product must equal mlds_poly_product_plus.
//
// A device object's sum, mld_poly_pointwise and then mld_poly_pointwise_acc for each other entry,
// gives each coefficient a value congruent mod q to mld_poly_row's, so the cases compare the two
// mod q.
#ifndef CH_TEST_MLDSA_ROW_CASES_H
#define CH_TEST_MLDSA_ROW_CASES_H

typedef void (*row_fn)(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                       unsigned count, unsigned flags);
typedef void (*plus_fn)(mld_poly *r, const mld_poly *a, const mld_poly *b, const mld_poly *addend);

// The row on the verifier's loop (path 0), the signer's loop (path 1) and, where the object
// holds them, the lanes (paths 2 and 3). The signer's loop takes MLD_L products at most, and
// the others MLD_ROW_PRODUCTS (docs/decisions.md 349 as amended).
static const row_fn ROWS[] = {
    mld_poly_row,
    mlds_poly_row,
#if MLD_VECTOR
    mld_vector_row,
#endif
#if MLD_VECTOR && defined(__x86_64__)
    mld_avx512_row,
#endif
};

// mlds_poly_product_plus's first loop, on the scalar function.
static void product_plus_loop(mld_poly *r, const mld_poly *a, const mld_poly *b,
                              const mld_poly *addend) {
    for (size_t i = 0; i < MLD_N; i++) {
        r->coeffs[i] = mlds_mul_plus(a->coeffs[i], b->coeffs[i], addend->coeffs[i]);
    }
}

// The first loop on the verifier's path, which has none of its own, and on the signer's, then on
// the lanes.
static const plus_fn PLUSES[] = {
    product_plus_loop,
    product_plus_loop,
#if MLD_VECTOR
    mld_vector_product_plus,
#endif
#if MLD_VECTOR && defined(__x86_64__)
    mld_avx512_product_plus,
#endif
};

static void row_differs(const char *what, int path, size_t at, int64_t got, int64_t want) {
    failures++;
    (void)fprintf(
        stderr, "mldsa vector equivalence: row %s: coefficient %zu is %lld on %s and %lld on %s\n",
        what, at, (long long)got, PATH_NAMES[path], (long long)want, PATH_NAMES[0]);
}

static void compare_polys(const char *what, int path, const mld_poly *got, const mld_poly *want) {
    compared++;
    for (size_t i = 0; i < MLD_N; i++) {
        if (got->coeffs[i] != want->coeffs[i]) {
            row_differs(what, path, i, got->coeffs[i], want->coeffs[i]);
            return;
        }
    }
}

static void compare_sums(const char *what, int path, const mld_row_sums *got,
                         const mld_row_sums *want) {
    compared++;
    for (size_t i = 0; i < MLD_N; i++) {
        if (got->coeffs[i] != want->coeffs[i]) {
            row_differs(what, path, i, got->coeffs[i], want->coeffs[i]);
            return;
        }
    }
}

// The products of a row that path takes at most.
static unsigned path_products(int path) {
    return path == 1 ? (unsigned)MLD_L : (unsigned)MLD_ROW_PRODUCTS;
}

// The flags of the call that adds entries first to first + count - 1 of a row of total.
static unsigned call_flags(unsigned first, unsigned count, unsigned total) {
    return (first == 0 ? MLD_ROW_FIRST : 0U) | (first + count == total ? MLD_ROW_LAST : 0U);
}

// The row of total entries in calls of step entries on every path, each path's sums compared
// with the verifier loop's after each call that keeps them.
static void compare_row_steps(const mld_poly *a, const mld_poly *b, unsigned total, unsigned step) {
    static mld_row_sums want_sums;
    static mld_row_sums got_sums;
    mld_poly want = {{0}};
    mld_poly got = {{0}};
    for (int path = 1; path < paths; path++) {
        if (total > path_products(path)) {
            continue;
        }
        for (unsigned first = 0; first < total; first += step) {
            unsigned count = total - first < step ? total - first : step;
            unsigned flags = call_flags(first, count, total);
            ROWS[0](&want, &want_sums, a + first, b + first, count, flags);
            ROWS[path](&got, &got_sums, a + first, b + first, count, flags);
            if ((flags & MLD_ROW_LAST) == 0) {
                compare_sums("sums kept between calls", path, &got_sums, &want_sums);
            }
        }
        compare_polys("in calls of a few entries", path, &got, &want);
    }
}

// The device object's sum of the row, compared mod q with mld_poly_row's.
static void compare_device_row(const mld_poly *a, const mld_poly *b, unsigned total,
                               const mld_poly *want) {
    mld_poly device;
    mld_poly_pointwise(&device, &a[0], &b[0]);
    for (unsigned k = 1; k < total; k++) {
        mld_poly_pointwise_acc(&device, &a[k], &b[k]);
    }
    compared++;
    for (size_t i = 0; i < MLD_N; i++) {
        int64_t difference = (int64_t)device.coeffs[i] - want->coeffs[i];
        if (mld_reduce32((int32_t)difference) != 0) {
            row_differs("on a device object's sums, mod q", 0, i, device.coeffs[i],
                        want->coeffs[i]);
            return;
        }
    }
}

// The row on every path, whole, in steps, written over an operand and as a device object sums it.
static void compare_row(const char *what, const mld_poly *a, const mld_poly *b) {
    for (unsigned total = 1; total <= MLD_ROW_PRODUCTS; total++) {
        mld_poly want = {{0}};
        ROWS[0](&want, NULL, a, b, total, MLD_ROW_FIRST | MLD_ROW_LAST);
        for (int path = 1; path < paths; path++) {
            if (total > path_products(path)) {
                continue;
            }
            mld_poly got = {{0}};
            ROWS[path](&got, NULL, a, b, total, MLD_ROW_FIRST | MLD_ROW_LAST);
            compare_polys(what, path, &got, &want);
        }
        for (unsigned step = 1; step < total && step <= 4; step++) {
            compare_row_steps(a, b, total, step);
        }
        compare_device_row(a, b, total, &want);
    }
}

// The row of each path's most entries written over its first entry, then over its first
// coefficient of the vector, on every path. The verifier writes its row of w over the first
// coefficient of the vector, NTT(t1[i] * 2^d).
static void compare_row_aliases(const mld_poly *a, const mld_poly *b) {
    for (int path = 0; path < paths; path++) {
        unsigned total = path_products(path);
        mld_poly want = {{0}};
        ROWS[0](&want, NULL, a, b, total, MLD_ROW_FIRST | MLD_ROW_LAST);
        mld_poly over_a[MLD_ROW_PRODUCTS];
        mld_poly over_b[MLD_ROW_PRODUCTS];
        memcpy(over_a, a, sizeof over_a);
        memcpy(over_b, b, sizeof over_b);
        ROWS[path](&over_a[0], NULL, over_a, b, total, MLD_ROW_FIRST | MLD_ROW_LAST);
        ROWS[path](&over_b[0], NULL, a, over_b, total, MLD_ROW_FIRST | MLD_ROW_LAST);
        compare_polys("written over its first entry", path, &over_a[0], &want);
        compare_polys("written over the vector", path, &over_b[0], &want);
    }
}

// The largest sums: every entry at sign_a (q - 1) and every coefficient of the vector at
// sign_b MLD_NTT_MAX.
static void row_edge_cases(void) {
    static mld_poly a[MLD_ROW_PRODUCTS];
    static mld_poly b[MLD_ROW_PRODUCTS];
    for (int signs = 0; signs < 4; signs++) {
        for (unsigned k = 0; k < MLD_ROW_PRODUCTS; k++) {
            fill(&a[k], (signs & 1) != 0 ? -(MLD_Q - 1) : MLD_Q - 1);
            fill(&b[k], (signs & 2) != 0 ? -MLD_NTT_MAX : MLD_NTT_MAX);
        }
        compare_row("at the bounds", a, b);
    }
}

// An entry of A in [0, q), and a vector coefficient in [-MLD_NTT_MAX, MLD_NTT_MAX].
static void row_random_cases(void) {
    static mld_poly a[MLD_ROW_PRODUCTS];
    static mld_poly b[MLD_ROW_PRODUCTS];
    for (int c = 0; c < CASES / 10; c++) {
        for (unsigned k = 0; k < MLD_ROW_PRODUCTS; k++) {
            for (size_t i = 0; i < MLD_N; i++) {
                uint64_t draw = rng_next();
                a[k].coeffs[i] = below(draw, MLD_Q);
                b[k].coeffs[i] = below(draw >> 32, 2U * MLD_NTT_MAX + 1) - MLD_NTT_MAX;
            }
        }
        compare_row("over entries of A and an NTT's output", a, b);
        compare_row_aliases(a, b);
    }
}

// The first loop of the fused product on every path, and the whole product of the dispatcher
// with a cpu that runs the lanes where this run compares them.
static void compare_plus(const char *what, const mld_poly *a, const mld_poly *b,
                         const mld_poly *addend) {
    mld_poly want;
    product_plus_loop(&want, a, b, addend);
    for (int path = 2; path < paths; path++) {
        mld_poly got = {{0}};
        PLUSES[path](&got, a, b, addend);
        compare_polys(what, path, &got, &want);
        mld_poly over = *addend;
        PLUSES[path](&over, a, b, &over);
        compare_polys("the fused product written over its addend", path, &over, &want);
    }
    mld_poly whole;
    mlds_poly_product_plus(&whole, a, b, addend);
    uint32_t cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
#ifdef __x86_64__
    cpu |= paths > 2 ? CH_CPU_AVX2 : 0U;
    cpu |= paths > 3 ? CH_CPU_AVX512 : 0U;
#endif
    mld_poly got;
    mlds_product_plus(paths > 2 ? cpu : 0U, &got, a, b, addend);
    compare_polys("the whole fused product", paths > 2 ? 2 : 1, &got, &whole);
}

static void plus_cases(void) {
    mld_poly a;
    mld_poly b;
    mld_poly addend;
    for (size_t i = 0; i < EDGE_COUNT; i++) {
        for (size_t j = 0; j < EDGE_COUNT; j++) {
            fill(&a, EDGES[i]);
            fill(&b, EDGES[j]);
            fill(&addend, EDGES[(i + j) % EDGE_COUNT]);
            compare_plus("the fused product at the edges", &a, &b, &addend);
        }
    }
    for (int c = 0; c < CASES; c++) {
        for (size_t i = 0; i < MLD_N; i++) {
            uint64_t draw = rng_next();
            a.coeffs[i] = (int32_t)(uint32_t)draw;
            b.coeffs[i] = (int32_t)(uint32_t)(draw >> 32);
            addend.coeffs[i] = (int32_t)(uint32_t)rng_next();
        }
        compare_plus("the fused product over all of int32", &a, &b, &addend);
    }
}

static void row_cases(void) {
    row_edge_cases();
    row_random_cases();
    plus_cases();
}

#endif
