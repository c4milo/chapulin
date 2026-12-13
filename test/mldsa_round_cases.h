// The equivalence cases of the round's lanes, of mlds_pack and of
// mldsa_zetas_qinv.h, which test/mldsa_vector_equiv_test.c alone includes,
// after its counters, its generator and CASES (docs/decisions.md 317 and
// 322).
#ifndef CH_TEST_MLDSA_ROUND_CASES_H
#define CH_TEST_MLDSA_ROUND_CASES_H

#if MLD_VECTOR_ROUND
// The round's lanes, AVX2 or NEON, against the signer's scalar loops
// (docs/decisions.md 317 and 322): each call's coefficients, bytes, verdict
// and count must equal the loop's.
static void compare_round(const char *what, int equal) {
    compared++;
    if (!equal) {
        failures++;
        (void)fprintf(stderr, "mldsa vector equivalence: %s differs from the loop\n", what);
    }
}

// A coefficient in [-(q - 1) / 2, (q - 1) / 2].
static int32_t centered(uint64_t draw) {
    return (int32_t)(draw % MLD_Q) - (MLD_Q - 1) / 2;
}

static void round_case(const mld_poly *w, const mld_poly *x, const uint8_t bytes[MLD_Z_BYTES]) {
    mld_poly lanes;
    mld_poly loop;
    lanes = *x;
    mld_vector_center(&lanes);
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_center(x->coeffs[n]);
    }
    compare_round("mld_vector_center", memcmp(&lanes, &loop, sizeof loop) == 0);
    lanes = *x;
    mld_vector_freeze(&lanes);
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_freeze(x->coeffs[n]);
    }
    compare_round("mld_vector_freeze", memcmp(&lanes, &loop, sizeof loop) == 0);

    // The low check and the hints read x as c s2 and c t0, centered.
    mld_poly cs = *x;
    mld_vector_center(&cs);
    lanes = *w;
    uint32_t lanes_reject = mld_vector_low_check(&lanes, &cs);
    uint32_t loop_reject = 0;
    int32_t r0 = 0;
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_freeze(w->coeffs[n] - cs.coeffs[n]);
        (void)mlds_decompose(loop.coeffs[n], &r0);
        loop_reject |= mlds_at_least(r0, MLD_GAMMA2 - MLD_BETA);
    }
    compare_round("mld_vector_low_check's coefficients", memcmp(&lanes, &loop, sizeof loop) == 0);
    compare_round("mld_vector_low_check's verdict", lanes_reject == loop_reject);

    uint8_t lanes_hints[MLD_N / 8];
    uint8_t loop_hints[MLD_N / 8];
    for (size_t b = 0; b < sizeof lanes_hints; b++) {
        lanes_hints[b] = loop_hints[b] = (uint8_t)(b * 37U);
    }
    uint32_t lanes_count = 3;
    uint32_t loop_count = 3;
    lanes_reject = mld_vector_hints(w, &cs, lanes_hints, &lanes_count);
    loop_reject = 0;
    for (size_t n = 0; n < MLD_N; n++) {
        loop_reject |= mlds_at_least(cs.coeffs[n], MLD_GAMMA2);
        int32_t before = mlds_decompose(w->coeffs[n], &r0);
        int32_t after = mlds_decompose(mlds_freeze(w->coeffs[n] + cs.coeffs[n]), &r0);
        uint32_t hint = before != after;
        loop_hints[n / 8] |= (uint8_t)(hint << (n % 8));
        loop_count += hint;
    }
    compare_round("mld_vector_hints's bits",
                  memcmp(lanes_hints, loop_hints, sizeof loop_hints) == 0);
    compare_round("mld_vector_hints's count", lanes_count == loop_count);
    compare_round("mld_vector_hints's verdict", lanes_reject == loop_reject);

    uint8_t lanes_w1[MLD_W1_BYTES];
    uint8_t loop_w1[MLD_W1_BYTES];
    mld_vector_w1(lanes_w1, w);
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_decompose(w->coeffs[n], &r0);
    }
    mlds_pack(loop_w1, &loop, 4, 0);
    compare_round("mld_vector_w1", memcmp(lanes_w1, loop_w1, sizeof loop_w1) == 0);

    mld_vector_unpack_mask(&lanes, bytes);
    mlds_unpack(&loop, bytes, 20, MLD_GAMMA1);
    compare_round("mld_vector_unpack_mask", memcmp(&lanes, &loop, sizeof loop) == 0);
}

// The values at which Decompose's r1 or r0 changes, and the ends of each
// range the callers give.
static const int32_t ROUND_EDGES[] = {0,
                                      1,
                                      MLD_GAMMA2 - MLD_BETA - 1,
                                      MLD_GAMMA2 - MLD_BETA,
                                      MLD_GAMMA2 - 1,
                                      MLD_GAMMA2,
                                      MLD_GAMMA2 + 1,
                                      2 * MLD_GAMMA2 - 1,
                                      2 * MLD_GAMMA2,
                                      (MLD_Q - 1) / 2,
                                      (MLD_Q + 1) / 2,
                                      MLD_Q - MLD_GAMMA2 - 1,
                                      MLD_Q - MLD_GAMMA2,
                                      MLD_Q - MLD_GAMMA2 + 1,
                                      MLD_Q - 2,
                                      MLD_Q - 1};

// One case's coefficient n: a case in four takes w and x from the edges, a
// case in four keeps the low bits of w and all of x small, so that each
// verdict is 0 as well as 1, and the other cases draw at random, x once
// over all of int32.
static void round_draw(unsigned c, size_t n, mld_poly *w, mld_poly *x) {
    size_t edges = sizeof ROUND_EDGES / sizeof ROUND_EDGES[0];
    uint64_t draw = rng_next();
    if (c % 4 == 0) {
        w->coeffs[n] = ROUND_EDGES[draw % edges];
        x->coeffs[n] = ROUND_EDGES[(draw >> 8) % edges] - (int32_t)((draw >> 16) & 1) * MLD_Q;
    } else if (c % 4 == 1) {
        int32_t low = centered(draw >> 8) % (MLD_GAMMA2 - MLD_BETA);
        w->coeffs[n] = mlds_freeze((int32_t)(draw % 16) * 2 * MLD_GAMMA2 + low);
        x->coeffs[n] = centered(draw >> 32) % (MLD_GAMMA2 / 8);
    } else {
        w->coeffs[n] = (int32_t)(draw % MLD_Q);
        x->coeffs[n] = c % 4 == 2 ? centered(draw >> 32) : (int32_t)(uint32_t)(draw >> 32);
    }
}

static void round_cases(void) {
    static mld_poly w;
    static mld_poly x;
    uint8_t bytes[MLD_Z_BYTES];
    for (unsigned c = 0; c < CASES; c++) {
        for (size_t n = 0; n < MLD_N; n++) {
            round_draw(c, n, &w, &x);
        }
        if (c % 8 == 5) {
            // One coefficient of a small case at the bound of the ct0 check.
            x.coeffs[rng_next() % MLD_N] = (c % 16 == 5) ? MLD_GAMMA2 : -MLD_GAMMA2;
        }
        for (size_t b = 0; b < sizeof bytes; b++) {
            bytes[b] = (uint8_t)rng_next();
        }
        round_case(&w, &x, bytes);
    }
}
#endif // MLD_VECTOR_ROUND

// mlds_pack against the bit loop of FIPS 204 Algorithms 16 and 17, at each
// width and offset the signer packs with, on random coefficients of all of
// int32. A host object packs on a copy for each width (docs/decisions.md
// 317), and a device object on the loop.
static void pack_reference(uint8_t *out, const mld_poly *p, unsigned bits, int32_t offset) {
    memset(out, 0, (size_t)32 * bits);
    for (size_t n = 0; n < MLD_N; n++) {
        uint32_t value = (uint32_t)p->coeffs[n];
        if (offset != 0) {
            value = (uint32_t)offset - value;
        }
        for (unsigned b = 0; b < bits; b++) {
            size_t at = n * bits + b;
            out[at / 8] |= (uint8_t)(((value >> b) & 1U) << (at % 8));
        }
    }
}

static void pack_cases(void) {
    static const struct {
        unsigned bits;
        int32_t offset;
    } widths[] = {
        {3,  2         },
        {4,  0         },
        {10, 0         },
        {13, 1 << 12   },
        {20, MLD_GAMMA1},
    };
    static mld_poly p;
    uint8_t packed[32 * 20];
    uint8_t expected[32 * 20];
    for (unsigned c = 0; c < CASES; c++) {
        for (size_t n = 0; n < MLD_N; n++) {
            p.coeffs[n] = (int32_t)(uint32_t)rng_next();
        }
        for (size_t w = 0; w < sizeof widths / sizeof widths[0]; w++) {
            unsigned bits = widths[w].bits;
            mlds_pack(packed, &p, bits, widths[w].offset);
            pack_reference(expected, &p, bits, widths[w].offset);
            compared++;
            if (memcmp(packed, expected, (size_t)32 * bits) != 0) {
                failures++;
                (void)fprintf(stderr, "mldsa vector equivalence: mlds_pack at %u bits differs\n",
                              bits);
            }
        }
    }
}

// Each entry of mldsa_zetas_qinv.h, which the AVX2 lanes read, against
// the rule the header states: the low 32 bits of MLD_ZETAS[k] * q^-1. It
// runs on every architecture, since it reads two tables alone.
static void zetas_qinv_cases(void) {
    for (size_t k = 0; k < MLD_N; k++) {
        compared++;
        if ((uint32_t)MLD_ZETAS_QINV[k] != (uint32_t)MLD_ZETAS[k] * MLD_QINV) {
            failures++;
            (void)fprintf(stderr, "mldsa vector equivalence: MLD_ZETAS_QINV[%zu] is %d\n", k,
                          MLD_ZETAS_QINV[k]);
        }
    }
}

#endif
