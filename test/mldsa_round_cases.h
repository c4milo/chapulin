// The equivalence cases of the round's lanes, of mlds_pack and of the
// lanes' own tables of twiddle factors, which
// test/mldsa_vector_equiv_test.c alone includes, after its counters, its
// generator and CASES (docs/decisions.md 317, 322 and 360).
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

// The three calls of the round that run on sixteen lanes as well (docs/decisions.md 329).
typedef struct {
    const char *center_name;
    const char *low_check_name;
    const char *hints_name;
    void (*center)(mld_poly *p);
    uint32_t (*low_check)(mld_poly *w, const mld_poly *cs2);
    uint32_t (*hints)(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                      uint32_t *count);
} round_calls;

// The eight lanes', and on x86-64 the sixteen lanes', which run where paths is 4.
static const round_calls ROUND_CALLS[] = {
    {"mld_vector_center", "mld_vector_low_check", "mld_vector_hints", mld_vector_center,
     mld_vector_low_check, mld_vector_hints},
#ifdef __x86_64__
    {"mld_avx512_center", "mld_avx512_low_check", "mld_avx512_hints", mld_avx512_center,
     mld_avx512_low_check, mld_avx512_hints},
#endif
};

static size_t round_calls_run(void) {
    return paths == 4 ? 2 : 1;
}

// The name of a call and the part of its output a comparison reads.
static void compare_part(const char *call, const char *part, int equal) {
    char what[96];
    (void)snprintf(what, sizeof what, "%s's %s", call, part);
    compare_round(what, equal);
}

static void round_case_calls(const round_calls *calls, const mld_poly *w, const mld_poly *x) {
    mld_poly lanes;
    mld_poly loop;
    lanes = *x;
    calls->center(&lanes);
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_center(x->coeffs[n]);
    }
    compare_round(calls->center_name, memcmp(&lanes, &loop, sizeof loop) == 0);

    // The low check and the hints read x as c s2 and c t0, centered.
    mld_poly cs = *x;
    mld_vector_center(&cs);
    lanes = *w;
    uint32_t lanes_reject = calls->low_check(&lanes, &cs);
    uint32_t loop_reject = 0;
    int32_t r0 = 0;
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_freeze(w->coeffs[n] - cs.coeffs[n]);
        (void)mlds_decompose(loop.coeffs[n], &r0);
        loop_reject |= mlds_at_least(r0, MLD_GAMMA2 - MLD_BETA);
    }
    compare_part(calls->low_check_name, "coefficients", memcmp(&lanes, &loop, sizeof loop) == 0);
    compare_part(calls->low_check_name, "verdict", lanes_reject == loop_reject);

    uint8_t lanes_hints[MLD_N / 8];
    uint8_t loop_hints[MLD_N / 8];
    for (size_t b = 0; b < sizeof lanes_hints; b++) {
        lanes_hints[b] = loop_hints[b] = (uint8_t)(b * 37U);
    }
    uint32_t lanes_count = 3;
    uint32_t loop_count = 3;
    lanes_reject = calls->hints(w, &cs, lanes_hints, &lanes_count);
    loop_reject = 0;
    for (size_t n = 0; n < MLD_N; n++) {
        loop_reject |= mlds_at_least(cs.coeffs[n], MLD_GAMMA2);
        int32_t before = mlds_decompose(w->coeffs[n], &r0);
        int32_t after = mlds_decompose(mlds_freeze(w->coeffs[n] + cs.coeffs[n]), &r0);
        uint32_t hint = before != after;
        loop_hints[n / 8] |= (uint8_t)(hint << (n % 8));
        loop_count += hint;
    }
    compare_part(calls->hints_name, "bits",
                 memcmp(lanes_hints, loop_hints, sizeof loop_hints) == 0);
    compare_part(calls->hints_name, "count", lanes_count == loop_count);
    compare_part(calls->hints_name, "verdict", lanes_reject == loop_reject);
}

static void round_case(const mld_poly *w, const mld_poly *x, const uint8_t bytes[MLD_Z_BYTES]) {
    for (size_t k = 0; k < round_calls_run(); k++) {
        round_case_calls(&ROUND_CALLS[k], w, x);
    }
    mld_poly lanes;
    mld_poly loop;
    int32_t r0 = 0;
    lanes = *x;
    mld_vector_freeze(&lanes);
    for (size_t n = 0; n < MLD_N; n++) {
        loop.coeffs[n] = mlds_freeze(x->coeffs[n]);
    }
    compare_round("mld_vector_freeze", memcmp(&lanes, &loop, sizeof loop) == 0);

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

static void round_call_cases(void) {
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

// The lanes' UseHint against mld_poly_use_hint: on arm64 mld_vector_use_hint (docs/decisions.md
// 355), and on x86-64 mld_avx512_use_hint where paths is 4 (docs/decisions.md 329). A case draws
// w over all of int32, over [0, q) or from ROUND_EDGES with q taken off at random, and keeps
// each position in its list at a rate of none, one in eight, one in two or all, in increasing
// order, as mldsa.c requires.
static void use_hint_draw_w(mld_poly *w, unsigned c) {
    size_t edges = sizeof ROUND_EDGES / sizeof ROUND_EDGES[0];
    for (size_t n = 0; n < MLD_N; n++) {
        uint64_t draw = rng_next();
        if (c % 3 == 0) {
            w->coeffs[n] = (int32_t)(uint32_t)draw;
        } else if (c % 3 == 1) {
            w->coeffs[n] = (int32_t)(draw % MLD_Q);
        } else {
            w->coeffs[n] = ROUND_EDGES[draw % edges] - (int32_t)((draw >> 8) & 1) * MLD_Q;
        }
    }
}

// The list of increasing positions, each kept at the rate of the case: none, one in eight, one
// in two or all. Returns the count.
static size_t use_hint_draw_list(uint8_t hints[MLD_N], unsigned c) {
    static const uint64_t one_in[4] = {0, 8, 2, 1};
    uint64_t rate = one_in[(c / 3) % 4];
    size_t hint_count = 0;
    for (unsigned n = 0; n < MLD_N; n++) {
        uint64_t draw = rng_next();
        if (rate != 0 && draw % rate == 0) {
            hints[hint_count++] = (uint8_t)n;
        }
    }
    return hint_count;
}

typedef void (*use_hint_call)(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                              size_t hint_count);

static void use_hint_cases(const char *name, use_hint_call use_hint) {
    static mld_poly w;
    uint8_t hints[MLD_N];
    uint8_t lanes_out[MLD_W1_BYTES];
    uint8_t loop_out[MLD_W1_BYTES];
    for (unsigned c = 0; c < CASES; c++) {
        use_hint_draw_w(&w, c);
        size_t hint_count = use_hint_draw_list(hints, c);
        memset(lanes_out, 0xa5, sizeof lanes_out);
        use_hint(lanes_out, &w, hints, hint_count);
        mld_poly_use_hint(loop_out, &w, hints, hint_count);
        compare_round(name, memcmp(lanes_out, loop_out, sizeof loop_out) == 0);
    }
}

// The polynomial of the 256 values from first, each below q, and 0 past
// q - 1.
static void sweep_values(mld_poly *p, int32_t first) {
    for (size_t n = 0; n < MLD_N; n++) {
        int32_t r = first + (int32_t)n;
        p->coeffs[n] = r < MLD_Q ? r : 0;
    }
}

// w1 and UseHint with a hint at each position, over every r in [0, q):
// w1 holds each r1, and UseHint moves r1 up where r0 is above 0 and down
// elsewhere, so it reads the sign of each r0.
static void sweep_w1_and_use_hint(const char *use_hint_name, use_hint_call use_hint) {
    static mld_poly w;
    mld_poly loop;
    uint8_t lanes_out[MLD_W1_BYTES];
    uint8_t loop_out[MLD_W1_BYTES];
    uint8_t every[MLD_N];
    int32_t r0 = 0;
    for (size_t n = 0; n < MLD_N; n++) {
        every[n] = (uint8_t)n;
    }
    for (int32_t first = 0; first < MLD_Q; first += MLD_N) {
        sweep_values(&w, first);
        mld_vector_w1(lanes_out, &w);
        for (size_t n = 0; n < MLD_N; n++) {
            loop.coeffs[n] = mlds_decompose(w.coeffs[n], &r0);
        }
        mlds_pack(loop_out, &loop, 4, 0);
        compare_round("mld_vector_w1 over [0, q)",
                      memcmp(lanes_out, loop_out, sizeof loop_out) == 0);
        if (use_hint != NULL) {
            use_hint(lanes_out, &w, every, MLD_N);
            mld_poly_use_hint(loop_out, &w, every, MLD_N);
            compare_round(use_hint_name, memcmp(lanes_out, loop_out, sizeof loop_out) == 0);
        }
    }
}

// One call of a low check on w with c s2 at 0, against the loop's verdict.
static void sweep_low_check_call(const round_calls *calls, const mld_poly *w, uint32_t expected) {
    mld_poly lanes = *w;
    static const mld_poly zero;
    compare_part(calls->low_check_name, "verdict over [0, q)",
                 calls->low_check(&lanes, &zero) == expected);
}

// The low check's verdict over every r in [0, q), which reads |r0| against
// gamma2 - beta. A call holds 256 values that pass, or one value that
// fails among zeros, which pass, so each verdict tests each value.
static void sweep_low_check(const round_calls *calls) {
    static mld_poly passing;
    static mld_poly failing;
    size_t held = 0;
    int32_t r0 = 0;
    for (int32_t r = 0; r < MLD_Q; r++) {
        (void)mlds_decompose(r, &r0);
        if (mlds_at_least(r0, MLD_GAMMA2 - MLD_BETA) != 0) {
            failing.coeffs[(size_t)r % MLD_N] = r;
            sweep_low_check_call(calls, &failing, 1);
            failing.coeffs[(size_t)r % MLD_N] = 0;
            continue;
        }
        passing.coeffs[held++] = r;
        if (held == MLD_N) {
            sweep_low_check_call(calls, &passing, 0);
            held = 0;
        }
    }
    memset(passing.coeffs + held, 0, (MLD_N - held) * sizeof passing.coeffs[0]);
    sweep_low_check_call(calls, &passing, 0);
}

// Every r in [0, q) through each call that takes the high bits of a
// coefficient (docs/decisions.md 356). A fault in the case r - r0 = q - 1
// can change r0 at one value alone, which the random draws miss.
static void high_bits_sweep(use_hint_call use_hint) {
    sweep_w1_and_use_hint("UseHint with every hint over [0, q)", use_hint);
    for (size_t k = 0; k < round_calls_run(); k++) {
        sweep_low_check(&ROUND_CALLS[k]);
    }
}

// The round's calls on the lanes, and UseHint on the lanes: NEON's on arm64, and on x86-64 the
// sixteen lanes' where paths is 4.
static void round_cases(void) {
    round_call_cases();
#ifdef __x86_64__
    if (paths == 4) {
        use_hint_cases("mld_avx512_use_hint", mld_avx512_use_hint);
    }
    high_bits_sweep(paths == 4 ? mld_avx512_use_hint : NULL);
#else
    use_hint_cases("mld_vector_use_hint", mld_vector_use_hint);
    high_bits_sweep(mld_vector_use_hint);
#endif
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

static void table_case(const char *table, int64_t got, int64_t want) {
    compared++;
    if (got != want) {
        failures++;
        (void)fprintf(stderr, "mldsa vector equivalence: an entry of %s is %lld, not %lld\n", table,
                      (long long)got, (long long)want);
    }
}

// zeta 2^32 - zeta_twisted q, the rule of mldsa_zetas_remainder.h.
static int64_t remainder_of(int32_t zeta, int32_t zeta_twisted) {
    return (int64_t)zeta * ((int64_t)1 << 32) - (int64_t)zeta_twisted * MLD_Q;
}

// Each entry of mldsa_zetas_remainder.h, which the AVX2 and the AVX-512
// lanes read, and of mldsa_zetas_halved.h, which the NEON lanes read,
// against the rule its header states. It runs on every architecture, since
// it reads the tables alone.
static void zetas_table_cases(void) {
    for (size_t k = 0; k < MLD_N; k++) {
        table_case("MLD_ZETAS_REMAINDER", MLD_ZETAS_REMAINDER[k],
                   remainder_of(MLD_ZETAS[k], MLD_ZETAS_TWISTED[k]));
        table_case("MLD_ZETAS_HALVED", 2 * (int64_t)MLD_ZETAS_HALVED[k], MLD_ZETAS_TWISTED[k]);
    }
    table_case("MLD_INVNTT_FACTOR_REMAINDER", MLD_INVNTT_FACTOR_REMAINDER,
               remainder_of(MLD_INVNTT_FACTOR, MLD_INVNTT_FACTOR_TWISTED));
    table_case("MLD_ZETA_LAST_SCALED_REMAINDER", MLD_ZETA_LAST_SCALED_REMAINDER,
               remainder_of(MLD_ZETA_LAST_SCALED, MLD_ZETA_LAST_SCALED_TWISTED));
}

#endif
