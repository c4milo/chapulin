// The twiddle factors of mldsa_zetas.h and Barrett's product with each one,
// mld_barrett_mul of mldsa_poly.h, which test/mldsa_test.c alone includes,
// after its CHECK and its mod_q (docs/decisions.md 360).
#ifndef CH_TEST_MLDSA_TWIDDLE_CASES_H
#define CH_TEST_MLDSA_TWIDDLE_CASES_H

static int64_t power_mod_q(int64_t base, unsigned e) {
    int64_t r = 1;
    for (unsigned i = 0; i < e; i++) {
        r = r * base % MLD_Q;
    }
    return r;
}

static unsigned bit_reverse8(unsigned k) {
    unsigned r = 0;
    for (unsigned b = 0; b < 8; b++) {
        r |= ((k >> b) & 1U) << (7 - b);
    }
    return r;
}

// zetas[k] = 1753^bitreverse8(k) mod q, centered, for k = 1..255
// (docs/decisions.md 360).
static void test_zetas(void) {
    const int64_t r_mod_q = (int64_t)(((uint64_t)1 << 32) % MLD_Q);
    for (unsigned k = 1; k < 256; k++) {
        int64_t want = power_mod_q(1753, bit_reverse8(k));
        CHECK(mod_q(MLD_ZETAS[k]) == want);
        CHECK(MLD_ZETAS[k] <= (MLD_Q - 1) / 2 && MLD_ZETAS[k] >= -(MLD_Q - 1) / 2);
    }
    // MLD_INVNTT_FACTOR * 256 = 2^32 mod q, and MLD_ZETA_LAST_SCALED =
    // MLD_INVNTT_FACTOR * -zetas[1] mod q, centered.
    CHECK(mod_q((int64_t)MLD_INVNTT_FACTOR * MLD_N) == r_mod_q);
    CHECK(mod_q(MLD_ZETA_LAST_SCALED) == mod_q((int64_t)MLD_INVNTT_FACTOR * -MLD_ZETAS[1]));
    CHECK(MLD_ZETA_LAST_SCALED <= (MLD_Q - 1) / 2 && MLD_ZETA_LAST_SCALED >= -(MLD_Q - 1) / 2);
}

// Twisted of spec/lean/Spec/MlDsaBarrett.lean: |z| <= (q - 1) / 2, and the
// twisted value is the even integer nearest z * 2^32 / q
// (docs/decisions.md 360).
static int twisted_matches(int32_t zeta, int32_t zeta_twisted) {
    int64_t gap = (int64_t)zeta * ((int64_t)1 << 32) - (int64_t)zeta_twisted * MLD_Q;
    return zeta_twisted % 2 == 0 && gap > -MLD_Q && gap < MLD_Q && zeta <= (MLD_Q - 1) / 2 &&
           zeta >= -(MLD_Q - 1) / 2;
}

static void test_twisted_tables(void) {
    for (unsigned k = 0; k < MLD_N; k++) {
        CHECK(twisted_matches(MLD_ZETAS[k], MLD_ZETAS_TWISTED[k]));
    }
    CHECK(twisted_matches(MLD_INVNTT_FACTOR, MLD_INVNTT_FACTOR_TWISTED));
    CHECK(twisted_matches(MLD_ZETA_LAST_SCALED, MLD_ZETA_LAST_SCALED_TWISTED));
}

// barrettMul of spec/lean/Spec/MlDsaBarrett.lean, over the integers and
// with no conversion to 32 bits: a z - floor((a zt + 2^31) / 2^32) q. That
// file proves its value under q and congruent to a z.
static int64_t barrett_model(int64_t a, int64_t zeta, int64_t zeta_twisted) {
    const int64_t divisor = (int64_t)1 << 32;
    int64_t sum = a * zeta_twisted + ((int64_t)1 << 31);
    int64_t remainder = sum % divisor;
    int64_t t = sum / divisor - (remainder < 0);
    return a * zeta - t * MLD_Q;
}

static void check_barrett(int32_t a, int32_t zeta, int32_t zeta_twisted) {
    int32_t product = mld_barrett_mul(a, zeta, zeta_twisted);
    CHECK(product == barrett_model(a, zeta, zeta_twisted));
    CHECK(product < MLD_Q && product > -MLD_Q);
    CHECK(mod_q(product) == mod_q((int64_t)zeta * a));
}

// Each twiddle factor, its negation and the inverse's two factors, on the
// ends of int32_t and on the values around them and around 0, q and 2^30.
static void test_barrett_edges(void) {
    const int32_t centers[] = {INT32_MIN + 2, INT32_MAX - 2, 0,          MLD_Q,
                               -MLD_Q,        (1 << 30),     -(1 << 30), (MLD_Q - 1) / 2};
    for (size_t n = 0; n < sizeof centers / sizeof centers[0]; n++) {
        for (int32_t offset = -2; offset <= 2; offset++) {
            int32_t a = centers[n] + offset;
            for (unsigned k = 1; k < MLD_N; k++) {
                check_barrett(a, MLD_ZETAS[k], MLD_ZETAS_TWISTED[k]);
                check_barrett(a, -MLD_ZETAS[k], -MLD_ZETAS_TWISTED[k]);
            }
            check_barrett(a, MLD_INVNTT_FACTOR, MLD_INVNTT_FACTOR_TWISTED);
            check_barrett(a, MLD_ZETA_LAST_SCALED, MLD_ZETA_LAST_SCALED_TWISTED);
        }
    }
}

#endif
