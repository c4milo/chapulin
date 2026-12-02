// P-521's field and key exchange against vectors Python computed
// (test/gen_p521_vectors.py), plus the boundaries and the refusals a
// generator does not write (docs/decisions.md 258). A host server object
// alone holds P-521, so this binary is a host one alone: check runs it under
// each CPU value a vector binary takes, and TEST_WIDEMUL hands the key
// exchange's dispatchers the answer of that value, so both copies run.
//
// The field vectors run on p521_field.c under its own names. The native
// copy is the same source on the native multiply, and the key exchanges
// under WIDEMUL_CONSTANT_TIME run it.
#include <stdio.h>
#include <string.h>

#include "p521_ecdh.h"
#include "p521_field.h"
#include "p521_vectors.h"
#include "test_widemul.h"

#ifndef CH_CPU_RUNTIME
#error "test/p521_test.c tests a host server object's P-521: build it with -DCH_CPU_RUNTIME"
#endif

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

// The byte a refused call must not leave behind.
#define POISON 0xaa

static int all_zero(const uint8_t *b, size_t n) {
    uint8_t bits = 0;
    for (size_t i = 0; i < n; i++) {
        bits |= b[i];
    }
    return bits == 0;
}

// o = op(a, b) through the bytes, and whether the bytes are want.
static int field_case(void (*op)(p521_fe *, const p521_fe *, const p521_fe *),
                      const uint8_t a[P521_FE_LEN], const uint8_t b[P521_FE_LEN],
                      const uint8_t want[P521_FE_LEN]) {
    p521_fe x;
    p521_fe y;
    uint8_t got[P521_FE_LEN];
    p521_fe_from_bytes(&x, a);
    p521_fe_from_bytes(&y, b);
    op(&x, &x, &y); // the output over the first input, as the point code writes it
    p521_fe_to_bytes(got, &x);
    return memcmp(got, want, P521_FE_LEN) == 0;
}

static void run_field_cases(void) {
    for (size_t i = 0; i < COUNT(p521_field_vectors); i++) {
        const uint8_t *a = p521_field_vectors[i].a;
        const uint8_t *b = p521_field_vectors[i].b;
        CHECK(field_case(p521_fe_add, a, b, p521_field_vectors[i].sum));
        CHECK(field_case(p521_fe_sub, a, b, p521_field_vectors[i].difference));
        CHECK(field_case(p521_fe_mul, a, b, p521_field_vectors[i].product));
        p521_fe x;
        uint8_t got[P521_FE_LEN];
        p521_fe_from_bytes(&x, a);
        CHECK(p521_fe_reduced_mask(&x) == UINT32_MAX);
        p521_fe_inv(&x, &x);
        p521_fe_to_bytes(got, &x);
        CHECK(memcmp(got, p521_field_vectors[i].inverse, P521_FE_LEN) == 0);
    }
}

// p and the values about it: p - 1 is an element, p and 2^528 - 1 are not.
static void run_reduced_mask(void) {
    uint8_t bytes[P521_FE_LEN];
    p521_fe x;
    memset(bytes, 0xff, sizeof bytes);
    bytes[0] = 0x01;
    p521_fe_from_bytes(&x, bytes);
    CHECK(p521_fe_reduced_mask(&x) == 0);
    bytes[P521_FE_LEN - 1] = 0xfe;
    p521_fe_from_bytes(&x, bytes);
    CHECK(p521_fe_reduced_mask(&x) == UINT32_MAX);
    memset(bytes, 0xff, sizeof bytes);
    p521_fe_from_bytes(&x, bytes);
    CHECK(p521_fe_reduced_mask(&x) == 0);
}

static void run_ecdh_cases(void) {
    for (size_t i = 0; i < COUNT(p521_ecdh_vectors); i++) {
        uint8_t priv[P521_SCALAR_LEN];
        uint8_t pub[P521_POINT_LEN];
        uint8_t out[P521_SECRET_LEN];
        CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, p521_ecdh_vectors[i].draw, priv, pub) == 1);
        CHECK(memcmp(pub, p521_ecdh_vectors[i].pub, P521_POINT_LEN) == 0);
        // The private key is the draw's low 521 bits.
        CHECK(priv[0] == (p521_ecdh_vectors[i].draw[0] & 1U));
        CHECK(memcmp(priv + 1, p521_ecdh_vectors[i].draw + 1, P521_SCALAR_LEN - 1) == 0);
        CHECK(widemul_p521_ecdh_point_valid(TEST_WIDEMUL, p521_ecdh_vectors[i].peer) == 1);
        CHECK(widemul_p521_ecdh(TEST_WIDEMUL, priv, p521_ecdh_vectors[i].peer, out) == 1);
        CHECK(memcmp(out, p521_ecdh_vectors[i].secret, P521_SECRET_LEN) == 0);
    }
}

// Each refused point, against the scalar 1: the call answers 0 and leaves
// zero bytes.
static void refuse_point(const uint8_t point[P521_POINT_LEN]) {
    uint8_t one[P521_SCALAR_LEN] = {0};
    uint8_t out[P521_SECRET_LEN];
    one[P521_SCALAR_LEN - 1] = 1;
    memset(out, POISON, sizeof out);
    CHECK(widemul_p521_ecdh_point_valid(TEST_WIDEMUL, point) == 0);
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, one, point, out) == 0);
    CHECK(all_zero(out, sizeof out));
}

static void run_bad_points(void) {
    uint8_t point[P521_POINT_LEN];
    memcpy(point, p521_ecdh_vectors[0].peer, sizeof point);
    point[P521_POINT_LEN - 1] ^= 1; // off the curve
    refuse_point(point);
    memcpy(point, p521_ecdh_vectors[0].peer, sizeof point);
    point[0] = 0x02; // the compressed form's tag
    refuse_point(point);
    point[0] = 0x00; // the point at infinity's one-byte form, padded
    refuse_point(point);
    memset(point, 0, sizeof point);
    point[0] = 0x04; // (0, 0), off the curve
    refuse_point(point);
    // X = p: one coordinate out of range, whatever Y holds.
    memcpy(point, p521_ecdh_vectors[0].peer, sizeof point);
    memset(point + 1, 0xff, P521_FE_LEN);
    point[1] = 0x01;
    refuse_point(point);
    // Y with a bit at 521 or above.
    memcpy(point, p521_ecdh_vectors[0].peer, sizeof point);
    point[1 + P521_FE_LEN] |= 0x02;
    refuse_point(point);
}

// The scalar's range: n - 1 works, n and 0 do not, and a draw whose low
// 521 bits are n or above, or zero, is refused with both outputs zero.
static void run_scalar_boundary(void) {
    static const uint8_t ORDER[P521_SCALAR_LEN] = {
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b,
        0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c,
        0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09};
    uint8_t draw[P521_SCALAR_LEN];
    uint8_t priv[P521_SCALAR_LEN];
    uint8_t pub[P521_POINT_LEN];
    uint8_t out[P521_SECRET_LEN];

    memcpy(draw, ORDER, sizeof draw);
    memset(priv, POISON, sizeof priv);
    memset(pub, POISON, sizeof pub);
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, draw, priv, pub) == 0);
    CHECK(all_zero(priv, sizeof priv) && all_zero(pub, sizeof pub));
    memset(out, POISON, sizeof out);
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, draw, p521_ecdh_vectors[0].peer, out) == 0);
    CHECK(all_zero(out, sizeof out));

    // n with the bits above 520 set: keygen drops them and refuses n.
    draw[0] |= 0xfe;
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, draw, priv, pub) == 0);
    // n - 1 with those bits set: keygen drops them and takes n - 1.
    draw[P521_SCALAR_LEN - 1] = 0x08;
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, draw, priv, pub) == 1);
    CHECK(priv[0] == 0x01);
    // The exchange reads all 528 bits: the same bytes are out of range there.
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, draw, p521_ecdh_vectors[0].peer, out) == 0);

    memset(draw, 0, sizeof draw);
    draw[0] = 0xfe; // zero once bits 521 to 527 are dropped
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, draw, priv, pub) == 0);
    draw[0] = 0;
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, draw, p521_ecdh_vectors[0].peer, out) == 0);
}

// Two key pairs agree on one secret.
static void run_agreement(void) {
    uint8_t priv_a[P521_SCALAR_LEN];
    uint8_t priv_b[P521_SCALAR_LEN];
    uint8_t pub_a[P521_POINT_LEN];
    uint8_t pub_b[P521_POINT_LEN];
    uint8_t secret_a[P521_SECRET_LEN];
    uint8_t secret_b[P521_SECRET_LEN];
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, p521_ecdh_vectors[2].draw, priv_a, pub_a) == 1);
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, p521_ecdh_vectors[3].draw, priv_b, pub_b) == 1);
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, priv_a, pub_b, secret_a) == 1);
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, priv_b, pub_a, secret_b) == 1);
    CHECK(memcmp(secret_a, secret_b, sizeof secret_a) == 0);
}

int main(int argc, char **argv) {
    test_take_cpu(argc, argv);
    run_field_cases();
    run_reduced_mask();
    run_ecdh_cases();
    run_bad_points();
    run_scalar_boundary();
    run_agreement();
    if (failures) {
        printf("p521_test: %d FAILURES\n", failures);
        return 1;
    }
    printf("p521_test: %zu field cases, %zu key exchanges, refusals, boundaries and agreement "
           "passed under answer %u\n",
           COUNT(p521_field_vectors), COUNT(p521_ecdh_vectors), (unsigned)TEST_WIDEMUL);
    return 0;
}
