// The chain a client sends to a server of PROFILE=cnsa2 (src/x509_client.h,
// docs/decisions.md 257): x509_client_mldsa.c, x509.c compiled once more
// under ML-DSA-87, and the call that picks it. bin/x509strict_mldsa holds
// x509.c's ML-DSA-87 text to its profile, field by field. This test holds
// what the copy changes:
//   - the call picks the copy, and the copy writes the leaf's whole key;
//   - the leaf's one purpose, id-kp-clientAuth, so a server's leaf fails;
//   - the entry cap of ML-DSA-87, CH_X509_DEFAULT_MAX_MLDSA, at its last
//     length and one byte past it;
//   - a chain of the leaf and its intermediate, and the refusals of a
//     stranger's CA key and of a CA key of another length.
// Each certificate is built at run time by test/mldsa_cert.h and signed by
// the test-only signer. The build defines CH_X509_CLIENT_TEST, which gives
// an object of the profile with no server role the verifier a server of
// the profile holds.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "ch_assert.h"
#include "handshake_message.h"
#include "mldsa_cert.h"
#include "x509_client.h"

#ifndef X509_CLIENT_MLDSA
#error "test/x509_client_mldsa_test.c checks the profile's copy: build it with -DCH_PROFILE_CNSA2"
#endif

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// The cap of an entry, which the profile's copy takes from its algorithm.
enum { cap = CH_X509_DEFAULT_MAX_MLDSA };

static mldsa_test_key root;
static mldsa_test_key inter;
static mldsa_test_key leaf_key;
static mldsa_test_key stranger;

static uint8_t list[2 * (cap + 5) + 64];
static size_t list_len;
static uint8_t alert;
static x509_client_leaf_info info;

static void list_reset(void) {
    list_len = 0;
}

static void list_put(const uint8_t *cert, size_t n) {
    list[list_len] = (uint8_t)(n >> 16);
    list[list_len + 1] = (uint8_t)(n >> 8);
    list[list_len + 2] = (uint8_t)n;
    memcpy(list + list_len + 3, cert, n);
    list[list_len + 3 + n] = 0;
    list[list_len + 4 + n] = 0;
    list_len += 5 + n;
}

// Verifies the list under the CA key of ca_len bytes, with the caller's
// bad_certificate seed.
static int verify(const uint8_t *ca, size_t ca_len) {
    alert = ALERT_BAD_CERTIFICATE;
    memset(&info, 0, sizeof info);
    return x509_verify_client_leaf(0, X509_CLIENT_MLDSA87, ca, ca_len, list, list_len, &info,
                                   &alert);
}

// The leaf of the client's key under issuer, in shape, alone in the list.
static void put_leaf(const mldsa_test_key *issuer, const mldsa_cert_shape *shape) {
    static uint8_t cert[cap + 64];
    size_t n = mldsa_cert_build(cert, leaf_key.pk, "device-07", issuer, "fleet-root", shape);
    list_reset();
    list_put(cert, n);
}

static int key_is_leaf(void) {
    return info.key_len == MLDSA87_PK_LEN && memcmp(info.key, leaf_key.pk, MLDSA87_PK_LEN) == 0;
}

static void test_leaf(void) {
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    put_leaf(&root, &shape);
    CHECK(verify(root.pk, MLDSA87_PK_LEN) == CH_OK);
    CHECK(alert == ALERT_BAD_CERTIFICATE); // the seed, which no success changes
    CHECK(info.algorithm == X509_CLIENT_MLDSA87);
    CHECK(key_is_leaf());
}

// A server's leaf, whose one purpose is serverAuth, authenticates no client.
static void test_leaf_purpose(void) {
    mldsa_cert_shape shape = {0};
    put_leaf(&root, &shape);
    CHECK(verify(root.pk, MLDSA87_PK_LEN) == CH_EPROTO);
    CHECK(alert == ALERT_UNSUPPORTED_CERTIFICATE);
}

// The CA key of a stranger, and the CA's key one byte short.
static void test_wrong_ca_key(void) {
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    put_leaf(&root, &shape);
    CHECK(verify(stranger.pk, MLDSA87_PK_LEN) == CH_EAUTH && alert == ALERT_UNKNOWN_CA);
    CHECK(verify(root.pk, MLDSA87_PK_LEN - 1) == CH_EAUTH && alert == ALERT_UNKNOWN_CA);
}

static void test_chain(void) {
    static uint8_t leaf_cert[cap + 64];
    static uint8_t int_cert[cap + 64];
    mldsa_cert_shape leaf_shape = {0};
    leaf_shape.client_auth = 1;
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    size_t leaf_n = mldsa_cert_build(leaf_cert, leaf_key.pk, "device-07", &inter,
                                     "fleet-intermediate", &leaf_shape);
    size_t int_n =
        mldsa_cert_build(int_cert, inter.pk, "fleet-intermediate", &root, "fleet-root", &int_shape);
    list_reset();
    list_put(leaf_cert, leaf_n);
    list_put(int_cert, int_n);
    CHECK(verify(root.pk, MLDSA87_PK_LEN) == CH_OK);
    CHECK(info.algorithm == X509_CLIENT_MLDSA87 && key_is_leaf());
    CHECK(verify(stranger.pk, MLDSA87_PK_LEN) == CH_EAUTH && alert == ALERT_UNKNOWN_CA);
}

// A certificate of the cap passes, and one byte more is refused before it
// is parsed.
static void test_entry_cap(void) {
    static uint8_t cert[cap + 64];
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    for (size_t want = cap; want <= (size_t)cap + 1; want++) {
        size_t n = 0;
        shape.name_pad = 0;
        for (int step = 0; step < 8 && n != want; step++) {
            n = mldsa_cert_build(cert, leaf_key.pk, "device-07", &root, "fleet-root", &shape);
            shape.name_pad = (size_t)((long)shape.name_pad + (long)want - (long)n);
        }
        CHECK(n == want);
        list_reset();
        list_put(cert, n);
        int rc = verify(root.pk, MLDSA87_PK_LEN);
        CHECK(want == cap ? rc == CH_OK && key_is_leaf()
                          : rc == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE);
    }
}

int main(void) {
    uint8_t seed[32] = {0};
    seed[0] = 1;
    mldsa_test_keygen(&root, seed);
    seed[0] = 2;
    mldsa_test_keygen(&inter, seed);
    seed[0] = 3;
    mldsa_test_keygen(&leaf_key, seed);
    seed[0] = 4;
    mldsa_test_keygen(&stranger, seed);
    test_leaf();
    test_leaf_purpose();
    test_wrong_ca_key();
    test_chain();
    test_entry_cap();
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("x509_client_mldsa_test: all checks passed\n");
    return 0;
}
