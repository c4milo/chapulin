// The chain a client sends to a server (src/x509_client.h,
// docs/decisions.md 257): the two copies of x509.c and the call that picks
// one. bin/x509strict and bin/x509strict_ecdsa hold x509.c's text to its
// profile, field by field. This test holds what a copy changes:
//   - the copy that an algorithm picks, and the key it copies out;
//   - the leaf's one purpose, id-kp-clientAuth;
//   - the entry cap of the copy's algorithm, at its last length and one
//     byte past it.
// test/x509_client_read_tests.h holds the two readers of a leaf whose key
// a pin may name.
//
// `make check` builds it twice. bin/x509_client_test has the sizes of an
// RSA build. bin/x509_client_test_ecdsa defines CH_PIN_ECDSA, so its
// CH_X509_MAX is 768 and its CH_X509_KEY_MAX is 64. Each case gives the
// same result in both, because a copy takes its sizes from its own
// algorithm and not from the object's.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "handshake_message.h"
#include "x509_client.h"
#include "x509_client_vectors.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

// One algorithm's vectors (test/gen_x509_client_vectors.py).
typedef struct {
    uint8_t algorithm;
    const uint8_t *ca;
    size_t ca_len;
    const uint8_t *leaf;
    size_t leaf_len;
    const uint8_t *leaf_key;
    size_t leaf_key_len;
    const uint8_t *intermediate;
    size_t intermediate_len;
    const uint8_t *leaf_via_int;
    size_t leaf_via_int_len;
    const uint8_t *leaf_via_int_key;
    size_t leaf_via_int_key_len;
    const uint8_t *leaf_server;
    size_t leaf_server_len;
    const uint8_t *leaf_both;
    size_t leaf_both_len;
    const uint8_t *leaf_no_eku;
    size_t leaf_no_eku_len;
    const uint8_t *leaf_cap;
    size_t leaf_cap_len;
    const uint8_t *leaf_over;
    size_t leaf_over_len;
    size_t cap;
} vectors;

#define VECTORS(value, name, cap_value)                                                            \
    {value,                                                                                        \
     clientv_ca_##name,                                                                            \
     sizeof clientv_ca_##name,                                                                     \
     clientv_leaf_##name,                                                                          \
     sizeof clientv_leaf_##name,                                                                   \
     clientv_leaf_##name##_key,                                                                    \
     sizeof clientv_leaf_##name##_key,                                                             \
     clientv_int_##name,                                                                           \
     sizeof clientv_int_##name,                                                                    \
     clientv_leaf_via_int_##name,                                                                  \
     sizeof clientv_leaf_via_int_##name,                                                           \
     clientv_leaf_via_int_##name##_key,                                                            \
     sizeof clientv_leaf_via_int_##name##_key,                                                     \
     clientv_leaf_server_##name,                                                                   \
     sizeof clientv_leaf_server_##name,                                                            \
     clientv_leaf_both_##name,                                                                     \
     sizeof clientv_leaf_both_##name,                                                              \
     clientv_leaf_no_eku_##name,                                                                   \
     sizeof clientv_leaf_no_eku_##name,                                                            \
     clientv_leaf_cap_##name,                                                                      \
     sizeof clientv_leaf_cap_##name,                                                               \
     clientv_leaf_over_##name,                                                                     \
     sizeof clientv_leaf_over_##name,                                                              \
     cap_value}

static const vectors ecdsa = VECTORS(X509_CLIENT_ECDSA_P256, p256, CH_X509_DEFAULT_MAX_ECDSA);
static const vectors rsa = VECTORS(X509_CLIENT_RSA_PSS, rsa, CH_X509_DEFAULT_MAX_RSA);

// The CertificateEntry list of a case: each entry is a u24 length, the
// certificate, and an empty extensions vector (RFC 9846 §4.4.2). It holds
// three entries of one byte more than the longer cap: a reader's cases
// frame one entry more than the verifier takes.
static uint8_t list[3 * (CH_X509_DEFAULT_MAX_RSA + 1 + 5)];
static size_t list_len;

static void list_add(const uint8_t *cert, size_t n) {
    if (list_len + n + 5 > sizeof list) {
        (void)fprintf(stderr, "the list of a case does not hold its entries\n");
        exit(1);
    }
    list[list_len++] = (uint8_t)(n >> 16);
    list[list_len++] = (uint8_t)(n >> 8);
    list[list_len++] = (uint8_t)n;
    memcpy(list + list_len, cert, n);
    list_len += n;
    list[list_len++] = 0;
    list[list_len++] = 0;
}

static x509_client_leaf_info info;
static uint8_t alert;

// Verifies the list under ca with the copy of algorithm, with the alert
// seeded as srv_client_auth.c seeds it.
static int run(uint8_t algorithm, const uint8_t *ca, size_t ca_len) {
    alert = ALERT_BAD_CERTIFICATE;
    memset(&info, 0xa5, sizeof info);
    return x509_verify_client_leaf(0, algorithm, ca, ca_len, list, list_len, &info, &alert);
}

// One certificate as the whole list, under v's CA key and algorithm.
static int run_leaf(const vectors *v, const uint8_t *cert, size_t n) {
    list_len = 0;
    list_add(cert, n);
    return run(v->algorithm, v->ca, v->ca_len);
}

static int key_is(const uint8_t *key, size_t key_len) {
    return info.key_len == key_len && memcmp(info.key, key, key_len) == 0;
}

// A client leaf under the key of its CA: the copy of the algorithm
// verifies it and copies its key out.
static void test_leaf(const vectors *v) {
    CHECK(run_leaf(v, v->leaf, v->leaf_len) == CH_OK);
    CHECK(alert == ALERT_BAD_CERTIFICATE); // the seed, which no success changes
    CHECK(info.algorithm == v->algorithm);
    CHECK(key_is(v->leaf_key, v->leaf_key_len));
}

// The leaf and the one intermediate that signed it.
static void test_chain(const vectors *v) {
    list_len = 0;
    list_add(v->leaf_via_int, v->leaf_via_int_len);
    list_add(v->intermediate, v->intermediate_len);
    CHECK(run(v->algorithm, v->ca, v->ca_len) == CH_OK);
    CHECK(info.algorithm == v->algorithm);
    CHECK(key_is(v->leaf_via_int_key, v->leaf_via_int_key_len));
    // The leaf that the intermediate signed does not verify under the CA.
    CHECK(run_leaf(v, v->leaf_via_int, v->leaf_via_int_len) == CH_EAUTH);
    CHECK(alert == ALERT_UNKNOWN_CA);
}

// A key that did not sign the chain's head: the leaf's own key in the
// CA's place, and the CA's key at another length.
static void test_wrong_ca_key(const vectors *v) {
    list_len = 0;
    list_add(v->leaf, v->leaf_len);
    CHECK(run(v->algorithm, v->leaf_key, v->leaf_key_len) == CH_EAUTH);
    CHECK(alert == ALERT_UNKNOWN_CA);
    CHECK(run(v->algorithm, v->ca, v->ca_len - 1) == CH_EAUTH);
    CHECK(alert == ALERT_UNKNOWN_CA);
}

// The leaf's one purpose. A certificate that the same CA issued for a
// server, one with both purposes and one with no extendedKeyUsage each
// authenticate no client.
static void test_leaf_purpose(const vectors *v) {
    CHECK(run_leaf(v, v->leaf_server, v->leaf_server_len) == CH_EPROTO);
    CHECK(alert == ALERT_UNSUPPORTED_CERTIFICATE);
    CHECK(run_leaf(v, v->leaf_both, v->leaf_both_len) == CH_EPROTO);
    CHECK(alert == ALERT_UNSUPPORTED_CERTIFICATE);
    CHECK(run_leaf(v, v->leaf_no_eku, v->leaf_no_eku_len) == CH_EPROTO);
    CHECK(alert == ALERT_UNSUPPORTED_CERTIFICATE);
}

// The entry cap of the copy's algorithm: a leaf of exactly the cap
// verifies, and the same leaf one byte longer does not.
static void test_entry_cap(const vectors *v) {
    CHECK(v->leaf_cap_len == v->cap);
    CHECK(v->leaf_over_len == v->cap + 1);
    CHECK(run_leaf(v, v->leaf_cap, v->leaf_cap_len) == CH_OK);
    CHECK(key_is(v->leaf_key, v->leaf_key_len));
    CHECK(run_leaf(v, v->leaf_over, v->leaf_over_len) == CH_EPROTO);
    CHECK(alert == ALERT_BAD_CERTIFICATE);
}

// A chain of the other algorithm. A P-256 chain fits the RSA copy's cap,
// so that copy reads it and refuses its signature algorithm. An RSA
// certificate is longer than the ECDSA copy's cap, so that copy refuses
// the entry before it reads the certificate.
static void test_other_algorithm(void) {
    list_len = 0;
    list_add(ecdsa.leaf, ecdsa.leaf_len);
    CHECK(run(X509_CLIENT_RSA_PSS, rsa.ca, rsa.ca_len) == CH_EPROTO);
    CHECK(alert == ALERT_UNSUPPORTED_CERTIFICATE);
    list_len = 0;
    list_add(rsa.leaf, rsa.leaf_len);
    CHECK(rsa.leaf_len > ecdsa.cap);
    CHECK(run(X509_CLIENT_ECDSA_P256, ecdsa.ca, ecdsa.ca_len) == CH_EPROTO);
    CHECK(alert == ALERT_BAD_CERTIFICATE);
}

#include "x509_client_read_tests.h"

static void test_algorithm(const vectors *v) {
    test_leaf(v);
    test_chain(v);
    test_wrong_ca_key(v);
    test_leaf_purpose(v);
    test_entry_cap(v);
}

int main(void) {
    test_algorithm(&ecdsa);
    test_algorithm(&rsa);
    test_other_algorithm();
    test_readers(&ecdsa, clientv_leaf_p256_pin);
    test_readers(&rsa, clientv_leaf_rsa_pin);
    if (failures != 0) {
        (void)fprintf(stderr, "x509_client_test: %d checks failed\n", failures);
        return 1;
    }
    (void)printf("x509_client_test: OK\n");
    return 0;
}
