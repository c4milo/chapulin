// Proves: x509_verify_client_leaf (x509_client.c), the one caller of the
// copies of x509.c, for each algorithm of a clients' CA and each result a
// copy gives:
//   - it calls the copy of the algorithm once, and the other copy never;
//   - it hands that copy the caller's list, CA key, leaf and alert
//     unchanged, with the second pin slot empty;
//   - it returns the copy's result, and leaves the alert as the copy
//     left it;
//   - on CH_OK the leaf's algorithm is the caller's algorithm, and the
//     key the copy wrote is unchanged.
//
// The copies are stubs here. x509_client_parse_ecdsa and
// x509_client_parse_rsa prove the copies themselves. x509_client_mldsa
// compiles this file under PROFILE=cnsa2, whose server holds the
// ML-DSA-87 copy alone, which x509_client_parse_mldsa proves.
#include "harness.h"

#include "handshake_message.h"
#include "result.h"
#include "x509_client.h"

// What the harness gave the call, for the stubs to compare.
static const uint8_t *want_list;
static size_t want_list_len;
static const uint8_t *want_ca_key;
static size_t want_ca_key_len;
static x509_client_leaf_info *want_out;
static uint8_t *want_alert;

// What a stub did: how many times each copy ran, the result it gave, and
// the alert, the key and the key length it left.
static unsigned ecdsa_calls;
static unsigned rsa_calls;
static unsigned mldsa_calls;
static int copy_result;
static uint8_t copy_alert;
static uint8_t copy_key[X509_CLIENT_KEY_MAX];
static size_t copy_key_len;

// A copy's contract as its caller sees it (x509.h): any of the three
// results, an alert it may overwrite, and on CH_OK a key of the
// algorithm's length in the leaf.
static int copy_stub(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a, size_t ca_a_len,
                     const uint8_t *ca_key_b, size_t ca_b_len, x509_client_leaf_info *out,
                     uint8_t *alert, size_t key_len) {
    __CPROVER_assert(list == want_list && list_len == want_list_len, "copy: the caller's list");
    __CPROVER_assert(ca_key_a == want_ca_key && ca_a_len == want_ca_key_len,
                     "copy: the caller's CA key in the first slot");
    __CPROVER_assert(ca_key_b == NULL && ca_b_len == 0, "copy: the second slot is empty");
    __CPROVER_assert(out == want_out && alert == want_alert, "copy: the caller's leaf and alert");
    uint8_t pick = nondet_u8();
    copy_result = pick % 3 == 0 ? CH_OK : pick % 3 == 1 ? CH_EPROTO : CH_EAUTH;
    *alert = nondet_u8();
    copy_alert = *alert;
    fill_nondet(out->key, sizeof out->key);
    for (size_t i = 0; i < sizeof copy_key; i++) {
        copy_key[i] = out->key[i];
    }
    out->key_len = key_len;
    copy_key_len = key_len;
    // A value that names no algorithm, so the picker's own store shows.
    out->algorithm = 0;
    return copy_result;
}

#ifdef X509_CLIENT_MLDSA
int x509_client_chain_mldsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                            size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len,
                            x509_client_leaf_info *out, uint8_t *alert) {
    mldsa_calls++;
    return copy_stub(list, list_len, ca_key_a, ca_a_len, ca_key_b, ca_b_len, out, alert, 2592);
}
#else
int x509_client_chain_ecdsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                            size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len,
                            x509_client_leaf_info *out, uint8_t *alert) {
    ecdsa_calls++;
    return copy_stub(list, list_len, ca_key_a, ca_a_len, ca_key_b, ca_b_len, out, alert, 64);
}

int x509_client_chain_rsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                          size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len,
                          x509_client_leaf_info *out, uint8_t *alert) {
    rsa_calls++;
    size_t key_len = nondet_size_t();
    __CPROVER_assume(key_len >= 256 && key_len <= 384 && key_len % 8 == 0);
    return copy_stub(list, list_len, ca_key_a, ca_a_len, ca_key_b, ca_b_len, out, alert, key_len);
}
#endif

#include "x509_client.c"

int main(void) {
    // The picker reads no byte of the list or of the key, so one byte of
    // each stands for any length.
    static uint8_t list[1];
    static uint8_t ca_key[1];
    x509_client_leaf_info out;
    uint8_t alert = ALERT_BAD_CERTIFICATE; // the caller's documented seed
    uint8_t algorithm = nondet_u8();
#ifdef X509_CLIENT_MLDSA
    __CPROVER_assume(algorithm == X509_CLIENT_MLDSA87);
#else
    __CPROVER_assume(algorithm == X509_CLIENT_ECDSA_P256 || algorithm == X509_CLIENT_RSA_PSS);
#endif

    want_list = list;
    want_list_len = nondet_size_t();
    want_ca_key = ca_key;
    want_ca_key_len = nondet_size_t();
    want_out = &out;
    want_alert = &alert;

    int rc = x509_verify_client_leaf(algorithm, ca_key, want_ca_key_len, list, want_list_len, &out,
                                     &alert);

#ifdef X509_CLIENT_MLDSA
    __CPROVER_assert(mldsa_calls == 1 && ecdsa_calls == 0 && rsa_calls == 0,
                     "ML-DSA-87: the ML-DSA-87 copy alone, once");
#else
    if (algorithm == X509_CLIENT_ECDSA_P256) {
        __CPROVER_assert(ecdsa_calls == 1 && rsa_calls == 0 && mldsa_calls == 0,
                         "ECDSA: the P-256 copy alone, once");
    } else {
        __CPROVER_assert(ecdsa_calls == 0 && rsa_calls == 1 && mldsa_calls == 0,
                         "RSA-PSS: the RSA copy alone, once");
    }
#endif
    __CPROVER_assert(rc == copy_result, "the result is the copy's");
    __CPROVER_assert(alert == copy_alert, "the alert is as the copy left it");
    if (rc == CH_OK) {
        __CPROVER_assert(out.algorithm == algorithm, "success: the leaf names the algorithm");
        __CPROVER_assert(out.key_len == copy_key_len, "success: the key length is the copy's");
        for (size_t i = 0; i < sizeof copy_key; i++) {
            __CPROVER_assert(out.key[i] == copy_key[i], "success: the key is the copy's");
        }
    }
    return 0;
}
