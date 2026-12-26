// Proves: x509_verify_client_leaf (x509_client.c), the one caller of the
// copies of x509.c, for each algorithm of a clients' CA and each result a
// copy gives:
//   - it calls the copy of the algorithm once, and the other copy never;
//   - it hands that copy the caller's cpu value, list, CA key, leaf and
//     alert unchanged, with the second pin slot empty;
//   - it returns the copy's result, and leaves the alert as the copy
//     left it;
//   - on CH_OK the leaf's algorithm is the caller's algorithm, and the
//     key the copy wrote is unchanged.
//
// The copies are stubs here. x509_client_parse_ecdsa and
// x509_client_parse_rsa prove the copies themselves. x509_client_mldsa
// compiles this file under PROFILE=cnsa2, whose server holds the
// ML-DSA-87 copy alone, which x509_client_parse_mldsa proves.
// x509_client_host compiles it for a host server, which holds the three
// copies (docs/decisions.md 297).
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "result.h"
#include "x509_client.h"

// What the harness gave the call, for the stubs to compare.
static uint32_t want_cpu;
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
static int copy_stub(uint32_t cpu, const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                     size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len,
                     x509_client_leaf_info *out, uint8_t *alert, size_t key_len) {
    __CPROVER_assert(cpu == want_cpu, "copy: the caller's cpu value");
    __CPROVER_assert(list == want_list && list_len == want_list_len, "copy: the caller's list");
    __CPROVER_assert(ca_key_a == want_ca_key && ca_a_len == want_ca_key_len,
                     "copy: the caller's CA key in the first slot");
    __CPROVER_assert(ca_key_b == NULL && ca_b_len == 0, "copy: the second slot is empty");
    __CPROVER_assert(out == want_out && alert == want_alert, "copy: the caller's leaf and alert");
    uint8_t pick = nondet_u8();
    copy_result = pick % 3 == 0 ? CH_OK : pick % 3 == 1 ? CH_EPROTO : CH_EAUTH;
    *alert = nondet_u8();
    copy_alert = *alert;
    // The whole buffer, as one unknown slice: a loop of a byte at a time
    // over 2,592 bytes made the host formula peak at 2.5 GB.
    __CPROVER_havoc_slice(out->key, sizeof out->key);
    memcpy(copy_key, out->key, sizeof copy_key);
    out->key_len = key_len;
    copy_key_len = key_len;
    // A value that names no algorithm, so the picker's own store shows.
    out->algorithm = 0;
    return copy_result;
}

#ifdef X509_CLIENT_MLDSA
int x509_client_chain_mldsa(uint32_t cpu, const uint8_t *list, size_t list_len,
                            const uint8_t *ca_key_a, size_t ca_a_len, const uint8_t *ca_key_b,
                            size_t ca_b_len, x509_client_leaf_info *out, uint8_t *alert) {
    mldsa_calls++;
    return copy_stub(cpu, list, list_len, ca_key_a, ca_a_len, ca_key_b, ca_b_len, out, alert, 2592);
}
#endif
#ifdef X509_CLIENT_ALGORITHMS
int x509_client_chain_ecdsa(uint32_t cpu, const uint8_t *list, size_t list_len,
                            const uint8_t *ca_key_a, size_t ca_a_len, const uint8_t *ca_key_b,
                            size_t ca_b_len, x509_client_leaf_info *out, uint8_t *alert) {
    ecdsa_calls++;
    return copy_stub(cpu, list, list_len, ca_key_a, ca_a_len, ca_key_b, ca_b_len, out, alert, 64);
}

int x509_client_chain_rsa(uint32_t cpu, const uint8_t *list, size_t list_len,
                          const uint8_t *ca_key_a, size_t ca_a_len, const uint8_t *ca_key_b,
                          size_t ca_b_len, x509_client_leaf_info *out, uint8_t *alert) {
    rsa_calls++;
    size_t key_len = nondet_size_t();
    __CPROVER_assume(key_len >= 256 && key_len <= 384 && key_len % 8 == 0);
    return copy_stub(cpu, list, list_len, ca_key_a, ca_a_len, ca_key_b, ca_b_len, out, alert,
                     key_len);
}
#endif

#include "x509_client.c"

// An algorithm of a copy that the object holds.
static int copy_held(uint8_t algorithm) {
    int held = 0;
#ifdef X509_CLIENT_ALGORITHMS
    held |= algorithm == X509_CLIENT_ECDSA_P256 || algorithm == X509_CLIENT_RSA_PSS;
#endif
#ifdef X509_CLIENT_MLDSA
    held |= algorithm == X509_CLIENT_MLDSA87;
#endif
    return held;
}

int main(void) {
    // The picker reads no byte of the list or of the key, so one byte of
    // each stands for any length.
    static uint8_t list[1];
    static uint8_t ca_key[1];
    x509_client_leaf_info out;
    uint8_t alert = ALERT_BAD_CERTIFICATE; // the caller's documented seed
    uint8_t algorithm = nondet_u8();
    __CPROVER_assume(copy_held(algorithm));

    want_list = list;
    want_list_len = nondet_size_t();
    want_ca_key = ca_key;
    want_ca_key_len = nondet_size_t();
    want_out = &out;
    want_alert = &alert;

    want_cpu = nondet_u32();
    int rc = x509_verify_client_leaf(want_cpu, algorithm, ca_key, want_ca_key_len, list,
                                     want_list_len, &out, &alert);

    __CPROVER_assert(ecdsa_calls == (algorithm == X509_CLIENT_ECDSA_P256 ? 1U : 0U) &&
                         rsa_calls == (algorithm == X509_CLIENT_RSA_PSS ? 1U : 0U) &&
                         mldsa_calls == (algorithm == X509_CLIENT_MLDSA87 ? 1U : 0U),
                     "the copy of the algorithm alone, once");
    __CPROVER_assert(rc == copy_result, "the result is the copy's");
    __CPROVER_assert(alert == copy_alert, "the alert is as the copy left it");
    if (rc == CH_OK) {
        __CPROVER_assert(out.algorithm == algorithm, "success: the leaf names the algorithm");
        __CPROVER_assert(out.key_len == copy_key_len, "success: the key length is the copy's");
        // One unconstrained index stands for every byte of the leaf's buffer.
        size_t i = nondet_size_t();
        __CPROVER_assume(i < sizeof copy_key);
        __CPROVER_assert(out.key[i] == copy_key[i], "success: the key is the copy's");
    }
    return 0;
}
