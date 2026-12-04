// Whether one certificate issued another (openssl/x509v3.h,
// X509_check_issued), the call curl makes for its issuer certificate. The
// table holds each pair's verdict at both lines. OpenSSL 3.6.5's and
// 4.0.3's X509_check_issued give the same verdicts over the same files,
// but where a row says otherwise (docs/decisions.md 267). Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_ISSUED_TESTS_H
#define OPENSSL_API_ISSUED_TESTS_H

#include <string.h>

#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include "openssl_api_pem_tests.h"
#include "openssl_api_test.h"

// The verdict at line 3 or at line 4.
#if CH_OPENSSL_API >= 4
#define ISSUED_BY_LINE(three, four) (four)
#else
#define ISSUED_BY_LINE(three, four) (three)
#endif

// One pair: the issuer's file, the subject's file, whether the subject
// is the issuer's own object or a second read of its file, and the
// verdict.
typedef struct {
    const char *issuer;
    const char *subject;
    int same_object;
    int verdict;
} issued_pair;

static const issued_pair issued_pairs[] = {
    {"issued_intermediate.pem", "issued_leaf.pem", 0, X509_V_OK},
    {"issued_root.pem", "issued_intermediate.pem", 0, X509_V_OK},
    {"issued_root.pem", "issued_leaf.pem", 0, X509_V_ERR_SUBJECT_ISSUER_MISMATCH},
    {"issued_leaf.pem", "issued_leaf.pem", 1, X509_V_ERR_SUBJECT_ISSUER_MISMATCH},
    {"issued_root.pem", "issued_root.pem", 1, X509_V_OK},
    {"issued_root.pem", "issued_root.pem", 0, X509_V_OK},
    {"issued_reserial_intermediate.pem", "issued_leaf.pem", 0, X509_V_OK},
    {"issued_reserial_intermediate.pem", "issued_serial_leaf.pem", 0,
     X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH},
    {"issued_intermediate.pem", "issued_serial_leaf.pem", 0, X509_V_OK},
    {"issued_twin_intermediate.pem", "issued_leaf.pem", 0, X509_V_ERR_AKID_SKID_MISMATCH},
    {"issued_rsa_intermediate.pem", "issued_leaf.pem", 0, X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH},
    {"issued_signing_intermediate.pem", "issued_leaf.pem", 0, X509_V_ERR_KEYUSAGE_NO_CERTSIGN},
    {"issued_leaf.pem", "issued_proxy.pem", 0, X509_V_OK},
    {"issued_cert_sign_leaf.pem", "issued_proxy.pem", 0, X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE},
    {"issued_leaf.pem", "issued_proxy_alt_name.pem", 0, X509_V_ERR_UNSPECIFIED},
    {"issued_bad_key_intermediate.pem", "issued_leaf.pem", 0, X509_V_ERR_NO_ISSUER_PUBLIC_KEY},
    {"issued_intermediate.pem", "issued_unknown_signature_leaf.pem", 0,
     X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM},
    {"issued_p384_root.pem", "issued_p384_root.pem", 1, X509_V_OK},
    {"issued_p521_root.pem", "issued_p521_root.pem", 1, X509_V_OK},
    {"issued_ed25519_root.pem", "issued_ed25519_root.pem", 1, X509_V_OK},
    {"issued_rsa_root.pem", "issued_rsa_root.pem", 1, X509_V_OK},
    {"client_mldsa_chain.pem", "client_mldsa_chain.pem", 1, X509_V_ERR_KEYUSAGE_NO_CERTSIGN},
    // OpenSSL decodes a secp256k1 key and takes the root at both lines.
    // chapulin computes on no such curve, so the layer finds no key: at
    // line 4 the root then does not sign itself.
    {"issued_secp256k1_root.pem", "issued_secp256k1_root.pem", 1,
     ISSUED_BY_LINE(X509_V_ERR_NO_ISSUER_PUBLIC_KEY, X509_V_ERR_CERT_SIGNATURE_FAILURE)},
    {"issued_signing_root.pem", "issued_signing_root.pem", 1, X509_V_ERR_KEYUSAGE_NO_CERTSIGN},
    {"issued_signing_root.pem", "issued_signing_root.pem", 0, X509_V_ERR_KEYUSAGE_NO_CERTSIGN},
    {"store_twice_root.pem", "store_intermediate.pem", 0, X509_V_ERR_UNSPECIFIED},
    {"store_bad_key_id_root.pem", "store_intermediate.pem", 0, X509_V_ERR_UNSPECIFIED},
    // Line 4 takes a certificate checked against itself, or against one of
    // the same issuer and serial number, as self-signed or not.
    {"store_other_serial_root.pem", "store_other_serial_root.pem", 1,
     ISSUED_BY_LINE(X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH, X509_V_ERR_CERT_SIGNATURE_FAILURE)},
    {"store_other_key_root.pem", "store_other_key_root.pem", 1,
     ISSUED_BY_LINE(X509_V_ERR_AKID_SKID_MISMATCH, X509_V_ERR_CERT_SIGNATURE_FAILURE)},
    {"store_rsa_signed_root.pem", "store_rsa_signed_root.pem", 1,
     ISSUED_BY_LINE(X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH, X509_V_ERR_CERT_SIGNATURE_FAILURE)},
    {"store_root.pem", "store_intermediate.pem", 0, X509_V_OK},
    {"issued_root.pem", "store_intermediate.pem", 0, X509_V_ERR_SUBJECT_ISSUER_MISMATCH},
    {"issued_leaf.pem", "issued_proxy_ca.pem", 0, X509_V_ERR_UNSPECIFIED},
    {"issued_rsa_root.pem", "issued_pss_leaf.pem", 0, X509_V_OK},
    {"issued_no_usage_root.pem", "issued_no_usage_root.pem", 1, X509_V_OK},
    {"issued_bad_alt_name_root.pem", "issued_bad_alt_name_root.pem", 1, X509_V_ERR_UNSPECIFIED},
    {"store_other_issuer_root.pem", "store_other_issuer_root.pem", 1,
     ISSUED_BY_LINE(X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH, X509_V_ERR_CERT_SIGNATURE_FAILURE)},
    {"store_other_serial_root.pem", "store_other_serial_root.pem", 0,
     ISSUED_BY_LINE(X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH, X509_V_ERR_CERT_SIGNATURE_FAILURE)},
    {"store_other_serial_root.pem", "store_root.pem", 0, X509_V_OK},
    {"ext_edge_chain.pem", "ext_edge_chain.pem", 1, X509_V_ERR_UNSPECIFIED},
    {"ext_nul_chain.pem", "ext_nul_chain.pem", 1, X509_V_OK},
    // OpenSSL takes an empty subjectAltName, which RFC 5280 section 4.2.1.6
    // forbids, and a keyUsage that is not DER, which X.690 section 11.2.2
    // forbids: it gives X509_V_OK and X509_V_ERR_KEYUSAGE_NO_CERTSIGN. The
    // layer's value check refuses both certificates.
    {"ext_empty_chain.pem", "ext_empty_chain.pem", 1, X509_V_ERR_UNSPECIFIED},
    {"ext_unprinted_chain.pem", "ext_unprinted_chain.pem", 1, X509_V_ERR_UNSPECIFIED},
    {"ext_chain.pem", "ext_chain.pem", 1, X509_V_ERR_KEYUSAGE_NO_CERTSIGN},
    {"ext_ca_chain.pem", "ext_ca_chain.pem", 1, X509_V_OK},
    {"ext_none_chain.pem", "ext_none_chain.pem", 1, X509_V_OK},
};

// Each pair of the table gives its verdict.
static void test_issued_pairs(void) {
    for (size_t i = 0; i < sizeof issued_pairs / sizeof issued_pairs[0]; i++) {
        const issued_pair *pair = &issued_pairs[i];
        X509 *issuer = pem_fixture_certificate(pair->issuer);
        X509 *subject = pair->same_object ? issuer : pem_fixture_certificate(pair->subject);
        int verdict = X509_check_issued(issuer, subject);
        if (verdict != pair->verdict) {
            (void)fprintf(stderr, "issued: %s over %s gave %d\n", pair->issuer, pair->subject,
                          verdict);
        }
        CHECK(verdict == pair->verdict);
        if (subject != issuer) {
            X509_free(subject);
        }
        X509_free(issuer);
    }
}

// The text of each verdict the call gives, which is OpenSSL's.
static void test_issued_texts(void) {
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_NO_ISSUER_PUBLIC_KEY),
                 "issuer certificate doesn't have a public key") == 0);
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_SUBJECT_ISSUER_MISMATCH),
                 "subject issuer mismatch") == 0);
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AKID_SKID_MISMATCH),
                 "authority and subject key identifier mismatch") == 0);
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH),
                 "authority and issuer serial number mismatch") == 0);
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_KEYUSAGE_NO_CERTSIGN),
                 "key usage does not include certificate signing") == 0);
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE),
                 "key usage does not include digital signature") == 0);
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH),
                 "subject signature algorithm and issuer public key algorithm mismatch") == 0);
}

static void run_issued_tests(void) {
    test_issued_pairs();
    test_issued_texts();
}

#endif
