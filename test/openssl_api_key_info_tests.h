// What a program reads of a key by name (openssl/evp.h and
// openssl/x509.h): a certificate's one key, the name of its type, its
// curve and the digest of its signatures, as curl prints them for each
// certificate of a chain (docs/openssl.md, "A key's names and numbers").
// OpenSSL 3.6.5 and 4.0.3 give each answer here. The cases marked as the
// layer's own give another answer, and a case that stops OpenSSL's
// program says so. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_KEY_INFO_TESTS_H
#define OPENSSL_API_KEY_INFO_TESTS_H

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "openssl_api_key_type_tests.h"

// The buffer of a name in the tests below, and the byte that fills it
// before a call.
#define KEY_INFO_CAP 32
#define KEY_INFO_FILL '#'

typedef struct {
    const char *certificate;
    const char *type_name;
    // NULL for a key with no curve.
    const char *group;
    int bits;
    int security_bits;
    // What EVP_PKEY_get_default_digest_name returns, and the name it
    // writes.
    int digest_rule;
    const char *digest;
} key_info_case;

static const key_info_case key_info_cases[] = {
    {"chain.pem",               "EC",        "prime256v1", 256,   128, 1, "SHA256"},
    {"rsa_chain.pem",           "RSA",       NULL,         2048,  112, 1, "SHA256"},
    {"keys_rsa1024_root.pem",   "RSA",       NULL,         1024,  80,  1, "SHA256"},
    {"keys_rsa2047_chain.pem",  "RSA",       NULL,         2047,  112, 1, "SHA256"},
    {"issued_p384_root.pem",    "EC",        "secp384r1",  384,   192, 1, "SHA256"},
    {"issued_p521_root.pem",    "EC",        "secp521r1",  521,   256, 1, "SHA256"},
    {"issued_ed25519_root.pem", "ED25519",   NULL,         256,   128, 2, "UNDEF" },
    {"client_mldsa_chain.pem",  "ML-DSA-87", NULL,         20736, 256, 2, "UNDEF" },
};
#define KEY_INFO_CASES (sizeof key_info_cases / sizeof key_info_cases[0])

// A buffer that holds KEY_INFO_FILL alone.
static void key_info_buffer_fill(char *buffer) {
    memset(buffer, KEY_INFO_FILL, KEY_INFO_CAP);
}

// Whether no call wrote to the first len bytes of a buffer.
static int key_info_buffer_kept(const char *buffer, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buffer[i] != KEY_INFO_FILL) {
            return 0;
        }
    }
    return 1;
}

// key's curve is the case's, with its length, or key has none and the
// call writes nothing.
static void check_key_group(const EVP_PKEY *key, const key_info_case *wanted) {
    char buffer[KEY_INFO_CAP];
    size_t len = sizeof buffer;
    key_info_buffer_fill(buffer);
    if (wanted->group != NULL) {
        CHECK(EVP_PKEY_get_group_name(key, buffer, sizeof buffer, &len) == 1);
        CHECK(len == strlen(wanted->group) && strcmp(buffer, wanted->group) == 0);
    } else {
        CHECK(EVP_PKEY_get_group_name(key, buffer, sizeof buffer, &len) == 0);
        CHECK(len == sizeof buffer && key_info_buffer_kept(buffer, sizeof buffer));
    }
    CHECK(ERR_peek_error() == 0);
}

// The answers of one key: those of its case.
static void check_key_answers(EVP_PKEY *key, const key_info_case *wanted) {
    char buffer[KEY_INFO_CAP];
    CHECK(strcmp(EVP_PKEY_get0_type_name(key), wanted->type_name) == 0);
    CHECK(EVP_PKEY_is_a(key, wanted->type_name) == 1);
    CHECK(EVP_PKEY_get_bits(key) == wanted->bits);
    CHECK(EVP_PKEY_bits(key) == wanted->bits);
    CHECK(EVP_PKEY_get_security_bits(key) == wanted->security_bits);
    CHECK(EVP_PKEY_security_bits(key) == wanted->security_bits);
    check_key_group(key, wanted);
    key_info_buffer_fill(buffer);
    CHECK(EVP_PKEY_get_default_digest_name(key, buffer, sizeof buffer) == wanted->digest_rule);
    CHECK(strcmp(buffer, wanted->digest) == 0);
    CHECK(ERR_peek_error() == 0);
}

// A certificate has one key: X509_get0_pubkey gives it each time, and
// X509_get_pubkey gives it with a reference of the caller's.
static void test_key_info_certificates(void) {
    for (size_t i = 0; i < KEY_INFO_CASES; i++) {
        X509 *x = pem_fixture_certificate(key_info_cases[i].certificate);
        EVP_PKEY *key = X509_get0_pubkey(x);
        REQUIRE(key != NULL);
        CHECK(X509_get0_pubkey(x) == key);
        check_key_answers(key, &key_info_cases[i]);
        EVP_PKEY *held = X509_get_pubkey(x);
        CHECK(held == key);
        EVP_PKEY_free(held);
        check_key_answers(key, &key_info_cases[i]);
        X509_free(x);
    }
}

// A key that X509_get_pubkey gave holds its certificate: each answer
// stays after the program frees the certificate, an RSA key's too, whose
// length the layer reads from the certificate's bytes.
static void test_key_info_outlives_certificate(void) {
    for (size_t i = 0; i < KEY_INFO_CASES; i++) {
        EVP_PKEY *key = certificate_key(key_info_cases[i].certificate);
        REQUIRE(key != NULL);
        check_key_answers(key, &key_info_cases[i]);
        EVP_PKEY_free(key);
    }
    // Two references of the caller's, each given back.
    X509 *x = pem_fixture_certificate("rsa_chain.pem");
    EVP_PKEY *first = X509_get_pubkey(x);
    EVP_PKEY *second = X509_get_pubkey(x);
    X509_free(x);
    CHECK(first == second);
    EVP_PKEY_free(first);
    CHECK(EVP_PKEY_get_bits(second) == 2048);
    EVP_PKEY_free(second);
}

// No certificate has no key, and OpenSSL queues nothing. A key that
// chapulin's check refuses is no key, as for X509_get_pubkey.
static void test_key_info_no_key(void) {
    CHECK(X509_get0_pubkey(NULL) == NULL);
    CHECK(ERR_peek_error() == 0);
    const char *refused[] = {"issued_bad_key_intermediate.pem", "issued_secp256k1_root.pem"};
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        X509 *x = pem_fixture_certificate(refused[i]);
        CHECK(X509_get0_pubkey(x) == NULL);
        CHECK(pem_error_is(ERR_LIB_X509, ERR_R_UNSUPPORTED));
        CHECK(X509_get_pubkey(x) == NULL);
        CHECK(pem_error_is(ERR_LIB_X509, ERR_R_UNSUPPORTED));
        X509_free(x);
    }
}

typedef struct {
    const char *certificate;
    // The names OpenSSL has for the key's type. NULL after the last.
    const char *names[4];
} key_names_case;

static const key_names_case key_names_cases[] = {
    {"rsa_chain.pem",           {"RSA", "rsaEncryption", "1.2.840.113549.1.1.1", NULL}             },
    {"chain.pem",               {"EC", "id-ecPublicKey", "1.2.840.10045.2.1", NULL}                },
    {"issued_p384_root.pem",    {"EC", "id-ecPublicKey", "1.2.840.10045.2.1", NULL}                },
    {"issued_ed25519_root.pem", {"ED25519", "1.3.101.112", NULL, NULL}                             },
    {"client_mldsa_chain.pem",  {"ML-DSA-87", "MLDSA87", "id-ml-dsa-87", "2.16.840.1.101.3.4.3.19"}},
};
#define KEY_NAMES_CASES (sizeof key_names_cases / sizeof key_names_cases[0])

// Whether key answers to each name of a case, and to its first name in
// lower case.
static int key_is_each(const EVP_PKEY *key, const key_names_case *names) {
    char lower[KEY_INFO_CAP];
    size_t len = strlen(names->names[0]);
    for (size_t i = 0; i <= len; i++) {
        char c = names->names[0][i];
        lower[i] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
    }
    int is_each = EVP_PKEY_is_a(key, lower) == 1;
    for (size_t i = 0; i < 4 && names->names[i] != NULL; i++) {
        is_each = is_each && EVP_PKEY_is_a(key, names->names[i]) == 1;
    }
    return is_each;
}

// Whether key answers to no name of a case.
static int key_is_none(const EVP_PKEY *key, const key_names_case *names) {
    for (size_t i = 0; i < 4 && names->names[i] != NULL; i++) {
        if (EVP_PKEY_is_a(key, names->names[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

// A key answers to the names of its own type, in any letter case, and to
// no name of another type: no name of a curve, of a signature or of
// RSASSA-PSS, and no part of a name.
static void test_key_info_is_a(void) {
    const char *others[] = {"ECDSA", "prime256v1", "EdDSA", "RSA-PSS",   "RSASSA-PSS", "",
                            "R",     "RSAx",       "E",     "ED2551",    "ED255199",   "ML-DSA",
                            "EC ",   " EC",        "DH",    "ML-DSA-65", "X25519",     "1.3.101"};
    for (size_t i = 0; i < KEY_NAMES_CASES; i++) {
        EVP_PKEY *key = certificate_key(key_names_cases[i].certificate);
        REQUIRE(key != NULL);
        CHECK(key_is_each(key, &key_names_cases[i]));
        for (size_t j = 0; j < KEY_NAMES_CASES; j++) {
            int same_type = strcmp(key_names_cases[i].names[0], key_names_cases[j].names[0]) == 0;
            CHECK(same_type || key_is_none(key, &key_names_cases[j]));
        }
        for (size_t j = 0; j < sizeof others / sizeof others[0]; j++) {
            CHECK(EVP_PKEY_is_a(key, others[j]) == 0);
        }
        CHECK(EVP_PKEY_is_a(key, NULL) == 0);
        EVP_PKEY_free(key);
    }
    CHECK(EVP_PKEY_is_a(NULL, "RSA") == 0);
    CHECK(ERR_peek_error() == 0);
}

// The buffers of a curve's name. OpenSSL takes a buffer of the name and its
// terminator, and a call with no buffer gives the length.
static void test_key_info_group_capacities(void) {
    char buffer[KEY_INFO_CAP];
    size_t len = 0;
    EVP_PKEY *key = certificate_key("chain.pem");
    REQUIRE(key != NULL);
    CHECK(EVP_PKEY_get_group_name(key, NULL, 0, &len) == 1 && len == strlen("prime256v1"));
    CHECK(EVP_PKEY_get_group_name(key, NULL, 0, NULL) == 1);
    key_info_buffer_fill(buffer);
    CHECK(EVP_PKEY_get_group_name(key, buffer, strlen("prime256v1") + 1, NULL) == 1);
    CHECK(strcmp(buffer, "prime256v1") == 0);
    CHECK(key_info_buffer_kept(buffer + sizeof "prime256v1", sizeof buffer - sizeof "prime256v1"));
    CHECK(ERR_peek_error() == 0);
    // The layer's own: OpenSSL writes the name with no terminator into a
    // buffer of its length, and reads a buffer of 0 as one of that length.
    // Each returns 0, and the layer writes nothing.
    const size_t short_caps[] = {strlen("prime256v1"), strlen("prime256v1") - 1, 1, 0};
    for (size_t i = 0; i < sizeof short_caps / sizeof short_caps[0]; i++) {
        key_info_buffer_fill(buffer);
        len = sizeof buffer;
        CHECK(EVP_PKEY_get_group_name(key, buffer, short_caps[i], &len) == 0);
        CHECK(len == sizeof buffer && key_info_buffer_kept(buffer, sizeof buffer));
        CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT));
    }
    CHECK(EVP_PKEY_get_group_name(NULL, buffer, sizeof buffer, &len) == 0);
    CHECK(evp_errors_are(EVP_R_INVALID_KEY, "invalid key", 0));
    EVP_PKEY_free(key);
}

// The digest's name is cut as OPENSSL_strlcpy cuts it: a buffer of r bytes
// takes r - 1 characters and a terminator, and a buffer of 0 takes nothing.
static void check_digest_capacity(EVP_PKEY *key, size_t buffer_len, int rule, const char *wanted) {
    char buffer[KEY_INFO_CAP];
    key_info_buffer_fill(buffer);
    CHECK(EVP_PKEY_get_default_digest_name(key, buffer, buffer_len) == rule);
    if (buffer_len != 0) {
        CHECK(strcmp(buffer, wanted) == 0);
    }
    size_t written = buffer_len != 0 ? strlen(wanted) + 1 : 0;
    CHECK(key_info_buffer_kept(buffer + written, sizeof buffer - written));
    CHECK(ERR_peek_error() == 0);
}

static void test_key_info_digest_capacities(void) {
    EVP_PKEY *rsa = certificate_key("rsa_chain.pem");
    EVP_PKEY *ed25519 = certificate_key("issued_ed25519_root.pem");
    REQUIRE(rsa != NULL && ed25519 != NULL);
    check_digest_capacity(rsa, sizeof "SHA256", 1, "SHA256");
    check_digest_capacity(rsa, sizeof "SHA256" - 1, 1, "SHA25");
    check_digest_capacity(rsa, 4, 1, "SHA");
    check_digest_capacity(rsa, 1, 1, "");
    check_digest_capacity(rsa, 0, 1, "");
    check_digest_capacity(ed25519, sizeof "UNDEF", 2, "UNDEF");
    check_digest_capacity(ed25519, 2, 2, "U");
    check_digest_capacity(ed25519, 0, 2, "");
    CHECK(EVP_PKEY_get_default_digest_name(rsa, NULL, 0) == 1);
    CHECK(EVP_PKEY_get_default_digest_name(ed25519, NULL, 0) == 2);
    CHECK(ERR_peek_error() == 0);
    // The layer's own: no key stops OpenSSL's program.
    CHECK(EVP_PKEY_get_default_digest_name(NULL, NULL, 0) == 0);
    CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER));
    CHECK(EVP_PKEY_get0_type_name(NULL) == NULL);
    CHECK(ERR_peek_error() == 0);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ed25519);
}

// A private key and an identity's key answer by their kind, as a
// certificate's key does.
static void test_key_info_private_keys(void) {
    const key_info_case p256 = {"", "EC", "prime256v1", 256, 128, 1, "SHA256"};
    const key_info_case mldsa = {"", "ML-DSA-87", NULL, 20736, 256, 2, "UNDEF"};
    EVP_PKEY *ecdsa_key = key_pem_read("key.pem");
    EVP_PKEY *mldsa_key = key_pem_read("client_mldsa_key.pem");
    REQUIRE(ecdsa_key != NULL && mldsa_key != NULL);
    check_key_answers(ecdsa_key, &p256);
    check_key_answers(mldsa_key, &mldsa);
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    check_key_answers(SSL_get_privatekey(ssl), &p256);
    // The key of a server's own certificate.
    check_key_answers(X509_get0_pubkey(SSL_get_certificate(ssl)), &p256);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    EVP_PKEY_free(ecdsa_key);
    EVP_PKEY_free(mldsa_key);
}

// The layer's own: OpenSSL gives the length and the strength of an RSA
// private key. The layer keeps no number of one, and gives its names.
static void check_rsa_without_numbers(EVP_PKEY *key) {
    char buffer[KEY_INFO_CAP];
    CHECK(strcmp(EVP_PKEY_get0_type_name(key), "RSA") == 0);
    CHECK(EVP_PKEY_is_a(key, "rsaEncryption") == 1);
    CHECK(EVP_PKEY_get_default_digest_name(key, buffer, sizeof buffer) == 1);
    CHECK(strcmp(buffer, "SHA256") == 0);
    CHECK(EVP_PKEY_get_group_name(key, buffer, sizeof buffer, NULL) == 0);
    CHECK(ERR_peek_error() == 0);
    CHECK(EVP_PKEY_get_bits(key) == 0);
    CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_UNSUPPORTED));
    CHECK(EVP_PKEY_get_security_bits(key) == 0);
    CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_UNSUPPORTED));
}

static void test_key_info_rsa_private_key(void) {
    EVP_PKEY *key = key_pem_read("rsa_key.pem");
    REQUIRE(key != NULL);
    check_rsa_without_numbers(key);
    SSL_CTX *ctx = new_server_ctx("rsa_chain.pem", "rsa_key.pem");
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    check_rsa_without_numbers(SSL_get_privatekey(ssl));
    // The identity's certificate holds the numbers.
    CHECK(EVP_PKEY_get_bits(X509_get0_pubkey(SSL_get_certificate(ssl))) == 2048);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    EVP_PKEY_free(key);
}

// No key has no length. OpenSSL queues each error here.
static void test_key_info_null_numbers(void) {
    CHECK(EVP_PKEY_get_bits(NULL) == 0);
    CHECK(evp_errors_are(EVP_R_UNKNOWN_BITS, "unknown bits", 0));
    CHECK(EVP_PKEY_get_security_bits(NULL) == 0);
    CHECK(evp_errors_are(EVP_R_UNKNOWN_SECURITY_BITS, "unknown security bits", 0));
}

static void run_key_info_tests(void) {
    test_key_info_certificates();
    test_key_info_outlives_certificate();
    test_key_info_no_key();
    test_key_info_is_a();
    test_key_info_group_capacities();
    test_key_info_digest_capacities();
    test_key_info_private_keys();
    test_key_info_rsa_private_key();
    test_key_info_null_numbers();
}

#endif
