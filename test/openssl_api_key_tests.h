// The reads of a key and of a certificate from memory (openssl/pem.h,
// openssl/x509.h, openssl/evp.h and openssl/pkcs12.h), as curl reads a
// client's key and certificate from a blob (docs/openssl.md, "Keys and
// certificates from memory"). OpenSSL 3.6's reads take each text here
// that the layer takes. The cases marked as the layer's own refusals are
// texts that OpenSSL takes. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_KEY_TESTS_H
#define OPENSSL_API_KEY_TESTS_H

#include <openssl/evp.h>
#include <openssl/pkcs12.h>

#include "openssl_api_pem_tests.h"

// The bytes of a DER fixture, at most.
#define KEY_DER_LEN_MAX 4096

// Reads the fixture name into bytes. Returns its length.
static size_t key_fixture_bytes(const char *name, unsigned char *bytes, size_t cap) {
    FILE *file = fopen(fixture(name), "rb");
    REQUIRE(file != NULL);
    size_t len = fread(bytes, 1, cap, file);
    REQUIRE(len > 0 && len < cap && feof(file));
    (void)fclose(file);
    return len;
}

static EVP_PKEY *key_pem_read(const char *name) {
    BIO *bio = pem_file_bio(name);
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

static EVP_PKEY *key_der_read(const char *name) {
    BIO *bio = pem_file_bio(name);
    EVP_PKEY *key = d2i_PrivateKey_bio(bio, NULL);
    BIO_free(bio);
    return key;
}

// The PEM read takes a key in PKCS #8 and in SEC 1, of P-256 and of RSA,
// and skips the certificate, revocation list and public key before it.
static void test_key_pem_taken(void) {
    const char *names[] = {"key.pem", "keys_sec1_key.pem", "rsa_key.pem", "client_rsa_key.pem",
                           "keys_skipped.pem"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        EVP_PKEY *key = key_pem_read(names[i]);
        CHECK(key != NULL);
        EVP_PKEY_free(key);
    }
    EVP_PKEY_free(NULL);
    CHECK(ERR_peek_error() == 0);
}

// A read with x frees the key *x held, and one that fails leaves *x.
static void test_key_pem_replaces_x(void) {
    BIO *bio = pem_file_bio("key.pem");
    EVP_PKEY *held = key_pem_read("rsa_key.pem");
    EVP_PKEY *read = PEM_read_bio_PrivateKey(bio, &held, NULL, NULL);
    CHECK(read != NULL && held == read);
    // The text ends after the key.
    CHECK(PEM_read_bio_PrivateKey(bio, &held, NULL, NULL) == NULL && held == read);
    CHECK(pem_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    EVP_PKEY_free(held);
    BIO_free(bio);
    CHECK(PEM_read_bio_PrivateKey(NULL, NULL, NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER));
}

// What the PEM read refuses. OpenSSL refuses a text of certificates
// alone, a key under a password it is not given, and EC PARAMETERS
// before a key. The layer's own refusals: a PKCS #1 key, a key that
// chapulin does not sign with, and a block of a label it does not skip.
static void test_key_pem_refused(void) {
    CHECK(key_pem_read("root.pem") == NULL);
    CHECK(pem_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    const char *names[] = {"password_key.pem",  "keys_params_key.pem",  "keys_pkcs1_key.pem",
                           "keys_p384_key.pem", "keys_ed25519_key.pem", "dh_params.pem"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        CHECK(key_pem_read(names[i]) == NULL);
        CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_UNSUPPORTED));
    }
    // A key block with header lines, which a key under a password has.
    BIO *bio = pem_file_bio("pem_mixed.pem");
    CHECK(PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_UNSUPPORTED));
    BIO_free(bio);
}

// The DER read takes a key in PKCS #8 and in SEC 1, and refuses a PKCS #1
// key, which OpenSSL takes, and a certificate, a BIO with no byte and no
// BIO, which it refuses too.
static void test_key_der(void) {
    const char *taken[] = {"keys_key.der", "keys_sec1_key.der", "keys_rsa_key.der"};
    for (size_t i = 0; i < sizeof taken / sizeof taken[0]; i++) {
        EVP_PKEY *held = NULL;
        BIO *bio = pem_file_bio(taken[i]);
        EVP_PKEY *key = d2i_PrivateKey_bio(bio, &held);
        CHECK(key != NULL && held == key);
        EVP_PKEY_free(key);
        BIO_free(bio);
    }
    const char *refused[] = {"keys_pkcs1_key.der", "keys_chain.der", "key.pem"};
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        CHECK(key_der_read(refused[i]) == NULL);
        CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_UNSUPPORTED));
    }
    BIO *empty = BIO_new_mem_buf("", 0);
    REQUIRE(empty != NULL);
    CHECK(d2i_PrivateKey_bio(empty, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_UNSUPPORTED));
    BIO_free(empty);
    CHECK(d2i_PrivateKey_bio(NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER));
}

// d2i_X509 takes the bytes of one certificate whole and moves *in past
// them. The layer's own refusal: a byte after the certificate, which
// OpenSSL leaves unread.
static void test_key_d2i_x509(void) {
    static unsigned char der[KEY_DER_LEN_MAX];
    size_t len = key_fixture_bytes("keys_chain.der", der, sizeof der - 1);
    X509 *leaf = pem_fixture_certificate("chain.pem");
    const unsigned char *in = der;
    X509 *held = pem_fixture_certificate("root.pem");
    X509 *x = d2i_X509(&held, &in, (long)len);
    CHECK(x != NULL && held == x && in == der + len && pem_same_bytes(x, leaf));
    X509_free(held);
    in = der;
    CHECK(d2i_X509(NULL, &in, (long)len - 1) == NULL && in == der);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    der[len] = 0;
    CHECK(d2i_X509(NULL, &in, (long)len + 1) == NULL && in == der);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    CHECK(d2i_X509(NULL, &in, 0) == NULL);
    CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER));
    CHECK(d2i_X509(NULL, NULL, (long)len) == NULL);
    CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER));
    X509_free(leaf);
}

// d2i_X509_bio reads the rest of a BIO as one certificate. The layer's
// own refusal: a second certificate after the first, which OpenSSL leaves
// in the BIO.
static void test_key_d2i_x509_bio(void) {
    static unsigned char der[2 * KEY_DER_LEN_MAX];
    size_t len = key_fixture_bytes("keys_chain.der", der, KEY_DER_LEN_MAX);
    X509 *leaf = pem_fixture_certificate("chain.pem");
    BIO *bio = BIO_new_mem_buf(der, (int)len);
    REQUIRE(bio != NULL);
    X509 *held = NULL;
    X509 *x = d2i_X509_bio(bio, &held);
    CHECK(x != NULL && held == x && pem_same_bytes(x, leaf));
    X509_free(held);
    BIO_free(bio);
    memcpy(der + len, der, len);
    bio = BIO_new_mem_buf(der, (int)(2 * len));
    REQUIRE(bio != NULL);
    CHECK(d2i_X509_bio(bio, NULL) == NULL);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    BIO_free(bio);
    bio = BIO_new_mem_buf("", 0);
    REQUIRE(bio != NULL);
    CHECK(d2i_X509_bio(bio, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_UNSUPPORTED));
    BIO_free(bio);
    CHECK(d2i_X509_bio(NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER));
    X509_free(leaf);
}

// The layer reads no PKCS #12 file: curl's read fails, and its parse
// fails as OpenSSL's fails for the NULL it then has.
static void test_key_pkcs12_refused(void) {
    BIO *bio = pem_file_bio("key.pem");
    CHECK(d2i_PKCS12_bio(bio, NULL) == NULL);
    unsigned long code = ERR_peek_error();
    CHECK(ERR_GET_LIB(code) == ERR_LIB_PKCS12 && ERR_GET_REASON(code) == ERR_R_UNSUPPORTED);
    CHECK(strcmp(ERR_lib_error_string(code), "PKCS12 routines") == 0);
    ERR_clear_error();
    BIO_free(bio);
    // The parse writes NULL over what the two pointers held, and frees
    // none of it, as OpenSSL's does.
    EVP_PKEY *held_key = key_pem_read("key.pem");
    X509 *held_cert = pem_fixture_certificate("chain.pem");
    EVP_PKEY *key = held_key;
    X509 *cert = held_cert;
    CHECK(PKCS12_parse(NULL, "", &key, &cert, NULL) == 0 && key == NULL && cert == NULL);
    EVP_PKEY_free(held_key);
    X509_free(held_cert);
    code = ERR_peek_error();
    CHECK(ERR_GET_LIB(code) == ERR_LIB_PKCS12 &&
          ERR_GET_REASON(code) == PKCS12_R_INVALID_NULL_PKCS12_POINTER);
    CHECK(strcmp(ERR_reason_error_string(code), "invalid null pkcs12 pointer") == 0);
    ERR_clear_error();
    PKCS12_free(NULL);
}

static void run_key_tests(void) {
    test_key_pem_taken();
    test_key_pem_replaces_x();
    test_key_pem_refused();
    test_key_der();
    test_key_d2i_x509();
    test_key_d2i_x509_bio();
    test_key_pkcs12_refused();
}

#endif
