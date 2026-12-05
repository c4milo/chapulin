// The type of a key (openssl/evp.h, openssl/rsa.h, openssl/x509.h and
// openssl/ssl.h), as curl reads its own key and its certificate's
// (docs/openssl.md, "A key's type"). OpenSSL 3.6.5 and 4.0.3 give each
// answer here. The cases marked as the layer's own give another answer,
// and the cases of a NULL key stop OpenSSL's program. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_KEY_TYPE_TESTS_H
#define OPENSSL_API_KEY_TYPE_TESTS_H

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "openssl_api_key_tests.h"
#include "openssl_api_pem_tests.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

// What key_type_of gives for a key that X509_get_pubkey refuses.
#define KEY_TYPE_REFUSED (-99)

// The public key of the first certificate of name, which the caller frees.
static EVP_PKEY *certificate_key(const char *name) {
    X509 *x = pem_fixture_certificate(name);
    EVP_PKEY *key = X509_get_pubkey(x);
    X509_free(x);
    return key;
}

// The type of that key, or KEY_TYPE_REFUSED.
static int key_type_of(const char *name) {
    EVP_PKEY *key = certificate_key(name);
    int type = key != NULL ? EVP_PKEY_get_id(key) : KEY_TYPE_REFUSED;
    EVP_PKEY_free(key);
    return type;
}

static void test_key_type_certificates(void) {
    CHECK(key_type_of("chain.pem") == EVP_PKEY_EC);
    CHECK(key_type_of("rsa_chain.pem") == EVP_PKEY_RSA);
    CHECK(key_type_of("issued_p384_root.pem") == EVP_PKEY_EC);
    CHECK(key_type_of("issued_p521_root.pem") == EVP_PKEY_EC);
    CHECK(key_type_of("issued_ed25519_root.pem") == EVP_PKEY_ED25519);
    CHECK(key_type_of("client_mldsa_chain.pem") == EVP_PKEY_KEYMGMT);
    CHECK(X509_get_pubkey(NULL) == NULL);
    CHECK(ERR_peek_error() == 0);
    // A point off its curve, which OpenSSL refuses too.
    CHECK(key_type_of("issued_bad_key_intermediate.pem") == KEY_TYPE_REFUSED);
    CHECK(pem_error_is(ERR_LIB_X509, ERR_R_UNSUPPORTED));
    // The layer's own: OpenSSL takes a secp256k1 key, and chapulin's key
    // check does not.
    CHECK(key_type_of("issued_secp256k1_root.pem") == KEY_TYPE_REFUSED);
    CHECK(pem_error_is(ERR_LIB_X509, ERR_R_UNSUPPORTED));
    CHECK(EVP_PKEY_get_id(NULL) == EVP_PKEY_NONE);
}

static void test_key_type_private_keys(void) {
    EVP_PKEY *ecdsa = key_pem_read("key.pem");
    EVP_PKEY *rsa = key_pem_read("rsa_key.pem");
    EVP_PKEY *mldsa = key_pem_read("client_mldsa_key.pem");
    CHECK(EVP_PKEY_id(ecdsa) == EVP_PKEY_EC);
    CHECK(EVP_PKEY_id(rsa) == EVP_PKEY_RSA);
    CHECK(EVP_PKEY_id(mldsa) == EVP_PKEY_KEYMGMT);
    EVP_PKEY_free(ecdsa);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(mldsa);
}

// The next two errors are reason, then second where it is not 0, of the
// EVP routines, with their texts, and no other follows.
static int evp_errors_are(int reason, const char *text, int second) {
    unsigned long code = ERR_get_error();
    int held = ERR_GET_LIB(code) == ERR_LIB_EVP && ERR_GET_REASON(code) == reason &&
               strcmp(ERR_reason_error_string(code), text) == 0;
    if (second != 0) {
        code = ERR_get_error();
        held = held && ERR_GET_LIB(code) == ERR_LIB_EVP && ERR_GET_REASON(code) == second;
    }
    return held && ERR_get_error() == 0;
}

static void test_key_type_parameters(void) {
    EVP_PKEY *ecdsa = key_pem_read("key.pem");
    EVP_PKEY *rsa = key_pem_read("rsa_key.pem");
    EVP_PKEY *ecdsa_public = certificate_key("chain.pem");
    EVP_PKEY *p384 = certificate_key("issued_p384_root.pem");
    EVP_PKEY *ed25519 = certificate_key("issued_ed25519_root.pem");
    CHECK(EVP_PKEY_copy_parameters(ecdsa_public, ecdsa) == 1);
    CHECK(EVP_PKEY_copy_parameters(rsa, rsa) == 1);
    CHECK(EVP_PKEY_copy_parameters(ed25519, ed25519) == 1);
    CHECK(ERR_peek_error() == 0);
    CHECK(EVP_PKEY_copy_parameters(ecdsa_public, rsa) == 0);
    CHECK(evp_errors_are(EVP_R_DIFFERENT_KEY_TYPES, "different key types",
                         EVP_R_DIFFERENT_PARAMETERS));
    CHECK(EVP_PKEY_copy_parameters(ed25519, ecdsa) == 0);
    CHECK(evp_errors_are(EVP_R_DIFFERENT_KEY_TYPES, "different key types",
                         EVP_R_DIFFERENT_PARAMETERS));
    // Two curves: one type.
    CHECK(EVP_PKEY_copy_parameters(p384, ecdsa) == 0);
    CHECK(evp_errors_are(EVP_R_DIFFERENT_PARAMETERS, "different parameters", 0));
    CHECK(EVP_PKEY_copy_parameters(NULL, ecdsa) == 0);
    CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER));
    CHECK(EVP_PKEY_copy_parameters(ecdsa, NULL) == 0);
    CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER));
    EVP_PKEY_free(ecdsa);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ecdsa_public);
    EVP_PKEY_free(p384);
    EVP_PKEY_free(ed25519);
}

static void test_key_type_rsa(void) {
    EVP_PKEY *keys[] = {key_pem_read("rsa_key.pem"), certificate_key("rsa_chain.pem")};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        RSA *rsa = EVP_PKEY_get1_RSA(keys[i]);
        CHECK(rsa != NULL);
        // curl checks the key against its certificate where the flag is clear.
        CHECK((RSA_flags(rsa) & RSA_METHOD_FLAG_NO_CHECK) == 0);
        // The layer's own: OpenSSL gives RSA_FLAG_FIPS_METHOD, 0x400.
        CHECK(RSA_flags(rsa) == 0);
        RSA_free(rsa);
        EVP_PKEY_free(keys[i]);
    }
    CHECK(ERR_peek_error() == 0);
    EVP_PKEY *ecdsa = key_pem_read("key.pem");
    CHECK(EVP_PKEY_get1_RSA(ecdsa) == NULL);
    CHECK(evp_errors_are(EVP_R_EXPECTING_AN_RSA_KEY, "expecting an rsa key", 0));
    CHECK(EVP_PKEY_get1_RSA(NULL) == NULL);
    CHECK(evp_errors_are(EVP_R_EXPECTING_AN_RSA_KEY, "expecting an rsa key", 0));
    CHECK(RSA_flags(NULL) == 0);
    RSA_free(NULL);
    EVP_PKEY_free(ecdsa);
}

// The key of a context's identity of chain and key has type, and the key
// of its certificate shares its parameters, as curl reads them.
static void check_identity_key(const char *chain, const char *key, int type) {
    SSL_CTX *ctx = new_server_ctx(chain, key);
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    const EVP_PKEY *own_key = SSL_get_privatekey(ssl);
    CHECK(EVP_PKEY_get_id(own_key) == type);
    EVP_PKEY *public_key = X509_get_pubkey(SSL_get_certificate(ssl));
    CHECK(EVP_PKEY_copy_parameters(public_key, own_key) == 1);
    // The identity owns the key, and keeps it.
    CHECK(SSL_get_privatekey(ssl) == own_key);
    EVP_PKEY_free(public_key);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// A context loads its identities before SSL_new, so each case below
// makes a context of its own.
static void test_key_type_identity(void) {
    check_identity_key("chain.pem", "key.pem", EVP_PKEY_EC);
    check_identity_key("rsa_chain.pem", "rsa_key.pem", EVP_PKEY_RSA);
    check_identity_key("client_mldsa_chain.pem", "client_mldsa_key.pem", EVP_PKEY_KEYMGMT);
    CHECK(SSL_get_privatekey(NULL) == NULL);
    SSL_CTX *empty = SSL_CTX_new(TLS_server_method());
    SSL_CTX *waiting = SSL_CTX_new(TLS_server_method());
    REQUIRE(empty != NULL && waiting != NULL);
    SSL *none = SSL_new(empty);
    CHECK(SSL_get_privatekey(none) == NULL);
    // A chain that waits for its key, then the connection's own key.
    CHECK(SSL_CTX_use_certificate_chain_file(waiting, fixture("chain.pem")) == 1);
    SSL *own = SSL_new(waiting);
    CHECK(SSL_get_privatekey(own) == NULL);
    CHECK(SSL_use_PrivateKey_file(own, fixture("key.pem"), SSL_FILETYPE_PEM) == 1);
    CHECK(EVP_PKEY_get_id(SSL_get_privatekey(own)) == EVP_PKEY_EC);
    // The layer's own: OpenSSL gives the key loaded last of two kinds,
    // and the layer gives none, as SSL_get_certificate does.
    SSL_CTX *both = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_use_certificate_chain_file(both, fixture("rsa_chain.pem")) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(both, fixture("rsa_key.pem"), SSL_FILETYPE_PEM) == 1);
    SSL *two = SSL_new(both);
    CHECK(SSL_get_certificate(two) == NULL && SSL_get_privatekey(two) == NULL);
    CHECK(ERR_peek_error() == 0);
    SSL_free(two);
    SSL_free(own);
    SSL_free(none);
    SSL_CTX_free(both);
    SSL_CTX_free(waiting);
    SSL_CTX_free(empty);
}

// The layer's own: OpenSSL takes a public key that matches the
// certificate, and fails at the first signature.
static void test_key_type_public_refused(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("chain.pem")) == 1);
    EVP_PKEY *public_key = certificate_key("chain.pem");
    CHECK(SSL_CTX_use_PrivateKey(ctx, public_key) == 0);
    CHECK(pem_error_is(ERR_LIB_SSL, ERR_R_UNSUPPORTED));
    SSL_CTX *other = new_server_ctx("chain.pem", "key.pem");
    SSL *ssl = SSL_new(other);
    CHECK(SSL_CTX_use_PrivateKey(ctx, SSL_get_privatekey(ssl)) == 0);
    CHECK(pem_error_is(ERR_LIB_SSL, ERR_R_UNSUPPORTED));
    CHECK(SSL_CTX_check_private_key(ctx) == 0);
    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(other);
    EVP_PKEY_free(public_key);
    SSL_CTX_free(ctx);
}

static void run_key_type_tests(void) {
    test_key_type_certificates();
    test_key_type_private_keys();
    test_key_type_parameters();
    test_key_type_rsa();
    test_key_type_identity();
    test_key_type_public_refused();
}

#pragma GCC diagnostic pop

#endif
