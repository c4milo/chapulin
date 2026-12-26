// A context's identity in one call (openssl/ssl_ctx.h,
// SSL_CTX_use_cert_and_key), whether a key is a certificate's
// (openssl/x509.h, X509_check_private_key), and the security level of a
// context's connections (SSL_CTX_set_security_level): the calls Seastar
// makes (docs/openssl.md, "A key's certificate" and "Security levels").
// Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_CERT_AND_KEY_TESTS_H
#define OPENSSL_API_CERT_AND_KEY_TESTS_H

#include <openssl/x509.h>

#include "openssl_api_key_chain_tests.h"

// Gives ctx the first certificate of chain_name, the key of key_name and
// the first certificate of extra_name in a stack, or no stack for NULL,
// in one call. The program frees what it passed.
static int pair_use(SSL_CTX *ctx, const char *chain_name, const char *key_name,
                    const char *extra_name, int override) {
    X509 *x = pem_fixture_certificate(chain_name);
    EVP_PKEY *key = key_pem_read(key_name);
    REQUIRE(key != NULL);
    STACK_OF(X509) *chain = NULL;
    if (extra_name != NULL) {
        chain = sk_X509_new_null();
        REQUIRE(chain != NULL);
        REQUIRE(sk_X509_push(chain, pem_fixture_certificate(extra_name)) == 1);
    }
    int used = SSL_CTX_use_cert_and_key(ctx, x, key, chain, override);
    X509_free(x);
    EVP_PKEY_free(key);
    sk_X509_pop_free(chain, X509_free);
    return used;
}

// Whether a client that trusts root.pem connects to ctx, which the call
// frees.
static int pair_connects(SSL_CTX *ctx) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = ctx;
    join_pair(&pair, 0);
    int client_result = 0;
    int server_result = 0;
    int connected = handshake_pair(&pair, &client_result, &server_result);
    free_pair(&pair);
    return connected;
}

// A server presents the chain of one call: the client verifies it
// through the intermediate of the stack, and fails without it.
static void test_pair_chain(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(pair_use(ctx, "store_chain.pem", "store_key.pem", "store_intermediate.pem", 0) == 1);
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    CHECK(key_store_handshake(ctx));
    ctx = key_bare_server_ctx();
    CHECK(pair_use(ctx, "store_chain.pem", "store_key.pem", NULL, 0) == 1);
    CHECK(!key_store_handshake(ctx));
    ctx = key_bare_server_ctx();
    CHECK(pair_use(ctx, "client_mldsa_chain.pem", "client_mldsa_key.pem", NULL, 0) == 1);
    SSL_CTX_free(ctx);
    CHECK(ERR_peek_error() == 0);
}

// Each kind of key has its own identity. With override 0 the call
// replaces no identity of the kind, and no certificate of the kind that
// waits for its key. A certificate of another kind waits on.
static void test_pair_override(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(pair_use(ctx, "chain.pem", "key.pem", NULL, 0) == 1);
    CHECK(pair_use(ctx, "chain.pem", "key.pem", NULL, 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_NOT_REPLACING_CERTIFICATE));
    CHECK(strcmp(ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, SSL_R_NOT_REPLACING_CERTIFICATE)),
                 "not replacing certificate") == 0);
    CHECK(key_use_certificate(ctx, "rsa_chain.pem") == 1);
    CHECK(pair_use(ctx, "chain.pem", "key.pem", NULL, 1) == 1);
    CHECK(key_use_key(ctx, "rsa_key.pem") == 1);
    CHECK(pair_connects(ctx));
    // A P-256 certificate that waits: override 0 keeps it, and 1 drops it.
    ctx = key_bare_server_ctx();
    CHECK(key_use_certificate(ctx, "chain.pem") == 1);
    CHECK(pair_use(ctx, "rsa_chain.pem", "rsa_key.pem", NULL, 0) == 1);
    CHECK(pair_use(ctx, "chain.pem", "key.pem", NULL, 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_NOT_REPLACING_CERTIFICATE));
    CHECK(key_use_key(ctx, "key.pem") == 1);
    SSL_CTX_free(ctx);
    ctx = key_bare_server_ctx();
    CHECK(key_use_certificate(ctx, "chain.pem") == 1);
    CHECK(pair_use(ctx, "chain.pem", "key.pem", NULL, 1) == 1);
    CHECK(key_use_key(ctx, "key.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_NO_CERTIFICATE_ASSIGNED));
    CHECK(pair_connects(ctx));
}

// A key that is not the certificate's, and the levels of the leaf and of
// the stack. Each refusal leaves the certificate that waits.
static void test_pair_refused(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(key_use_certificate(ctx, "rsa_chain.pem") == 1);
    CHECK(pair_use(ctx, "chain.pem", "client_key.pem", NULL, 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_PRIVATE_KEY_MISMATCH));
    CHECK(pair_use(ctx, "chain.pem", "rsa_key.pem", NULL, 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_PRIVATE_KEY_MISMATCH));
    CHECK(pair_use(ctx, "issued_ed25519_root.pem", "key.pem", NULL, 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_PRIVATE_KEY_MISMATCH));
    CHECK(pair_use(ctx, "keys_rsa2047_chain.pem", "rsa_key.pem", NULL, 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_EE_KEY_TOO_SMALL));
    CHECK(pair_use(ctx, "chain.pem", "key.pem", "keys_rsa1024_root.pem", 0) == 0);
    CHECK(key_ssl_error_is(SSL_R_CA_KEY_TOO_SMALL));
    CHECK(key_use_key(ctx, "rsa_key.pem") == 1);
    CHECK(pair_connects(ctx));
}

// The arguments the call refuses: a NULL, which OpenSSL takes for the
// key, a key that holds no private key, a stack that holds a NULL, and a
// context that made an SSL.
static void test_pair_arguments(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    X509 *x = pem_fixture_certificate("chain.pem");
    EVP_PKEY *key = key_pem_read("key.pem");
    STACK_OF(X509) *holes = sk_X509_new_null();
    REQUIRE(key != NULL && holes != NULL && sk_X509_push(holes, NULL) == 1);
    CHECK(SSL_CTX_use_cert_and_key(ctx, NULL, key, NULL, 0) == 0);
    CHECK(key_ssl_error_is(ERR_R_PASSED_NULL_PARAMETER));
    CHECK(SSL_CTX_use_cert_and_key(ctx, x, NULL, NULL, 0) == 0);
    CHECK(key_ssl_error_is(ERR_R_PASSED_NULL_PARAMETER));
    CHECK(SSL_CTX_use_cert_and_key(ctx, x, X509_get0_pubkey(x), NULL, 0) == 0);
    CHECK(key_ssl_error_is(ERR_R_UNSUPPORTED));
    CHECK(SSL_CTX_use_cert_and_key(ctx, x, key, holes, 0) == 0);
    CHECK(key_ssl_error_is(ERR_R_PASSED_NULL_PARAMETER));
    CHECK(SSL_CTX_use_cert_and_key(ctx, x, key, NULL, 0) == 1);
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_CTX_use_cert_and_key(ctx, x, key, NULL, 1) == 0);
    CHECK(key_ssl_error_is(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED));
    SSL_free(ssl);
    sk_X509_free(holes);
    EVP_PKEY_free(key);
    X509_free(x);
    SSL_CTX_free(ctx);
}

// Whether the last queued error is the X509 reason reason, which the
// queue then drops.
static int x509_error_is(int reason) {
    unsigned long code = ERR_peek_last_error();
    ERR_clear_error();
    return ERR_GET_LIB(code) == ERR_LIB_X509 && ERR_GET_REASON(code) == reason;
}

// X509_check_private_key of the first certificate of chain_name and the
// key of key_name.
static int check_pair(const char *chain_name, const char *key_name) {
    X509 *x = pem_fixture_certificate(chain_name);
    EVP_PKEY *key = key_pem_read(key_name);
    REQUIRE(key != NULL);
    int pair = X509_check_private_key(x, key);
    X509_free(x);
    EVP_PKEY_free(key);
    return pair;
}

// A private key of each kind, and OpenSSL's types: each curve's key is
// an EC key.
static void test_check_private_keys(void) {
    CHECK(check_pair("chain.pem", "key.pem") == 1);
    CHECK(check_pair("rsa_chain.pem", "rsa_key.pem") == 1);
    CHECK(check_pair("client_mldsa_chain.pem", "client_mldsa_key.pem") == 1);
    CHECK(ERR_peek_error() == 0);
    CHECK(check_pair("chain.pem", "client_key.pem") == 0);
    CHECK(x509_error_is(X509_R_KEY_VALUES_MISMATCH));
    CHECK(check_pair("rsa_chain.pem", "client_rsa_key.pem") == 0);
    CHECK(x509_error_is(X509_R_KEY_VALUES_MISMATCH));
    CHECK(check_pair("signature_p384_chain.pem", "key.pem") == 0);
    CHECK(x509_error_is(X509_R_KEY_VALUES_MISMATCH));
    CHECK(check_pair("chain.pem", "rsa_key.pem") == 0);
    CHECK(x509_error_is(X509_R_KEY_TYPE_MISMATCH));
    CHECK(check_pair("client_mldsa_chain.pem", "key.pem") == 0);
    CHECK(x509_error_is(X509_R_KEY_TYPE_MISMATCH));
    CHECK(check_pair("issued_ed25519_root.pem", "rsa_key.pem") == 0);
    CHECK(x509_error_is(X509_R_KEY_TYPE_MISMATCH));
    // chapulin's key check refuses a secp256k1 key, which OpenSSL reads.
    CHECK(check_pair("issued_secp256k1_root.pem", "key.pem") == 0);
    CHECK(x509_error_is(X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY));
    CHECK(strcmp(ERR_reason_error_string(ERR_PACK(ERR_LIB_X509, 0, X509_R_KEY_VALUES_MISMATCH)),
                 "key values mismatch") == 0);
    CHECK(strcmp(ERR_reason_error_string(ERR_PACK(ERR_LIB_X509, 0, X509_R_KEY_TYPE_MISMATCH)),
                 "key type mismatch") == 0);
    CHECK(strcmp(ERR_reason_error_string(
                     ERR_PACK(ERR_LIB_X509, 0, X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY)),
                 "unable to get certs public key") == 0);
}

// A certificate's public key matches the key of each certificate that
// holds the same subjectPublicKeyInfo. A NULL matches nothing, and the
// key SSL_get_privatekey gives holds no number to compare.
static void test_check_public_keys(void) {
    X509 *x = pem_fixture_certificate("chain.pem");
    X509 *same = pem_fixture_certificate("chain.pem");
    X509 *other = pem_fixture_certificate("root.pem");
    X509 *ed25519 = pem_fixture_certificate("issued_ed25519_root.pem");
    X509 *ed25519_same = pem_fixture_certificate("issued_ed25519_root.pem");
    CHECK(X509_check_private_key(x, X509_get0_pubkey(x)) == 1);
    CHECK(X509_check_private_key(x, X509_get0_pubkey(same)) == 1);
    CHECK(X509_check_private_key(ed25519, X509_get0_pubkey(ed25519_same)) == 1);
    CHECK(ERR_peek_error() == 0);
    CHECK(X509_check_private_key(x, X509_get0_pubkey(other)) == 0);
    CHECK(x509_error_is(X509_R_KEY_VALUES_MISMATCH));
    CHECK(X509_check_private_key(x, NULL) == 0);
    CHECK(x509_error_is(X509_R_KEY_VALUES_MISMATCH));
    CHECK(X509_check_private_key(NULL, X509_get0_pubkey(x)) == 0);
    CHECK(x509_error_is(X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY));
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(X509_check_private_key(x, SSL_get_privatekey(ssl)) == 0);
    CHECK(x509_error_is(ERR_R_UNSUPPORTED));
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    X509_free(ed25519_same);
    X509_free(ed25519);
    X509_free(other);
    X509_free(same);
    X509_free(x);
}

// The buffer of an RSA key cannot be allocated: the call answers 0 and
// says why, and names no mismatch.
static void test_check_allocation_failure(void) {
    X509 *x = pem_fixture_certificate("rsa_chain.pem");
    EVP_PKEY *key = key_pem_read("rsa_key.pem");
    REQUIRE(key != NULL);
    allocations_before_failure = 0;
    int pair = X509_check_private_key(x, key);
    allocations_before_failure = -1;
    CHECK(pair == 0);
    CHECK(x509_error_is(ERR_R_MALLOC_FAILURE));
    CHECK(X509_check_private_key(x, key) == 1);
    EVP_PKEY_free(key);
    X509_free(x);
}

// Whether a pair whose contexts take the two levels connects. after says
// whether the levels are set after SSL_new.
static int level_connects(int client_level, int server_level, int after) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    if (!after) {
        SSL_CTX_set_security_level(pair.client_ctx, client_level);
        SSL_CTX_set_security_level(pair.server_ctx, server_level);
    }
    join_pair(&pair, 0);
    if (after) {
        SSL_CTX_set_security_level(pair.client_ctx, client_level);
        SSL_CTX_set_security_level(pair.server_ctx, server_level);
    }
    int client_result = 0;
    int server_result = 0;
    int connected = handshake_pair(&pair, &client_result, &server_result);
    free_pair(&pair);
    return connected;
}

// The layer checks keys at level 2, so a level of 2 or less connects and
// a higher one fails at the handshake. SSL_new copies the level, and the
// call queues nothing.
static void test_security_level(void) {
    CHECK(level_connects(2, 2, 0));
    CHECK(level_connects(0, 1, 0));
    CHECK(level_connects(-1, 0, 0));
    CHECK(level_connects(3, 5, 1));
    CHECK(ERR_peek_error() == 0);
    CHECK(!level_connects(3, 2, 0));
    CHECK(key_ssl_error_is(SSL_R_INVALID_CONFIG));
    CHECK(!level_connects(2, 3, 0));
    CHECK(key_ssl_error_is(SSL_R_INVALID_CONFIG));
    // Level 0 still checks a certificate's key at level 2.
    SSL_CTX *ctx = key_bare_server_ctx();
    SSL_CTX_set_security_level(ctx, 0);
    CHECK(ERR_peek_error() == 0);
    CHECK(key_use_certificate(ctx, "keys_rsa2047_chain.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_EE_KEY_TOO_SMALL));
    SSL_CTX_free(ctx);
}

static void run_cert_and_key_tests(void) {
    test_pair_chain();
    test_pair_override();
    test_pair_refused();
    test_pair_arguments();
    test_check_private_keys();
    test_check_public_keys();
    test_check_allocation_failure();
    test_security_level();
}

#endif
