// The identity of a context from memory (openssl/ssl_ctx.h):
// SSL_CTX_use_certificate, the chain calls and SSL_CTX_use_PrivateKey,
// in the order curl calls them for a client's certificate blob, and
// OpenSSL's level 2 for the key of each certificate (docs/openssl.md,
// "Keys and certificates from memory"). Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_KEY_CHAIN_TESTS_H
#define OPENSSL_API_KEY_CHAIN_TESTS_H

#include "openssl_api_key_tests.h"

// The certificates a chain holds at most beside its leaf: ch_identity's
// chain_count is one byte, and the leaf takes one.
#define KEY_CHAIN_ADDED_MAX 254

static SSL_CTX *key_bare_server_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    return ctx;
}

// Whether the last queued error is the SSL reason reason, which the
// queue then drops.
static int key_ssl_error_is(int reason) {
    unsigned long code = ERR_peek_last_error();
    ERR_clear_error();
    return ERR_GET_LIB(code) == ERR_LIB_SSL && ERR_GET_REASON(code) == reason;
}

// Gives ctx the first certificate of the fixture name, as curl does.
static int key_use_certificate(SSL_CTX *ctx, const char *name) {
    X509 *x = pem_fixture_certificate(name);
    int used = SSL_CTX_use_certificate(ctx, x);
    X509_free(x); // the context holds a reference of its own
    return used;
}

static int key_use_key(SSL_CTX *ctx, const char *name) {
    EVP_PKEY *key = key_pem_read(name);
    REQUIRE(key != NULL);
    int used = SSL_CTX_use_PrivateKey(ctx, key);
    EVP_PKEY_free(key);
    return used;
}

// Adds the first certificate of the fixture name to the chain of ctx
// with SSL_CTX_add0_chain_cert, which takes the reference on success.
static int key_add0(SSL_CTX *ctx, const char *name) {
    X509 *x = pem_fixture_certificate(name);
    int added = (int)SSL_CTX_add0_chain_cert(ctx, x);
    if (!added) {
        X509_free(x);
    }
    return added;
}

// A server context under store_chain.pem's leaf and key, from memory, in
// curl's order: the leaf, a cleared chain, then each certificate of the
// chain, then the key. With_intermediate says whether the chain holds
// store_intermediate.pem, which a client that trusts store_root.pem
// needs.
static SSL_CTX *key_store_server_ctx(int with_intermediate) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(key_use_certificate(ctx, "store_chain.pem") == 1);
    CHECK(SSL_CTX_clear_chain_certs(ctx) == 1);
    if (with_intermediate) {
        CHECK(key_add0(ctx, "store_intermediate.pem") == 1);
    }
    CHECK(key_use_key(ctx, "store_key.pem") == 1);
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    return ctx;
}

static int key_store_handshake(SSL_CTX *server_ctx) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("store_root.pem");
    pair.server_ctx = server_ctx;
    join_pair(&pair, 0);
    int client_result = 0;
    int server_result = 0;
    int connected = handshake_pair(&pair, &client_result, &server_result);
    connected = connected && SSL_get_verify_result(pair.client) == X509_V_OK;
    free_pair(&pair);
    ERR_clear_error();
    return connected;
}

// A server presents a chain built in memory: the client verifies it
// through the intermediate that SSL_CTX_add0_chain_cert added, and fails
// without it. SSL_CTX_clear_chain_certs drops what SSL_CTX_add1_chain_cert
// added.
static void test_key_chain_from_memory(void) {
    CHECK(key_store_handshake(key_store_server_ctx(1)));
    CHECK(!key_store_handshake(key_store_server_ctx(0)));
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(key_use_certificate(ctx, "store_chain.pem") == 1);
    X509 *intermediate = pem_fixture_certificate("store_intermediate.pem");
    CHECK(SSL_CTX_add1_chain_cert(ctx, intermediate) == 1);
    X509_free(intermediate); // add1 leaves the program its reference
    CHECK(SSL_CTX_clear_chain_certs(ctx) == 1);
    CHECK(key_use_key(ctx, "store_key.pem") == 1);
    CHECK(!key_store_handshake(ctx));
}

// A server identity from DER, as curl reads a blob in the DER type.
static void test_key_identity_from_der(void) {
    BIO *bio = pem_file_bio("keys_chain.der");
    X509 *x = d2i_X509_bio(bio, NULL);
    BIO_free(bio);
    REQUIRE(x != NULL);
    EVP_PKEY *key = key_der_read("keys_key.der");
    REQUIRE(key != NULL);
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = key_bare_server_ctx();
    CHECK(SSL_CTX_use_certificate(pair.server_ctx, x) == 1);
    CHECK(SSL_CTX_use_PrivateKey(pair.server_ctx, key) == 1);
    X509_free(x);
    EVP_PKEY_free(key);
    join_pair(&pair, 0);
    connect_pair(&pair);
    // A context that made an SSL takes no new identity.
    CHECK(key_use_certificate(pair.server_ctx, "chain.pem") == 0);
    CHECK(key_ssl_error_is(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED));
    free_pair(&pair);
}

// The key follows its certificate. The layer's own refusal: a key before
// any certificate, which OpenSSL keeps until a certificate arrives. A key
// that is not the certificate's leaves the identity as it was.
static void test_key_follows_certificate(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(key_use_key(ctx, "key.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_NO_CERTIFICATE_ASSIGNED));
    CHECK(SSL_CTX_use_certificate(ctx, NULL) == 0);
    CHECK(key_ssl_error_is(ERR_R_PASSED_NULL_PARAMETER));
    CHECK(SSL_CTX_use_PrivateKey(ctx, NULL) == 0);
    CHECK(key_ssl_error_is(ERR_R_PASSED_NULL_PARAMETER));
    CHECK(key_use_certificate(ctx, "chain.pem") == 1);
    CHECK(key_use_key(ctx, "rsa_key.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_PRIVATE_KEY_MISMATCH));
    CHECK(key_use_key(ctx, "client_key.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_PRIVATE_KEY_MISMATCH));
    CHECK(strcmp(ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, SSL_R_PRIVATE_KEY_MISMATCH)),
                 "private key mismatch") == 0);
    CHECK(SSL_CTX_check_private_key(ctx) == 0);
    ERR_clear_error();
    CHECK(key_use_key(ctx, "key.pem") == 1);
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    // The key went with its chain: a second key finds no chain.
    CHECK(key_use_key(ctx, "key.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_NO_CERTIFICATE_ASSIGNED));
    CHECK(key_use_certificate(ctx, "rsa_chain.pem") == 1);
    CHECK(key_use_key(ctx, "client_rsa_key.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_PRIVATE_KEY_MISMATCH));
    CHECK(key_use_key(ctx, "rsa_key.pem") == 1);
    SSL_CTX_free(ctx);
}

// OpenSSL's level 2: an RSA key of 2047 bits fails as a leaf's and as a
// CA's, in memory and in a chain file, and one of 2048 bits passes. The
// layer's own refusal: a key that chapulin's readers do not take, such
// as secp256k1's, which OpenSSL counts at 128 bits.
static void test_key_security_level(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(key_use_certificate(ctx, "keys_rsa2047_chain.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_EE_KEY_TOO_SMALL));
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("keys_rsa2047_chain.pem")) == 0);
    CHECK(key_ssl_error_is(SSL_R_EE_KEY_TOO_SMALL));
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("keys_weak_ca_chain.pem")) == 0);
    CHECK(key_ssl_error_is(SSL_R_CA_KEY_TOO_SMALL));
    CHECK(strcmp(ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, SSL_R_EE_KEY_TOO_SMALL)),
                 "ee key too small") == 0);
    CHECK(strcmp(ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, SSL_R_CA_KEY_TOO_SMALL)),
                 "ca key too small") == 0);
    CHECK(key_use_certificate(ctx, "rsa_chain.pem") == 1);
    CHECK(key_add0(ctx, "keys_rsa1024_root.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_CA_KEY_TOO_SMALL));
    CHECK(key_add0(ctx, "keys_rsa2047_chain.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_CA_KEY_TOO_SMALL));
    CHECK(key_add0(ctx, "issued_secp256k1_root.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_CA_KEY_TOO_SMALL));
    CHECK(key_add0(ctx, "rsa_chain.pem") == 1);
    CHECK(key_add0(ctx, "keys_root.pem") == 1);
    CHECK(key_add0(ctx, "issued_p384_root.pem") == 1);
    CHECK(key_use_key(ctx, "rsa_key.pem") == 1);
    SSL_CTX_free(ctx);
}

// What the chain calls refuse: a chain with no certificate first, which
// OpenSSL keeps, a stack, no certificate, and a chain past 255
// certificates.
static void test_key_chain_refused(void) {
    SSL_CTX *ctx = key_bare_server_ctx();
    CHECK(SSL_CTX_clear_chain_certs(ctx) == 0);
    CHECK(key_ssl_error_is(SSL_R_NO_CERTIFICATE_ASSIGNED));
    CHECK(key_add0(ctx, "root.pem") == 0);
    CHECK(key_ssl_error_is(SSL_R_NO_CERTIFICATE_ASSIGNED));
    CHECK(SSL_CTX_add0_chain_cert(ctx, NULL) == 0);
    CHECK(key_ssl_error_is(ERR_R_PASSED_NULL_PARAMETER));
    static char stack_marker;
    CHECK(SSL_CTX_set0_chain(ctx, (STACK_OF(X509) *)(void *)&stack_marker) == 0);
    CHECK(key_ssl_error_is(ERR_R_UNSUPPORTED));
    CHECK(key_use_certificate(ctx, "chain.pem") == 1);
    X509 *root = pem_fixture_certificate("root.pem");
    for (int i = 0; i < KEY_CHAIN_ADDED_MAX; i++) {
        CHECK(SSL_CTX_add1_chain_cert(ctx, root) == 1);
    }
    CHECK(SSL_CTX_add1_chain_cert(ctx, root) == 0);
    CHECK(key_ssl_error_is(ERR_R_UNSUPPORTED));
    X509_free(root);
    CHECK(key_use_key(ctx, "key.pem") == 1);
    SSL_CTX_free(ctx);
}

static void run_key_chain_tests(void) {
    test_key_chain_from_memory();
    test_key_identity_from_der();
    test_key_follows_certificate();
    test_key_security_level();
    test_key_chain_refused();
}

#endif
