// Tests of the certificate revocation lists in the OpenSSL API: the
// store loads them, it takes the two flags of a check against them, and a
// server that asks for a certificate checks its client's chain against
// them (docs/decisions.md 259). Included by test/openssl_api_test.c.
//
// chapulin's client presents no certificate yet, so no case here checks a
// client's chain: a server with lists connects to a client with none.
// test/openssl-api.sh runs OpenSSL's s_client with a listed certificate
// and with one no list names against a server of the layer.
#ifndef OPENSSL_API_CRL_TESTS_H
#define OPENSSL_API_CRL_TESTS_H

#include <openssl/x509_vfy.h>

#include "openssl_api_client_auth_tests.h"
#include "openssl_api_test.h"

// OpenSSL's X509_V_FLAG_X509_STRICT, which the layer does not declare: a
// flag of a verification that chapulin does not take.
#define OPENSSL_X509_STRICT_FLAG 0x20UL

// A store loads a file of revocation lists, as PostgreSQL's server loads
// ssl_crl_file. A file that holds certificates and lists in one loads
// nothing, because chapulin reads a file of one kind of block.
static void test_store_loads_revocation_lists(void) {
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    ERR_clear_error();
    CHECK(X509_STORE_load_locations(store, fixture("revocation_list.pem"), NULL) == 1);
    CHECK(X509_STORE_load_locations(store, fixture("crl_list.pem"), NULL) == 1);
    CHECK(ERR_peek_error() == 0);
    CHECK(X509_STORE_load_locations(store, fixture("crl_mixed.pem"), NULL) == 0);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    SSL_CTX_free(ctx);
}

// A flag beside the two of a revocation list check is refused. The
// context remembers it, so a program that reads no result gets no
// connection: each side fails before it sends a byte.
static void test_store_flags_refused(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(pair.server_ctx);
    CHECK(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | OPENSSL_X509_STRICT_FLAG) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    join_pair(&pair, 0);
    CHECK(!handshake_pair(&pair, &client_result, &server_result));
    CHECK(server_result == -1 && SSL_get_error(pair.server, server_result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_INVALID_CONFIG);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(pair.client)) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// chapulin's client checks no revocation list, so a client whose store
// asks for the check fails before it sends a byte. The flags are taken
// and set, so the refusal comes from the connection.
static void test_client_refuses_revocation_check(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(pair.client_ctx);
    CHECK(X509_STORE_load_locations(store, fixture("crl_list.pem"), NULL) == 1);
    CHECK(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK) == 1);
    ERR_clear_error();
    join_pair(&pair, 0);
    CHECK(SSL_connect(pair.client) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(pair.server)) == 0);
    ERR_clear_error();
    free_pair(&pair);
    // X509_V_FLAG_CRL_CHECK_ALL alone asks for no check, as in OpenSSL.
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(X509_STORE_set_flags(SSL_CTX_get_cert_store(pair.client_ctx),
                               X509_V_FLAG_CRL_CHECK_ALL) == 1);
    join_pair(&pair, 0);
    connect_pair(&pair);
    free_pair(&pair);
}

// A server that asks with X509_V_FLAG_CRL_CHECK and holds no list fails
// SSL_accept before it reads a byte. Its verdict says that no list covers
// a client, as OpenSSL's verification would say of each client.
static void test_server_check_needs_a_list(void) {
    test_pair pair = {0};
    unsigned char probe[8];
    start_asking_pair(&pair);
    SSL_set_verify(pair.server, SSL_VERIFY_PEER, NULL);
    CHECK(X509_STORE_set_flags(SSL_CTX_get_cert_store(pair.server_ctx), X509_V_FLAG_CRL_CHECK) ==
          1);
    ERR_clear_error();
    int rc = SSL_accept(pair.server);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    CHECK(SSL_get_verify_result(pair.server) == X509_V_ERR_UNABLE_TO_GET_CRL);
    CHECK(BIO_read(SSL_get_rbio(pair.client), probe, sizeof probe) <= 0);
    ERR_clear_error();
    free_pair(&pair);
    // A server that asks for nothing checks nothing, and needs no list.
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(X509_STORE_set_flags(SSL_CTX_get_cert_store(pair.server_ctx), X509_V_FLAG_CRL_CHECK) ==
          1);
    connect_pair(&pair);
    free_pair(&pair);
}

// A server with lists under each scope gives them to chapulin, which
// takes them, and asks: a client with no certificate connects where none
// is required, and ends at certificate_required where one is. A store
// that a session started on takes no more lists, as it takes no more
// roots.
static void test_server_check_with_lists(unsigned long flags, int mode) {
    test_pair pair = {0};
    memset(&seen, 0, sizeof seen);
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(pair.server_ctx);
    CHECK(SSL_CTX_load_verify_locations(pair.server_ctx, fixture("client_root.pem"), NULL) == 1);
    CHECK(X509_STORE_load_locations(store, fixture("crl_list.pem"), NULL) == 1);
    CHECK(X509_STORE_load_locations(store, fixture("revocation_list.pem"), NULL) == 1);
    CHECK(X509_STORE_set_flags(store, flags) == 1);
    SSL_CTX_set_verify(pair.server_ctx, mode, reading_callback);
    join_pair(&pair, 0);
    expect_no_client_certificate(&pair, (mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0);
    CHECK(X509_STORE_load_locations(store, fixture("crl_list.pem"), NULL) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

static void run_crl_tests(void) {
    const unsigned long leaf = X509_V_FLAG_CRL_CHECK;
    const unsigned long chain = X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL;
    test_store_loads_revocation_lists();
    test_store_flags_refused();
    test_client_refuses_revocation_check();
    test_server_check_needs_a_list();
    test_server_check_with_lists(leaf, SSL_VERIFY_PEER);
    test_server_check_with_lists(chain, SSL_VERIFY_PEER);
    test_server_check_with_lists(chain, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT);
}

#endif
