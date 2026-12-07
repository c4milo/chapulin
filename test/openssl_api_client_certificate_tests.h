// Tests of a client of the OpenSSL API that presents a certificate: the
// identity of its context, from SSL_CTX_use_certificate_chain_file and
// SSL_CTX_use_PrivateKey_file as curl loads one, and an identity of the
// connection's own, from SSL_use_PrivateKey_file as libpq loads one
// (docs/openssl.md, "Client certificates"). chapulin's client presents
// the ECDSA P-256 or the RSA-PSS identity whose scheme the server's
// request names (docs/decisions.md 257). test/openssl-api.sh runs a
// client of the layer with a certificate against OpenSSL's s_server.
#ifndef OPENSSL_API_CLIENT_CERTIFICATE_TESTS_H
#define OPENSSL_API_CLIENT_CERTIFICATE_TESTS_H

#include "openssl_api_client_auth_tests.h"

// The ring of each half of the BIO pair in the case that cuts the
// client's flight: under one record of the flight, so that the layer
// writes the flight out over several turns.
#define CLIENT_FLIGHT_RING 256

// 1 when the subject of certificate has the common name name.
static int common_name_is(const X509 *certificate, const char *name) {
    if (certificate == NULL) {
        return 0;
    }
    const X509_NAME *subject = X509_get_subject_name(certificate);
    int at = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
    if (at < 0) {
        return 0;
    }
    const ASN1_STRING *text = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, at));
    size_t len = strlen(name);
    return (size_t)ASN1_STRING_length(text) == len &&
           memcmp(ASN1_STRING_get0_data(text), name, len) == 0;
}

// A pair whose server requires a certificate under client_root, and whose
// client context holds chain and key: each a file, or NULL for none. A
// context takes no change once SSL_new has made a connection of it, so
// the files come first. ring is join_pair's.
static void start_presenting_pair(test_pair *pair, const char *client_root, const char *chain,
                                  const char *key, size_t ring) {
    memset(&seen, 0, sizeof seen);
    pair->client_ctx = new_client_ctx("root.pem");
    if (chain != NULL) {
        CHECK(SSL_CTX_use_certificate_chain_file(pair->client_ctx, fixture(chain)) == 1);
    }
    if (key != NULL) {
        CHECK(SSL_CTX_use_PrivateKey_file(pair->client_ctx, fixture(key), SSL_FILETYPE_PEM) == 1);
    }
    pair->server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_load_verify_locations(pair->server_ctx, fixture(client_root), NULL) == 1);
    SSL_CTX_set_verify(pair->server_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       reading_callback);
    join_pair(pair, ring);
}

// The server verified the client's certificate of the common name name,
// and the client holds it as its own.
static void expect_presented(test_pair *pair, const char *name) {
    const X509 *own = SSL_get_certificate(pair->client);
    CHECK(common_name_is(own, name));
    CHECK(common_name_is(SSL_get0_peer_certificate(pair->server), name));
    CHECK(SSL_get_verify_result(pair->server) == X509_V_OK);
    CHECK(seen.calls == 1 && seen.ok == 1 && seen.depth == 0);
}

// A client presents its context's ECDSA P-256 identity, over a ring that
// holds one record of its flight at a time, and its RSA-PSS one.
static void test_client_presents_its_context_identity(void) {
    test_pair pair = {0};
    start_presenting_pair(&pair, "client_root.pem", "client_chain.pem", "client_key.pem",
                          CLIENT_FLIGHT_RING);
    connect_pair(&pair);
    expect_presented(&pair, "test client");
    free_pair(&pair);

    start_presenting_pair(&pair, "client_rsa_root.pem", "client_rsa_chain.pem",
                          "client_rsa_key.pem", 0);
    connect_pair(&pair);
    expect_presented(&pair, "rsa client");
    free_pair(&pair);
}

// A client whose server does not ask sends nothing, and the server holds
// no client certificate. A chain with no key is no identity: the client
// answers a request with an empty Certificate, as OpenSSL's does.
static void test_client_presents_only_when_asked(void) {
    test_pair pair = {0};
    start_presenting_pair(&pair, "client_root.pem", "client_chain.pem", "client_key.pem", 0);
    SSL_set_verify(pair.server, SSL_VERIFY_NONE, NULL);
    connect_pair(&pair);
    CHECK(SSL_get0_peer_certificate(pair.server) == NULL);
    CHECK(seen.calls == 0);
    free_pair(&pair);

    start_presenting_pair(&pair, "client_root.pem", "client_chain.pem", NULL, 0);
    expect_no_client_certificate(&pair, 1);
    free_pair(&pair);
}

// libpq's order: the chain on the context, then SSL_new, then the key on
// the connection. The connection presents that identity, and its
// context and the context's other connections hold no key.
static void test_connection_takes_its_own_key(void) {
    test_pair pair = {0};
    start_presenting_pair(&pair, "client_root.pem", "client_chain.pem", NULL, 0);
    SSL *other = SSL_new(pair.client_ctx);
    REQUIRE(other != NULL);
    CHECK(SSL_check_private_key(pair.client) == 0);
    ERR_clear_error();
    CHECK(SSL_use_PrivateKey_file(pair.client, fixture("client_key.pem"), SSL_FILETYPE_PEM) == 1);
    CHECK(SSL_check_private_key(pair.client) == 1);
    CHECK(SSL_CTX_check_private_key(pair.client_ctx) == 0);
    CHECK(SSL_check_private_key(other) == 0);
    CHECK(SSL_get_certificate(other) == NULL);
    ERR_clear_error();
    connect_pair(&pair);
    expect_presented(&pair, "test client");
    // The handshake has started, so the connection takes no other key.
    CHECK(SSL_use_PrivateKey_file(pair.client, fixture("client_key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    ERR_clear_error();
    SSL_free(other);
    free_pair(&pair);
}

// A key that is not the chain's leaves the connection as it was, with no
// identity, and so does a context that holds no chain or a PEM file read
// as DER.
static void test_connection_key_refused(void) {
    SSL_CTX *bare_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(bare_ctx != NULL && ctx != NULL);
    SSL *bare = SSL_new(bare_ctx);
    REQUIRE(bare != NULL);
    CHECK(SSL_use_PrivateKey_file(bare, fixture("client_key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_NO_CERTIFICATE_ASSIGNED);
    ERR_clear_error();
    SSL_free(bare);
    SSL_CTX_free(bare_ctx);
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("client_chain.pem")) == 1);
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_use_PrivateKey_file(ssl, fixture("key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PEM_LIB);
    ERR_clear_error();
    CHECK(SSL_use_PrivateKey_file(ssl, fixture("client_key.pem"), SSL_FILETYPE_ASN1) == 0);
    ERR_clear_error();
    CHECK(SSL_check_private_key(ssl) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_NO_CERTIFICATE_ASSIGNED);
    ERR_clear_error();
    // The first refusal kept nothing, so the right key still pairs.
    CHECK(SSL_use_PrivateKey_file(ssl, fixture("client_key.pem"), SSL_FILETYPE_PEM) == 1);
    CHECK(SSL_check_private_key(ssl) == 1);
    CHECK(common_name_is(SSL_get_certificate(ssl), "test client"));
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// chapulin's client presents no ML-DSA-87 chain, so a client that holds
// one fails before it sends a byte, where OpenSSL's would present it.
static void test_client_mldsa_identity_refused(void) {
    test_pair pair = {0};
    start_presenting_pair(&pair, "client_root.pem", "client_mldsa_chain.pem",
                          "client_mldsa_key.pem", 0);
    ERR_clear_error();
    int result = SSL_connect(pair.client);
    CHECK(result <= 0 && SSL_get_error(pair.client, result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_INVALID_CONFIG);
    CHECK(BIO_ctrl_pending(SSL_get_wbio(pair.client)) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

static void run_client_certificate_tests(void) {
    test_client_presents_its_context_identity();
    test_client_presents_only_when_asked();
    test_connection_takes_its_own_key();
    test_connection_key_refused();
    test_client_mldsa_identity_refused();
}

#endif
