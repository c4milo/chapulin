// Tests of a client's verify mode and verify callback in the OpenSSL
// API: chapulin verifies the server in every handshake, whatever the
// mode, and a callback gets chapulin's one verdict and can only refuse
// (docs/openssl.md, "Verification").
#ifndef OPENSSL_API_VERIFY_TESTS_H
#define OPENSSL_API_VERIFY_TESTS_H

#include "openssl_api_refusal_tests.h"

// What the callback of these tests received, and what it answers.
static struct {
    int calls;
    int ok;        // the verdict the last call received
    int error;     // X509_STORE_CTX_get_error at that call
    int answer;    // what the callback returns, or -1 to return what it received
    int set_error; // the error it sets before it answers, or X509_V_OK for none
} verify_log;

static int recording_callback(int preverify_ok, X509_STORE_CTX *x509_ctx) {
    verify_log.calls++;
    verify_log.ok = preverify_ok;
    verify_log.error = X509_STORE_CTX_get_error(x509_ctx);
    if (verify_log.set_error != X509_V_OK) {
        X509_STORE_CTX_set_error(x509_ctx, verify_log.set_error);
    }
    return verify_log.answer < 0 ? preverify_ok : verify_log.answer;
}

// Starts a pair whose client holds the callback, which answers answer.
static void start_pair_with_callback(test_pair *pair, int mode, int answer) {
    memset(&verify_log, 0, sizeof verify_log);
    verify_log.answer = answer;
    start_pair(pair, "chain.pem", "key.pem");
    SSL_set_verify(pair->client, mode, recording_callback);
}

// SSL_VERIFY_NONE asks OpenSSL to go on after a chain that does not
// verify. chapulin has no such client, so the layer verifies all the
// same: the mode changes no verdict.
static void test_verify_none_still_verifies(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    SSL_set_verify(pair.client, SSL_VERIFY_NONE, NULL);
    connect_pair(&pair);
    CHECK(SSL_get_verify_mode(pair.client) == SSL_VERIFY_NONE);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    free_pair(&pair);
    // A name the certificate does not carry.
    start_pair(&pair, "chain.pem", "key.pem");
    SSL_set_verify(pair.client, SSL_VERIFY_NONE, NULL);
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    free_pair(&pair);
    // A root that did not sign the chain, under the mode of a new context.
    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(pair.client_ctx != NULL);
    CHECK(SSL_CTX_get_verify_mode(pair.client_ctx) == SSL_VERIFY_NONE);
    CHECK(SSL_CTX_load_verify_file(pair.client_ctx, fixture("other_root.pem")) == 1);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    expect_server_refused(&pair, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    free_pair(&pair);
    // No root at all: nothing to verify against, so no byte goes out.
    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    expect_client_waits(&pair);
    expect_client_refusal(&pair, SSL_R_CERTIFICATE_VERIFY_FAILED);
    free_pair(&pair);
}

// A callback gets the verdict of a server that chapulin verified, once,
// and a callback that accepts it changes nothing.
static void test_verify_callback_gets_a_verified_server(void) {
    test_pair pair = {0};
    static const unsigned char data[] = "after the callback";
    start_pair_with_callback(&pair, SSL_VERIFY_PEER, -1);
    connect_pair(&pair);
    CHECK(verify_log.calls == 1 && verify_log.ok == 1 && verify_log.error == X509_V_OK);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    CHECK(transfer(pair.client, pair.server, data, sizeof data));
    free_pair(&pair);
    // A context's callback is the callback of each SSL it makes.
    memset(&verify_log, 0, sizeof verify_log);
    verify_log.answer = -1;
    pair.client_ctx = new_client_ctx("root.pem");
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_NONE, recording_callback);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(verify_log.calls == 1 && verify_log.ok == 1);
    free_pair(&pair);
}

// A callback gets the verdict of a server that chapulin refused, and
// its answer does not rescue the connection: the session is dead.
static void test_verify_callback_gets_a_refused_server(int answer) {
    test_pair pair = {0};
    start_pair_with_callback(&pair, SSL_VERIFY_PEER, answer);
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    CHECK(verify_log.calls == 1 && verify_log.ok == 0 &&
          verify_log.error == X509_V_ERR_CERT_REJECTED);
    ERR_clear_error();
    int rc = SSL_write(pair.client, "x", 1);
    CHECK(rc <= 0 && SSL_get_error(pair.client, rc) == SSL_ERROR_SSL);
    ERR_clear_error();
    free_pair(&pair);
}

// A callback that answers 0 refuses a server that chapulin verified. The
// client fails with verdict, and the server, whose handshake is complete,
// reads the client's alert in place of data.
static void test_verify_callback_refuses(int set_error, long verdict) {
    test_pair pair = {0};
    unsigned char out[8];
    int client_result = 0;
    int server_result = 0;
    start_pair_with_callback(&pair, SSL_VERIFY_PEER, 0);
    verify_log.set_error = set_error;
    ERR_clear_error();
    CHECK(handshake_pair(&pair, &client_result, &server_result) == 0);
    CHECK(verify_log.calls == 1 && verify_log.ok == 1);
    CHECK(client_result <= 0 && SSL_get_error(pair.client, client_result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    CHECK(SSL_get_verify_result(pair.client) == verdict);
    CHECK(SSL_is_init_finished(pair.client) == 0);
    ERR_clear_error();
    // The client is dead: it writes nothing and reads nothing.
    int rc = SSL_write(pair.client, "x", 1);
    CHECK(rc <= 0 && SSL_get_error(pair.client, rc) == SSL_ERROR_SSL);
    CHECK(verify_log.calls == 1);
    ERR_clear_error();
    // The server completes with the client's Finished, then reads the alert.
    CHECK(server_result == 1 || SSL_accept(pair.server) == 1);
    rc = SSL_read(pair.server, out, sizeof out);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN);
    ERR_clear_error();
    free_pair(&pair);
}

// A server that asks for no certificate verifies nobody, so its callback
// gets nothing.
static void test_verify_callback_on_a_server(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    memset(&verify_log, 0, sizeof verify_log);
    SSL_set_verify(pair.server, SSL_VERIFY_NONE, recording_callback);
    connect_pair(&pair);
    CHECK(verify_log.calls == 0);
    free_pair(&pair);
}

// A root renewed under its own Name and key: renewed_roots.pem holds its
// expired copy, then its current copy. The layer keeps both, and the walk
// passes the expired copy and ends the path at the current one
// (docs/decisions.md 263). The expired copy alone refuses the server.
static void test_renewed_root(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("renewed_roots.pem");
    pair.server_ctx = new_server_ctx("renewed_chain.pem", "renewed_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    free_pair(&pair);
    pair.client_ctx = new_client_ctx("renewed_expired.pem");
    pair.server_ctx = new_server_ctx("renewed_chain.pem", "renewed_key.pem");
    join_pair(&pair, 0);
    expect_server_refused(&pair, X509_V_ERR_CERT_HAS_EXPIRED);
    free_pair(&pair);
}

// A server certificate as PostgreSQL's guide makes it, under a root with
// no keyUsage: no subjectAltName, keyUsage or extendedKeyUsage. OpenSSL
// holds every chain to RFC 5280's rules, so the layer gives each root of
// a client's store CH_ANCHOR_RFC5280, and the leaf's commonName names the
// host (docs/decisions.md 296). A client for another host refuses it.
static void test_private_ca_chain(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("private_root.pem");
    pair.server_ctx = new_server_ctx("private_chain.pem", "private_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    free_pair(&pair);
    pair.client_ctx = new_client_ctx("private_root.pem");
    pair.server_ctx = new_server_ctx("private_chain.pem", "private_key.pem");
    join_pair(&pair, 0);
    CHECK(set_host(pair.client, "other.example.test") == 1);
    expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    free_pair(&pair);
}

static void run_verify_tests(void) {
    test_verify_none_still_verifies();
    test_verify_callback_gets_a_verified_server();
    test_verify_callback_gets_a_refused_server(0);
    test_verify_callback_gets_a_refused_server(1);
    test_verify_callback_refuses(X509_V_OK, X509_V_ERR_UNSPECIFIED);
    test_verify_callback_refuses(X509_V_ERR_CERT_UNTRUSTED, X509_V_ERR_CERT_UNTRUSTED);
    test_verify_callback_on_a_server();
    test_renewed_root();
    test_private_ca_chain();
}

#endif
