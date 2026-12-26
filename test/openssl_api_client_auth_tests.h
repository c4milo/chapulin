// Tests of a server that asks its client for a certificate in the
// OpenSSL API: SSL_VERIFY_PEER on a server, the list of CA names, and
// what a verify callback reads (docs/openssl.md, "Client certificates").
//
// The clients here hold no certificate, and chapulin's client answers a
// request with an empty Certificate (RFC 9846 §4.5.1). So each case ends
// at a server that requires one, or completes with no client certificate.
// openssl_api_client_certificate_tests.h has the clients that present
// one, and test/openssl-api.sh runs OpenSSL's s_client with a certificate
// against a server of the layer.
#ifndef OPENSSL_API_CLIENT_AUTH_TESTS_H
#define OPENSSL_API_CLIENT_AUTH_TESTS_H

#include "openssl_api_names_tests.h"
#include "openssl_api_verify_tests.h"

// What the callback of these tests read from its X509_STORE_CTX.
static struct {
    int calls;
    int ok;
    int error;
    int depth;
    X509 *current;
} seen;

static int reading_callback(int preverify_ok, X509_STORE_CTX *x509_ctx) {
    seen.calls++;
    seen.ok = preverify_ok;
    seen.error = X509_STORE_CTX_get_error(x509_ctx);
    seen.depth = X509_STORE_CTX_get_error_depth(x509_ctx);
    seen.current = X509_STORE_CTX_get_current_cert(x509_ctx);
    return preverify_ok;
}

// A pair whose server trusts client_root.pem for its clients' chains.
static void start_asking_pair(test_pair *pair) {
    memset(&seen, 0, sizeof seen);
    pair->client_ctx = new_client_ctx("root.pem");
    pair->server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_load_verify_locations(pair->server_ctx, fixture("client_root.pem"), NULL) == 1);
    join_pair(pair, 0);
}

// chapulin's client answers the server's request with an empty
// Certificate. A server that requires one (required) ends the handshake
// with certificate_required, and the layer reports
// SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE, as OpenSSL does. One that does
// not require one connects. Either way the server verified nobody, so it
// holds no certificate, its verdict stays X509_V_OK and its callback received
// nothing.
static void expect_no_client_certificate(test_pair *pair, int required) {
    int client_result = 0;
    int server_result = 0;
    ERR_clear_error();
    int connected = handshake_pair(pair, &client_result, &server_result);
    CHECK(connected == !required);
    if (required) {
        CHECK(server_result <= 0 && SSL_get_error(pair->server, server_result) == SSL_ERROR_SSL);
        CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE);
        CHECK(SSL_is_init_finished(pair->server) == 0);
    }
    CHECK(SSL_get0_peer_certificate(pair->server) == NULL);
    CHECK(SSL_get_verify_result(pair->server) == X509_V_OK);
    CHECK(seen.calls == 0);
    ERR_clear_error();
}

// A server with SSL_VERIFY_PEER asks, under each of the modes that hold
// the bit. SSL_VERIFY_CLIENT_ONCE changes nothing, and neither does a
// context with no list of CA names.
static void test_server_asks(int mode) {
    int required = (mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0;
    test_pair pair = {0};
    start_asking_pair(&pair);
    SSL_set_verify(pair.server, mode, reading_callback);
    CHECK(SSL_get_verify_mode(pair.server) == mode);
    expect_no_client_certificate(&pair, required);
    free_pair(&pair);
    // The context's mode is the mode of each SSL it makes.
    memset(&seen, 0, sizeof seen);
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_load_verify_locations(pair.server_ctx, fixture("client_root.pem"), NULL) == 1);
    SSL_CTX_set_verify(pair.server_ctx, mode, reading_callback);
    join_pair(&pair, 0);
    expect_no_client_certificate(&pair, required);
    free_pair(&pair);
    // A context that holds no list of CA names asks too. The list names
    // CAs to a client, and the mode alone decides the request.
    memset(&seen, 0, sizeof seen);
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_load_verify_locations(pair.server_ctx, fixture("client_root.pem"), NULL) == 1);
    SSL_CTX_set_client_CA_list(pair.server_ctx, NULL);
    CHECK(SSL_CTX_get_client_CA_list(pair.server_ctx) == NULL);
    SSL_CTX_set_verify(pair.server_ctx, mode, reading_callback);
    join_pair(&pair, 0);
    expect_no_client_certificate(&pair, required);
    free_pair(&pair);
}

// Without SSL_VERIFY_PEER the other bits ask for nothing, as in OpenSSL,
// and such a server needs no root.
static void test_server_asks_nothing(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    memset(&seen, 0, sizeof seen);
    SSL_set_verify(pair.server, SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_CLIENT_ONCE,
                   reading_callback);
    connect_pair(&pair);
    CHECK(seen.calls == 0);
    CHECK(SSL_get0_peer_certificate(pair.server) == NULL);
    CHECK(SSL_get_verify_result(pair.server) == X509_V_OK);
    free_pair(&pair);
}

// The two settings of a server that asks which fail SSL_accept before it
// reads a byte: no root to verify a client against, and a request after
// the handshake, which chapulin's server never makes.
static void test_asking_server_refused(void) {
    test_pair pair = {0};
    unsigned char probe[8];
    start_pair(&pair, "chain.pem", "key.pem");
    SSL_set_verify(pair.server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ERR_clear_error();
    int rc = SSL_accept(pair.server);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    CHECK(SSL_get_verify_result(pair.server) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    CHECK(BIO_read(SSL_get_rbio(pair.client), probe, sizeof probe) <= 0);
    ERR_clear_error();
    free_pair(&pair);

    start_asking_pair(&pair);
    SSL_set_verify(pair.server, SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE, NULL);
    rc = SSL_accept(pair.server);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_INVALID_CONFIG);
    CHECK(BIO_read(SSL_get_rbio(pair.client), probe, sizeof probe) <= 0);
    ERR_clear_error();
    free_pair(&pair);
}

// A session of the pair's contexts, from a handshake whose server asked
// for nothing.
static SSL_SESSION *session_of_pair(test_pair *pair) {
    unsigned char out[4];
    connect_pair(pair);
    // The server's ticket follows its handshake, so the client reads once for it.
    CHECK(SSL_write(pair->server, "t", 1) == 1);
    CHECK(SSL_read(pair->client, out, sizeof out) == 1);
    SSL_SESSION *session = SSL_get1_session(pair->client);
    REQUIRE(session != NULL);
    // A client that sent its close_notify leaves its session resumable,
    // as OpenSSL's does (docs/openssl.md, "Session export").
    (void)SSL_shutdown(pair->client);
    SSL_free(pair->client);
    SSL_free(pair->server);
    return session;
}

// A ticket resumes with no certificate. A server that asks and does not
// require one resumes it and sends no request, so the connection
// completes with no client certificate. A server that requires one
// resumes nothing: it asks in a full handshake, and ends it at the empty
// Certificate of chapulin's client.
static void test_resumption_under_each_mode(void) {
    test_pair pair = {0};
    start_asking_pair(&pair);
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    SSL_SESSION *session = session_of_pair(&pair);

    join_pair(&pair, 0);
    SSL_set_verify(pair.server, SSL_VERIFY_PEER, reading_callback);
    CHECK(SSL_set_session(pair.client, session) == 1);
    connect_pair(&pair);
    CHECK(SSL_session_reused(pair.client) == 1 && SSL_session_reused(pair.server) == 1);
    CHECK(SSL_get0_peer_certificate(pair.server) == NULL);
    CHECK(SSL_get_verify_result(pair.server) == X509_V_OK);
    CHECK(seen.calls == 0);
    SSL_free(pair.client);
    SSL_free(pair.server);

    join_pair(&pair, 0);
    SSL_set_verify(pair.server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                   reading_callback);
    CHECK(SSL_set_session(pair.client, session) == 1);
    expect_no_client_certificate(&pair, 1);
    CHECK(SSL_session_reused(pair.server) == 0);
    SSL_SESSION_free(session);
    free_pair(&pair);
}

// What a client's callback reads: the leaf of a server that chapulin
// verified, at depth 0, and no certificate of one that chapulin refused.
static void test_callback_reads_the_certificate(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    memset(&seen, 0, sizeof seen);
    SSL_set_verify(pair.client, SSL_VERIFY_PEER, reading_callback);
    connect_pair(&pair);
    CHECK(seen.calls == 1 && seen.ok == 1 && seen.error == X509_V_OK && seen.depth == 0);
    CHECK(seen.current != NULL && seen.current == SSL_get0_peer_certificate(pair.client));
    free_pair(&pair);

    start_pair(&pair, "chain.pem", "key.pem");
    memset(&seen, 0, sizeof seen);
    SSL_set_verify(pair.client, SSL_VERIFY_PEER, reading_callback);
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    CHECK(seen.calls == 1 && seen.ok == 0 && seen.error == X509_V_ERR_CERT_REJECTED);
    CHECK(seen.depth == 0 && seen.current == NULL);
    free_pair(&pair);
}

// The subjects of the two roots in ca_names.pem, as
// test/openssl-api-fixtures.sh's make_root writes each.
static const expected_entry test_root_subject[] = {
    {"O",  "organizationName", "chapulin test",         NID_organizationName, V_ASN1_UTF8STRING},
    {"CN", "commonName",       "OpenSSL API test root", NID_commonName,       V_ASN1_UTF8STRING},
};
static const expected_entry other_root_subject[] = {
    {"O",  "organizationName", "chapulin test",          NID_organizationName, V_ASN1_UTF8STRING},
    {"CN", "commonName",       "OpenSSL API other root", NID_commonName,       V_ASN1_UTF8STRING},
};

// SSL_load_client_CA_file gives the subject of each certificate of a
// bundle once, and the caller or a context frees the list.
static void test_client_ca_names(void) {
    // Three certificates with two subjects.
    STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(fixture("ca_names.pem"));
    REQUIRE(names != NULL);
    CHECK(sk_X509_NAME_num(names) == 2);
    check_name(sk_X509_NAME_value(names, 0), test_root_subject, 2);
    check_name(sk_X509_NAME_value(names, 1), other_root_subject, 2);
    sk_X509_NAME_pop_free(names, X509_NAME_free);
    X509_NAME_free(NULL);

    // A context takes a list, frees the one it held, and frees its last
    // list with itself: main counts the blocks that stay.
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    names = SSL_load_client_CA_file(fixture("client_root.pem"));
    REQUIRE(names != NULL);
    CHECK(sk_X509_NAME_num(names) == 1);
    SSL_CTX_set_client_CA_list(ctx, names);
    names = SSL_load_client_CA_file(fixture("ca_names.pem"));
    REQUIRE(names != NULL);
    SSL_CTX_set_client_CA_list(ctx, names);
    SSL_CTX_free(ctx);

    // A file that is absent, a file that holds no certificate, and no file.
    ERR_clear_error();
    CHECK(SSL_load_client_CA_file(fixture("absent.pem")) == NULL);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    CHECK(SSL_load_client_CA_file(fixture("key.pem")) == NULL);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    CHECK(SSL_load_client_CA_file(NULL) == NULL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
}

// The most allocations one SSL_load_client_CA_file makes, by far.
#define CA_NAMES_ALLOCATIONS_MAX 32

// One allocation fails at each place of the call in turn. The call then
// gives no list or a whole one, and main counts that no block stays.
static void test_client_ca_names_allocation_failures(void) {
    long completed = 0;
    for (long at = 0; at < CA_NAMES_ALLOCATIONS_MAX; at++) {
        allocations_before_failure = at;
        STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(fixture("ca_names.pem"));
        if (names != NULL) {
            CHECK(sk_X509_NAME_num(names) == 2);
            completed += allocations_before_failure >= 0;
        }
        allocations_before_failure = -1;
        sk_X509_NAME_pop_free(names, X509_NAME_free);
        ERR_clear_error();
    }
    // The last turns failed no allocation: the call makes fewer.
    CHECK(completed > 0);
}

static void run_client_auth_tests(void) {
    test_server_asks(SSL_VERIFY_PEER);
    test_server_asks(SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT);
    test_server_asks(SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE);
    test_server_asks_nothing();
    test_asking_server_refused();
    test_resumption_under_each_mode();
    test_callback_reads_the_certificate();
    test_client_ca_names();
    test_client_ca_names_allocation_failures();
}

#endif
