// Tests of what the OpenSSL API refuses: each setting chapulin cannot
// honor fails the handshake before a byte is sent, and each failure of
// the session reads as OpenSSL's error (docs/decisions.md 256).
#ifndef OPENSSL_API_REFUSAL_TESTS_H
#define OPENSSL_API_REFUSAL_TESTS_H

#include "openssl_api_test.h"

// Runs a client's first handshake call on pair and requires it to fail
// for reason before the client wrote a byte for its server to read.
static void expect_client_refusal(test_pair *pair, int reason) {
    unsigned char probe[8];
    ERR_clear_error();
    int rc = SSL_connect(pair->client);
    CHECK(rc <= 0 && SSL_get_error(pair->client, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == reason);
    CHECK(SSL_get_verify_result(pair->client) != X509_V_OK);
    CHECK(BIO_read(SSL_get_rbio(pair->server), probe, sizeof probe) <= 0);
    // The failure stays: a later call fails as the first did, starts no
    // handshake after all, and writes no byte.
    rc = SSL_connect(pair->client);
    CHECK(rc <= 0 && SSL_get_error(pair->client, rc) == SSL_ERROR_SSL);
    rc = SSL_write(pair->client, "x", 1);
    CHECK(rc <= 0 && SSL_get_error(pair->client, rc) == SSL_ERROR_SSL);
    CHECK(BIO_read(SSL_get_rbio(pair->server), probe, sizeof probe) <= 0);
    ERR_clear_error();
}

// Runs a client's first handshake call on pair, whose store holds no
// root that ends a path, and requires it to wait for the next call: it
// returns -1 with SSL_ERROR_WANT_WRITE, queues no error and writes no
// byte. curl loads its roots in that time.
static void expect_client_waits(test_pair *pair) {
    unsigned char probe[8];
    ERR_clear_error();
    int rc = SSL_connect(pair->client);
    CHECK(rc == -1 && SSL_get_error(pair->client, rc) == SSL_ERROR_WANT_WRITE);
    CHECK(SSL_want(pair->client) == SSL_WRITING);
    CHECK(ERR_peek_error() == 0);
    CHECK(BIO_read(SSL_get_rbio(pair->server), probe, sizeof probe) <= 0);
}

static void test_client_must_verify(void) {
    test_pair pair = {0};
    // A context with no root verifies nothing. The first call waits for
    // roots, and the second refuses.
    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_PEER, NULL);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    expect_client_waits(&pair);
    expect_client_refusal(&pair, SSL_R_CERTIFICATE_VERIFY_FAILED);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    free_pair(&pair);
    // No name to verify.
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(set_host(pair.client, NULL) == 1);
    expect_client_refusal(&pair, SSL_R_CERTIFICATE_VERIFY_FAILED);
    free_pair(&pair);
}

static void test_client_settings_refused(void) {
    test_pair pair = {0};
    // Two different names: chapulin sends the name it verifies.
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_set_tlsext_host_name(pair.client, "other.example.test") == 1);
    expect_client_refusal(&pair, SSL_R_INVALID_CONFIG);
    free_pair(&pair);
    // An IP address is no name chapulin verifies.
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(set_host(pair.client, "127.0.0.1") == 1);
    expect_client_refusal(&pair, SSL_R_INVALID_CONFIG);
    free_pair(&pair);
    // TLS 1.3 is the one version.
    start_pair(&pair, "chain.pem", "key.pem");
    (void)SSL_set_options(pair.client, SSL_OP_NO_TLSv1_3);
    expect_client_refusal(&pair, SSL_R_NO_PROTOCOLS_AVAILABLE);
    free_pair(&pair);
    // No second name, in either API line.
#if CH_OPENSSL_API >= 4
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_add1_dnsname(pair.client, "second.example.test") == 0);
    CHECK(SSL_set1_ipaddr(pair.client, "127.0.0.1") == 0);
    free_pair(&pair);
#else
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_add1_host(pair.client, "second.example.test") == 0);
    free_pair(&pair);
#endif
    ERR_clear_error();
}

// Runs both handshakes and requires the client to refuse the server,
// with verdict as its verify result, and the server to read the client's
// alert. The client fails first, and the server's call of the same turn
// reads the alert the client wrote.
static void expect_server_refused(test_pair *pair, long verdict) {
    int client_result = 0;
    int server_result = 0;
    ERR_clear_error();
    CHECK(handshake_pair(pair, &client_result, &server_result) == 0);
    CHECK(client_result <= 0 && SSL_get_error(pair->client, client_result) == SSL_ERROR_SSL);
    CHECK(SSL_get_verify_result(pair->client) == verdict);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    CHECK(server_result <= 0 && SSL_get_error(pair->server, server_result) == SSL_ERROR_SSL);
    // The peer's fatal alert reads as 1000 above its description.
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) >= 1000);
    ERR_clear_error();
}

static void test_server_certificate_refused(void) {
    test_pair pair = {0};
    // A name the certificate does not carry.
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    free_pair(&pair);
    // A root that did not sign the chain.
    pair.client_ctx = new_client_ctx("other_root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    expect_server_refused(&pair, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    free_pair(&pair);
}

static void test_server_settings_refused(void) {
    test_pair pair = {0};
    // A server with no identity. test/openssl_api_client_auth_tests.h
    // holds the settings of a server that asks for a client certificate.
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = SSL_CTX_new(TLS_server_method());
    join_pair(&pair, 0);
    ERR_clear_error();
    int rc = SSL_accept(pair.server);
    CHECK(rc <= 0 && ERR_GET_REASON(ERR_peek_error()) == SSL_R_NO_CERTIFICATE_ASSIGNED);
    free_pair(&pair);
    // A context that made an SSL takes no more identities. Its store takes
    // roots until a session starts on it, and none after: the session
    // points into them.
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_CTX_use_certificate_chain_file(pair.server_ctx, fixture("rsa_chain.pem")) == 0);
    CHECK(SSL_CTX_load_verify_file(pair.client_ctx, fixture("other_root.pem")) == 1);
    rc = SSL_connect(pair.client);
    CHECK(rc == -1 && would_block(pair.client, rc));
    ERR_clear_error();
    CHECK(SSL_CTX_load_verify_file(pair.client_ctx, fixture("names_root.pem")) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    free_pair(&pair);
    start_pair(&pair, "chain.pem", "key.pem");
    // A context's method fixes its role.
    ERR_clear_error();
    rc = SSL_accept(pair.client);
    CHECK(rc <= 0 && SSL_get_error(pair.client, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    ERR_clear_error();
    rc = SSL_connect(pair.server);
    CHECK(rc <= 0 && ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    free_pair(&pair);
    ERR_clear_error();
}

// An input that ends with no close_notify is an error, with and without
// SSL_OP_IGNORE_UNEXPECTED_EOF: somebody may have cut the connection.
static void test_cut_connection(uint64_t options) {
    test_pair pair = {0};
    unsigned char out[8];
    start_pair(&pair, "chain.pem", "key.pem");
    (void)SSL_set_options(pair.server, options);
    connect_pair(&pair);
    CHECK(SSL_write(pair.client, "part", 4) == 4);
    CHECK(BIO_shutdown_wr(SSL_get_wbio(pair.client)) == 1);
    CHECK(SSL_read(pair.server, out, sizeof out) == 4);
    ERR_clear_error();
    int rc = SSL_read(pair.server, out, sizeof out);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
    CHECK(SSL_get_shutdown(pair.server) == 0);
    CHECK(SSL_write(pair.server, "x", 1) <= 0);
    ERR_clear_error();
    free_pair(&pair);
}

// A record that does not open fails the session with bad_record_mac.
static void test_forged_record(void) {
    test_pair pair = {0};
    unsigned char record[64];
    unsigned char out[8];
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    CHECK(SSL_write(pair.client, "data", 4) == 4);
    // The record is in the pair. Take it out, change one byte of it, and put it back.
    int record_len = BIO_read(SSL_get_rbio(pair.server), record, sizeof record);
    CHECK(record_len > 6);
    record[record_len - 1] ^= 1;
    CHECK(BIO_write(SSL_get_wbio(pair.client), record, record_len) == record_len);
    ERR_clear_error();
    int rc = SSL_read(pair.server, out, sizeof out);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC);
    ERR_clear_error();
    // The client reads the server's alert.
    rc = SSL_read(pair.client, out, sizeof out);
    CHECK(rc <= 0 && ERR_GET_REASON(ERR_peek_error()) == SSL_R_SSLV3_ALERT_BAD_RECORD_MAC);
    ERR_clear_error();
    free_pair(&pair);
}

// The most bytes of a ClientHello that the test moves by hand. A hello
// with a hybrid key share takes about 1,500.
#define HELLO_ROOM 4096

// The place of the first len bytes equal to want in the room bytes, or
// NULL.
static unsigned char *find_bytes(unsigned char *bytes, size_t bytes_len, const char *want,
                                 size_t len) {
    for (size_t at = 0; at + len <= bytes_len; at++) {
        if (memcmp(bytes + at, want, len) == 0) {
            return bytes + at;
        }
    }
    return NULL;
}

// A server_name that holds a byte of 0 reads as a shorter name through
// SSL_get_servername. The server refuses the ClientHello, as OpenSSL
// does, and sends no byte.
static void test_server_name_with_zero(void) {
    test_pair pair = {0};
    static unsigned char hello[HELLO_ROOM];
    unsigned char probe[8];
    start_pair(&pair, "chain.pem", "key.pem");
    int rc = SSL_connect(pair.client);
    CHECK(rc == -1 && would_block(pair.client, rc)); // the ClientHello is out
    // The hello is in the pair. Take it out, write a byte of 0 over the
    // first '.' of its server_name, and put it back.
    int hello_len = BIO_read(SSL_get_rbio(pair.server), hello, sizeof hello);
    REQUIRE(hello_len > 0 && hello_len < (int)sizeof hello);
    unsigned char *name = find_bytes(hello, (size_t)hello_len, TEST_HOST, strlen(TEST_HOST));
    REQUIRE(name != NULL);
    unsigned char *dot = memchr(name, '.', strlen(TEST_HOST));
    REQUIRE(dot != NULL);
    *dot = 0;
    CHECK(BIO_write(SSL_get_wbio(pair.client), hello, hello_len) == hello_len);
    ERR_clear_error();
    rc = SSL_accept(pair.server);
    CHECK(rc == -1 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_BAD_EXTENSION);
    CHECK(SSL_get_servername(pair.server, TLSEXT_NAMETYPE_host_name) == NULL);
    // The server's flight stays unsent.
    CHECK(BIO_read(SSL_get_rbio(pair.client), probe, sizeof probe) <= 0);
    ERR_clear_error();
    rc = SSL_accept(pair.server);
    CHECK(rc == -1 && SSL_get_error(pair.server, rc) == SSL_ERROR_SSL);
    ERR_clear_error();
    free_pair(&pair);
}

// A connection's names and lists are fixed once its handshake starts:
// each setter refuses, and the handshake verifies the name it started
// with.
static void test_settings_fixed_after_start(void) {
    test_pair pair = {0};
    static const unsigned char h2[] = {2, 'h', '2'};
    start_pair(&pair, "chain.pem", "key.pem");
    int rc = SSL_connect(pair.client);
    CHECK(rc == -1 && would_block(pair.client, rc)); // the ClientHello is out
    ERR_clear_error();
    CHECK(set_host(pair.client, "other.example.test") == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    CHECK(SSL_set_tlsext_host_name(pair.client, "other.example.test") == 0);
    CHECK(SSL_set_alpn_protos(pair.client, h2, sizeof h2) != 0);
    CHECK(SSL_set_ciphersuites(pair.client, "TLS_CHACHA20_POLY1305_SHA256") == 0);
    ERR_clear_error();
    connect_pair(&pair);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    CHECK(strcmp(SSL_get0_peername(pair.client), TEST_HOST) == 0);
    free_pair(&pair);
}

static void run_refusal_tests(void) {
    test_settings_fixed_after_start();
    test_client_must_verify();
    test_client_settings_refused();
    test_server_certificate_refused();
    test_server_settings_refused();
    test_cut_connection(0);
    test_cut_connection(SSL_OP_IGNORE_UNEXPECTED_EOF);
    test_forged_record();
    test_server_name_with_zero();
}

#endif
