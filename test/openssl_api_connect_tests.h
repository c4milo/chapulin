// Tests of the OpenSSL API that run a client and a server through the
// layer in one process, joined by a BIO pair.
#ifndef OPENSSL_API_CONNECT_TESTS_H
#define OPENSSL_API_CONNECT_TESTS_H

#include "openssl_api_test.h"

// A deterministic pattern of len bytes, so a transfer that moves or
// repeats a byte shows.
static const unsigned char *pattern(size_t len) {
    static unsigned char bytes[1 << 17];
    for (size_t i = 0; i < len; i++) {
        bytes[i] = (unsigned char)(i * 31 + (i >> 8));
    }
    return bytes;
}

static void test_connect(const char *chain, const char *key) {
    test_pair pair = {0};
    start_pair(&pair, chain, key);
    CHECK(SSL_in_init(pair.client) == 1);
    CHECK(SSL_get_verify_result(pair.client) != X509_V_OK);
    connect_pair(&pair);
    CHECK(SSL_is_init_finished(pair.client) == 1 && SSL_is_init_finished(pair.server) == 1);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    CHECK(SSL_is_server(pair.server) == 1 && SSL_is_server(pair.client) == 0);
    CHECK(strcmp(SSL_get_version(pair.client), "TLSv1.3") == 0);
    CHECK(SSL_version(pair.server) == TLS1_3_VERSION);
    const SSL_CIPHER *cipher = SSL_get_current_cipher(pair.client);
    CHECK(cipher != NULL && cipher == SSL_get_current_cipher(pair.server));
    CHECK(strncmp(SSL_CIPHER_get_name(cipher), "TLS_", 4) == 0);
    CHECK(SSL_CIPHER_get_bits(cipher, NULL) >= 128);
    CHECK(strcmp(SSL_get0_peername(pair.client), TEST_HOST) == 0);
    CHECK(strcmp(SSL_get_servername(pair.server, TLSEXT_NAMETYPE_host_name), TEST_HOST) == 0);
    CHECK(SSL_session_reused(pair.client) == 0);
    // Data each way: one byte, one record's worth, and more than one record.
    CHECK(transfer(pair.client, pair.server, pattern(1), 1));
    CHECK(transfer(pair.server, pair.client, pattern(16384), 16384));
    CHECK(transfer(pair.client, pair.server, pattern(70000), 70000));
    CHECK(transfer(pair.server, pair.client, pattern(100000), 100000));
    // A client keeps a ticket only under SSL_SESS_CACHE_CLIENT, which this context lacks.
    CHECK(SSL_get1_session(pair.client) == NULL);
    free_pair(&pair);
}

static void test_peek_and_pending(void) {
    test_pair pair = {0};
    unsigned char out[8];
    size_t n = 0;
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    CHECK(SSL_pending(pair.server) == 0);
    CHECK(SSL_write(pair.client, "abcdef", 6) == 6);
    CHECK(SSL_peek(pair.server, out, 2) == 2 && memcmp(out, "ab", 2) == 0);
    CHECK(SSL_pending(pair.server) == 6 && SSL_has_pending(pair.server) == 1);
    CHECK(SSL_read(pair.server, out, 4) == 4 && memcmp(out, "abcd", 4) == 0);
    CHECK(SSL_pending(pair.server) == 2);
    CHECK(SSL_read_ex(pair.server, out, sizeof out, &n) == 1 && n == 2);
    CHECK(SSL_has_pending(pair.server) == 0);
    // No record waits: the read would block, and the session stays live.
    int rc = SSL_read(pair.server, out, sizeof out);
    CHECK(rc <= 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_WANT_READ);
    CHECK(SSL_want_read(pair.server));
    CHECK(SSL_write(pair.client, "g", 1) == 1);
    CHECK(SSL_read(pair.server, out, sizeof out) == 1 && out[0] == 'g');
    free_pair(&pair);
}

// Two records wait in the BIO, behind the server's tickets. Unless
// read-ahead is set, the client reads one record at a time, as OpenSSL
// does. So once the first record's plaintext is out, SSL_pending is 0 and
// the second record is still in the BIO, where a program that polls its
// socket sees it (docs/decisions.md 294). With read-ahead set, the client
// holds the second record itself, and SSL_has_pending says so.
// The wire length of a record of 3 bytes of data: the 5-byte header, the
// data, the inner content type and the 16-byte tag (RFC 9846 §5.2).
#define THREE_BYTE_RECORD_LEN (5 + 3 + 1 + 16)

static void test_one_record_at_a_time(long read_ahead) {
    test_pair pair = {0};
    unsigned char out[8];
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set_read_ahead(pair.client_ctx, read_ahead) == 0);
    CHECK(SSL_CTX_get_read_ahead(pair.client_ctx) == read_ahead);
    join_pair(&pair, 0);
    CHECK(SSL_get_read_ahead(pair.client) == read_ahead);
    CHECK(SSL_get_read_ahead(pair.server) == 0);
    connect_pair(&pair);
    CHECK(SSL_write(pair.server, "one", 3) == 3);
    CHECK(SSL_write(pair.server, "two", 3) == 3);
    CHECK(SSL_read(pair.client, out, sizeof out) == 3 && memcmp(out, "one", 3) == 0);
    CHECK(SSL_pending(pair.client) == 0);
    BIO *in = SSL_get_rbio(pair.client);
    if (read_ahead == 0) {
        CHECK(BIO_pending(in) == THREE_BYTE_RECORD_LEN && SSL_has_pending(pair.client) == 0);
    } else {
        CHECK(BIO_pending(in) == 0 && SSL_has_pending(pair.client) == 1);
    }
    CHECK(SSL_read(pair.client, out, sizeof out) == 3 && memcmp(out, "two", 3) == 0);
    CHECK(BIO_pending(in) == 0 && SSL_has_pending(pair.client) == 0);
    free_pair(&pair);
}

static void test_alpn_and_names(void) {
    static const unsigned char client_list[] = {8,   'h', 't', 't', 'p', '/',
                                                '1', '.', '1', 2,   'h', '2'};
    static const unsigned char server_list[] = {2,   'h', '2', 8,   'h', 't',
                                                't', 'p', '/', '1', '.', '1'};
    test_pair pair = {0};
    const unsigned char *selected = NULL;
    unsigned int selected_len = 0;
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set_alpn_protos(pair.client_ctx, client_list, sizeof client_list) == 0);
    CHECK(SSL_CTX_set_alpn_protos(pair.server_ctx, server_list, sizeof server_list) == 0);
    join_pair(&pair, 0);
    // The server name alone is the name the client verifies.
    CHECK(set_host(pair.client, NULL) == 1);
    CHECK(SSL_set_tlsext_host_name(pair.client, "localhost") == 1);
    connect_pair(&pair);
    // The server selects the first of its own names that the client offers.
    SSL_get0_alpn_selected(pair.client, &selected, &selected_len);
    CHECK(selected_len == 2 && selected != NULL && memcmp(selected, "h2", 2) == 0);
    SSL_get0_alpn_selected(pair.server, &selected, &selected_len);
    CHECK(selected_len == 2 && selected != NULL && memcmp(selected, "h2", 2) == 0);
    CHECK(strcmp(SSL_get_servername(pair.server, TLSEXT_NAMETYPE_host_name), "localhost") == 0);
    CHECK(SSL_get_servername_type(pair.server) == TLSEXT_NAMETYPE_host_name);
    free_pair(&pair);
}

static void test_exporter(void) {
    test_pair pair = {0};
    unsigned char client_key[32];
    unsigned char server_key[32];
    unsigned char other_key[32];
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_export_keying_material(pair.client, client_key, 32, "EXPORTER-test", 13, NULL, 0,
                                     0) == 0);
    connect_pair(&pair);
    CHECK(SSL_export_keying_material(pair.client, client_key, 32, "EXPORTER-test", 13, NULL, 0,
                                     0) == 1);
    CHECK(SSL_export_keying_material(pair.server, server_key, 32, "EXPORTER-test", 13, NULL, 0,
                                     0) == 1);
    CHECK(SSL_export_keying_material(pair.server, other_key, 32, "EXPORTER-other", 14, NULL, 0,
                                     0) == 1);
    CHECK(memcmp(client_key, server_key, 32) == 0);
    CHECK(memcmp(client_key, other_key, 32) != 0);
    CHECK(SSL_export_keying_material(pair.client, client_key, 32, "", 0, NULL, 0, 0) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

static void test_shutdown(void) {
    test_pair pair = {0};
    unsigned char out[8];
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_shutdown(pair.client) == -1); // the handshake has not run
    connect_pair(&pair);
    CHECK(SSL_write(pair.client, "bye", 3) == 3);
    // The client closes first: its close_notify goes out, and the server's has not arrived.
    CHECK(SSL_shutdown(pair.client) == 0);
    CHECK(SSL_get_shutdown(pair.client) == SSL_SENT_SHUTDOWN);
    ERR_clear_error();
    CHECK(SSL_write(pair.client, "x", 1) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_PROTOCOL_IS_SHUTDOWN);
    ERR_clear_error();
    // The server reads the data, then the end, and may still write until it closes.
    CHECK(SSL_read(pair.server, out, sizeof out) == 3);
    int rc = SSL_read(pair.server, out, sizeof out);
    CHECK(rc == 0 && SSL_get_error(pair.server, rc) == SSL_ERROR_ZERO_RETURN);
    CHECK(SSL_get_shutdown(pair.server) == SSL_RECEIVED_SHUTDOWN);
    CHECK(SSL_write(pair.server, "late", 4) == 4);
    CHECK(SSL_shutdown(pair.server) == 1);
    // The client wiped its keys with its close_notify, so it reads nothing more.
    rc = SSL_read(pair.client, out, sizeof out);
    CHECK(rc == -1 && SSL_get_error(pair.client, rc) == SSL_ERROR_SSL);
    CHECK(SSL_shutdown(pair.client) == -1);
    ERR_clear_error();
    free_pair(&pair);
}

static void test_resumption(void) {
    test_pair pair = {0};
    unsigned char out[4];
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT) ==
          SSL_SESS_CACHE_SERVER);
    join_pair(&pair, 0);
    connect_pair(&pair);
    // The server's ticket follows its handshake, so the client reads once for it.
    CHECK(SSL_get1_session(pair.client) == NULL);
    CHECK(SSL_write(pair.server, "t", 1) == 1);
    CHECK(SSL_read(pair.client, out, sizeof out) == 1);
    SSL_SESSION *session = SSL_get1_session(pair.client);
    REQUIRE(session != NULL);
    // A client that sent its close_notify leaves its session resumable,
    // as OpenSSL's does (docs/openssl.md, "Session export").
    (void)SSL_shutdown(pair.client);
    SSL_free(pair.client);
    SSL_free(pair.server);
    join_pair(&pair, 0);
    CHECK(SSL_set_session(pair.client, session) == 1);
    connect_pair(&pair);
    CHECK(SSL_session_reused(pair.client) == 1 && SSL_session_reused(pair.server) == 1);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    CHECK(transfer(pair.client, pair.server, pattern(1000), 1000));
    SSL_SESSION_free(session);
    free_pair(&pair);
}

// A server whose program asked for a shorter session life than chapulin's
// tickets have issues none, so its client holds no session.
static void test_short_timeout_issues_no_ticket(void) {
    test_pair pair = {0};
    unsigned char out[4];
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    (void)SSL_CTX_set_timeout(pair.server_ctx, 3600);
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_write(pair.server, "t", 1) == 1);
    CHECK(SSL_read(pair.client, out, sizeof out) == 1);
    CHECK(SSL_get1_session(pair.client) == NULL);
    free_pair(&pair);
}

// The three ways a program turns tickets off, each of which leaves the
// client with no session.
#define NO_TICKET_CLIENT_OPTION 0 // SSL_OP_NO_TICKET on the client: it keeps none
#define NO_TICKET_SERVER_OPTION 1 // SSL_OP_NO_TICKET on the server: it issues none
#define NO_TICKET_SERVER_COUNT 2  // SSL_CTX_set_num_tickets(ctx, 0) on the server

static void test_no_ticket(int how) {
    test_pair pair = {0};
    unsigned char out[4];
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    if (how == NO_TICKET_CLIENT_OPTION) {
        (void)SSL_CTX_set_options(pair.client_ctx, SSL_OP_NO_TICKET);
    }
    if (how == NO_TICKET_SERVER_OPTION) {
        (void)SSL_CTX_set_options(pair.server_ctx, SSL_OP_NO_TICKET);
    }
    if (how == NO_TICKET_SERVER_COUNT) {
        CHECK(SSL_CTX_set_num_tickets(pair.server_ctx, 0) == 1);
        CHECK(SSL_CTX_get_num_tickets(pair.server_ctx) == 0);
    }
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_write(pair.server, "t", 1) == 1);
    CHECK(SSL_read(pair.client, out, sizeof out) == 1);
    CHECK(SSL_get1_session(pair.client) == NULL);
    free_pair(&pair);
}

// A close while a whole record still waits for the BIO. The record fills
// the SSL's output, so the close_notify is sealed after the record went
// out, and the call reports the close as sent only then.
static void test_shutdown_behind_a_waiting_record(void) {
    test_pair pair = {0};
    static unsigned char in[20000];
    size_t written = 0;
    size_t got = 0;
    int closed = -1;
    int ended = 0;
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 1024);
    connect_pair(&pair);
    int rc = SSL_write_ex(pair.client, pattern(16384), 16384, &written);
    CHECK(rc == 0 && SSL_get_error(pair.client, rc) == SSL_ERROR_WANT_WRITE);
    rc = SSL_shutdown(pair.client);
    CHECK(rc == -1 && SSL_get_error(pair.client, rc) == SSL_ERROR_WANT_WRITE);
    CHECK(SSL_get_shutdown(pair.client) == 0); // no call sealed the close_notify yet
    for (int turn = 0; turn < PAIR_TURNS_MAX * 8 && !ended; turn++) {
        if (closed != 0) {
            closed = SSL_shutdown(pair.client);
        }
        int n = SSL_read(pair.server, in + got, (int)(sizeof in - got));
        got += n > 0 ? (size_t)n : 0;
        ended = n == 0 && SSL_get_error(pair.server, n) == SSL_ERROR_ZERO_RETURN;
    }
    CHECK(closed == 0);
    CHECK(got == 16384 && memcmp(in, pattern(16384), 16384) == 0);
    CHECK(ended); // the server read the client's close_notify behind the record
    ERR_clear_error();
    free_pair(&pair);
}

// A pair whose halves hold 256 bytes: every flight and every record
// meets a BIO that would block, in both directions.
static void test_small_ring(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("rsa_chain.pem", "rsa_key.pem");
    join_pair(&pair, 256);
    int rc = SSL_connect(pair.client);
    CHECK(rc == -1 && would_block(pair.client, rc));
    connect_pair(&pair);
    CHECK(transfer(pair.client, pair.server, pattern(40000), 40000));
    CHECK(transfer(pair.server, pair.client, pattern(3), 3));
    free_pair(&pair);
}

static void test_partial_write(void) {
    test_pair pair = {0};
    unsigned char out[4096];
    size_t written = 0;
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    // Without the mode a write returns once every byte is out. The pair
    // holds 17 KiB, so 40000 bytes block, and a call with fewer bytes is
    // not the same write.
    int rc = SSL_write_ex(pair.client, pattern(40000), 40000, &written);
    CHECK(rc == 0 && SSL_get_error(pair.client, rc) == SSL_ERROR_WANT_WRITE);
    rc = SSL_write_ex(pair.client, pattern(10), 10, &written);
    CHECK(rc == 0 && SSL_get_error(pair.client, rc) == SSL_ERROR_SSL);
    ERR_clear_error();
    free_pair(&pair);
    // With the mode a write returns the bytes whose records went out.
    start_pair(&pair, "chain.pem", "key.pem");
    (void)SSL_set_mode(pair.client, SSL_MODE_ENABLE_PARTIAL_WRITE);
    connect_pair(&pair);
    CHECK(SSL_write_ex(pair.client, pattern(40000), 40000, &written) == 1);
    CHECK(written == 16384);
    CHECK(SSL_read(pair.server, out, sizeof out) == (int)sizeof out);
    CHECK(memcmp(out, pattern(sizeof out), sizeof out) == 0);
    free_pair(&pair);
}

static void run_connect_tests(void) {
    test_connect("chain.pem", "key.pem");
    test_connect("rsa_chain.pem", "rsa_key.pem");
    test_peek_and_pending();
    test_one_record_at_a_time(0);
    test_one_record_at_a_time(1);
    test_one_record_at_a_time(2);
    test_alpn_and_names();
    test_exporter();
    test_shutdown();
    test_shutdown_behind_a_waiting_record();
    test_resumption();
    test_short_timeout_issues_no_ticket();
    test_no_ticket(NO_TICKET_CLIENT_OPTION);
    test_no_ticket(NO_TICKET_SERVER_OPTION);
    test_no_ticket(NO_TICKET_SERVER_COUNT);
    test_small_ring();
    test_partial_write();
}

#endif
