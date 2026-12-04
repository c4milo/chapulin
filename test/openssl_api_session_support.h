// The helpers of the session tests (docs/openssl.md, "Session export"):
// a recorder of the new-session callback, pairs whose server context
// issues every ticket, an exported session, and a connection that offers
// one. Included by test/openssl_api_session_tests.h and
// test/openssl_api_session_import_tests.h.
#ifndef OPENSSL_API_SESSION_SUPPORT_H
#define OPENSSL_API_SESSION_SUPPORT_H

#include <string.h>

#include <openssl/ssl.h>

#include "openssl_api_connect_tests.h"
#include "openssl_api_test.h"

// The bytes of an exported session, at most: a ticket and the test
// identity's chain of two certificates.
#define SESSION_BYTES_LEN_MAX 4096
// The first bytes of the format: its version, and the length of the
// bytes that follow (openssl/ssl_session_bytes.c).
#define SESSION_HEAD_LEN 6
// The longest identity chapulin keeps (ticket.h's CH_TICKET_ID_MAX).
#define SESSION_IDENTITY_LEN_MAX 320
// The most sessions the callback below keeps.
#define KEPT_SESSIONS_MAX 8

// What the new-session callback heard: how many calls, from which side,
// the sessions it kept, and whether it keeps the next one.
static struct {
    int calls;
    int server_calls;
    int keep;
    SSL *server;
    SSL *last_ssl;
    SSL_SESSION *last;
    SSL_SESSION *kept[KEPT_SESSIONS_MAX];
    int kept_count;
} session_heard;

static int hear_session(SSL *ssl, SSL_SESSION *session) {
    session_heard.calls++;
    session_heard.server_calls += ssl == session_heard.server;
    session_heard.last_ssl = ssl;
    session_heard.last = session;
    if (!session_heard.keep || session_heard.kept_count == KEPT_SESSIONS_MAX) {
        return 0;
    }
    session_heard.kept[session_heard.kept_count++] = session;
    return 1;
}

static void forget_sessions(void) {
    for (int i = 0; i < session_heard.kept_count; i++) {
        SSL_SESSION_free(session_heard.kept[i]);
    }
    memset(&session_heard, 0, sizeof session_heard);
}

// The server context of every pair here, since a ticket resumes on a
// connection of the context that issued it alone. It carries the
// callback, which a server never calls.
static SSL_CTX *session_server_ctx;

// Gives pair a client context of the cache mode given, and a reference
// to session_server_ctx.
static void session_contexts(test_pair *pair, long mode) {
    pair->client_ctx = new_client_ctx("root.pem");
    (void)SSL_CTX_set_session_cache_mode(pair->client_ctx, mode);
    CHECK(SSL_CTX_up_ref(session_server_ctx) == 1);
    pair->server_ctx = session_server_ctx;
}

// Frees a pair whose client sent its close_notify first, so its session
// stays resumable.
static void close_pair(test_pair *pair) {
    (void)SSL_shutdown(pair->client);
    free_pair(pair);
}

// Joins a pair whose client keeps tickets and carries the callback, and
// connects it.
static void start_session_pair(test_pair *pair) {
    session_contexts(pair, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(pair->client_ctx, hear_session);
    join_pair(pair, 0);
    session_heard.server = pair->server;
    connect_pair(pair);
}

// The server writes a byte, and the client reads it behind the tickets.
static void read_tickets(test_pair *pair) {
    unsigned char out[4];
    CHECK(SSL_write(pair->server, "t", 1) == 1);
    CHECK(SSL_read(pair->client, out, sizeof out) == 1);
}

// A session of a connection, which the caller frees, and its bytes.
static SSL_SESSION *exported_session(unsigned char bytes[SESSION_BYTES_LEN_MAX], int *len) {
    test_pair pair = {0};
    forget_sessions();
    start_session_pair(&pair);
    read_tickets(&pair);
    SSL_SESSION *session = SSL_get1_session(pair.client);
    REQUIRE(session != NULL);
    close_pair(&pair);
    *len = i2d_SSL_SESSION(session, NULL);
    REQUIRE(*len > SESSION_HEAD_LEN && *len <= SESSION_BYTES_LEN_MAX);
    unsigned char *at = bytes;
    CHECK(i2d_SSL_SESSION(session, &at) == *len && at == bytes + *len);
    return session;
}

// The leaf's DER of a session's connection.
static int same_leaf(const SSL *a, const SSL *b) {
    unsigned char *first = NULL;
    unsigned char *second = NULL;
    int first_len = i2d_X509(SSL_get0_peer_certificate(a), &first);
    int second_len = i2d_X509(SSL_get0_peer_certificate(b), &second);
    int same =
        first_len > 0 && first_len == second_len && memcmp(first, second, (size_t)first_len) == 0;
    OPENSSL_free(first);
    OPENSSL_free(second);
    return same;
}

// Connects a new pair, whose client of the cache mode given offers
// session. Returns 1 when the handshake completed, with *reused
// SSL_session_reused's answer.
static int resume_in_mode(SSL_SESSION *session, long mode, int *reused, test_pair *pair) {
    int client_result = 0;
    int server_result = 0;
    session_contexts(pair, mode);
    join_pair(pair, 0);
    CHECK(SSL_set_session(pair->client, session) == 1);
    CHECK(SSL_get_session(pair->client) == session);
    int connected = handshake_pair(pair, &client_result, &server_result);
    *reused = connected && SSL_session_reused(pair->client) && SSL_session_reused(pair->server);
    return connected;
}

static int resume_with(SSL_SESSION *session, int *reused, test_pair *pair) {
    return resume_in_mode(session, SSL_SESS_CACHE_CLIENT, reused, pair);
}

#endif
