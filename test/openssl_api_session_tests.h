// Tests of session export (docs/openssl.md, "Session export"): the
// new-session callback, SSL_get_session, a session written as bytes that
// resumes, OpenSSL's rules for when a session resumes, and the timeout.
// curl keeps its sessions this way. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_SESSION_TESTS_H
#define OPENSSL_API_SESSION_TESTS_H

#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "openssl_api_session_import_tests.h"
#include "openssl_api_session_support.h"
#include "openssl_api_test.h"

// The callback hears each ticket inside the client's read, with the
// session SSL_get_session then gives. One that returns 0 gives its
// reference back, and one that returns 1 keeps the session.
static void test_new_session_callback(int keep) {
    test_pair pair = {0};
    forget_sessions();
    session_heard.keep = keep;
    start_session_pair(&pair);
    CHECK(session_heard.calls == 0 && SSL_get_session(pair.client) == NULL);
    read_tickets(&pair);
    CHECK(session_heard.calls >= 1 && session_heard.server_calls == 0 &&
          session_heard.last_ssl == pair.client);
    CHECK(SSL_get_session(pair.client) == session_heard.last);
    CHECK(session_heard.kept_count == (keep ? session_heard.calls : 0));
    SSL_SESSION *own = SSL_get1_session(pair.client);
    CHECK(own == session_heard.last);
    SSL_SESSION_free(own);
    free_pair(&pair);
    // A kept session outlives its connection.
    CHECK(!keep || SSL_SESSION_get_timeout(session_heard.kept[0]) > 0);
    forget_sessions();
}

// A client that keeps no tickets calls no callback, and holds no
// session but the one SSL_set_session gave.
static void test_new_session_callback_not_called(void) {
    test_pair pair = {0};
    forget_sessions();
    pair.client_ctx = new_client_ctx("root.pem");
    CHECK(SSL_CTX_up_ref(session_server_ctx) == 1);
    pair.server_ctx = session_server_ctx;
    SSL_CTX_sess_set_new_cb(pair.client_ctx, hear_session);
    join_pair(&pair, 0);
    connect_pair(&pair);
    read_tickets(&pair);
    CHECK(session_heard.calls == 0 && SSL_get_session(pair.client) == NULL);
    free_pair(&pair);
}

// A session written as bytes reads back, in a room the call allocates
// too, and resumes a connection, which reports the first one's
// certificate.
static void test_session_export(void) {
    unsigned char bytes[SESSION_BYTES_LEN_MAX];
    int len = 0;
    SSL_SESSION *session = exported_session(bytes, &len);
    unsigned char *allocated = NULL;
    CHECK(i2d_SSL_SESSION(session, &allocated) == len && allocated != NULL &&
          memcmp(allocated, bytes, (size_t)len) == 0);
    OPENSSL_free(allocated);
    CHECK(i2d_SSL_SESSION(NULL, NULL) == 0);
    // A new context's timeout (openssl/ssl_ctx.h).
    CHECK(SSL_SESSION_get_timeout(session) == 604800);
    const unsigned char *at = bytes;
    SSL_SESSION *imported = d2i_SSL_SESSION(NULL, &at, len);
    REQUIRE(imported != NULL);
    CHECK(at == bytes + len);
    unsigned char again[SESSION_BYTES_LEN_MAX];
    unsigned char *again_at = again;
    CHECK(i2d_SSL_SESSION(imported, &again_at) == len && memcmp(again, bytes, (size_t)len) == 0);
    test_pair first = {0};
    test_pair second = {0};
    int reused = 0;
    CHECK(resume_with(session, &reused, &first) && reused);
    CHECK(resume_with(imported, &reused, &second) && reused);
    CHECK(SSL_get_session(first.client) == session && SSL_get_session(second.client) == imported);
    CHECK(same_leaf(first.client, second.client));
    free_pair(&first);
    free_pair(&second);
    SSL_SESSION_free(imported);
    SSL_SESSION_free(session);
}

// A session resumes once where the client keeps sessions, as OpenSSL's
// client uses a TLS 1.3 ticket once there. With the cache off it resumes
// again. Each connection sends its close_notify, so no other rule ends
// the session.
static void test_session_single_use(void) {
    static const long modes[] = {SSL_SESS_CACHE_CLIENT, SSL_SESS_CACHE_OFF};
    for (size_t i = 0; i < sizeof modes / sizeof modes[0]; i++) {
        unsigned char bytes[SESSION_BYTES_LEN_MAX];
        int len = 0;
        SSL_SESSION *session = exported_session(bytes, &len);
        CHECK(SSL_SESSION_is_resumable(session) == 1);
        for (int use = 0; use < 2; use++) {
            test_pair pair = {0};
            int reused = 0;
            CHECK(resume_in_mode(session, modes[i], &reused, &pair));
            CHECK(reused == (use == 0 || modes[i] == SSL_SESS_CACHE_OFF));
            // Seastar asks this of a session before it exports one.
            CHECK(SSL_SESSION_is_resumable(session) == (modes[i] == SSL_SESS_CACHE_OFF));
            close_pair(&pair);
        }
        // The export writes no mark of a spent session, as OpenSSL's
        // writes none, so its bytes resume again.
        const unsigned char *at = bytes;
        SSL_SESSION *imported = d2i_SSL_SESSION(NULL, &at, len);
        CHECK(SSL_SESSION_is_resumable(imported) == 1);
        test_pair pair = {0};
        int reused = 0;
        CHECK(imported != NULL && resume_with(imported, &reused, &pair) && reused);
        close_pair(&pair);
        SSL_SESSION_free(imported);
        SSL_SESSION_free(session);
    }
}

// A record that no key opens: a header of application data and 32 bytes.
static const unsigned char bad_record[] = {0x17, 0x03, 0x03, 0x00, 0x20, [36] = 0};

// A connection freed after its handshake with no close_notify sent, and
// one that failed, leave their session not resumable, as OpenSSL's do.
// failure 1 is a record that does not open, and 2 an input that ends
// with no close_notify.
static void test_session_not_resumable(void) {
    for (int failure = 0; failure < 3; failure++) {
        test_pair pair = {0};
        forget_sessions();
        start_session_pair(&pair);
        read_tickets(&pair);
        SSL_SESSION *session = SSL_get1_session(pair.client);
        REQUIRE(session != NULL);
        CHECK(SSL_SESSION_is_resumable(session) == 1);
        if (failure != 0) {
            unsigned char out[4];
            CHECK(failure == 2 ? BIO_shutdown_wr(SSL_get_wbio(pair.server)) == 1
                               : BIO_write(SSL_get_wbio(pair.server), bad_record,
                                           sizeof bad_record) == (int)sizeof bad_record);
            CHECK(SSL_read(pair.client, out, sizeof out) <= 0);
            CHECK(SSL_get_error(pair.client, -1) == SSL_ERROR_SSL);
            ERR_clear_error();
        }
        free_pair(&pair);
        CHECK(SSL_SESSION_is_resumable(session) == 0);
        test_pair again = {0};
        int reused = 1;
        CHECK(resume_with(session, &reused, &again) && !reused);
        close_pair(&again);
        SSL_SESSION_free(session);
    }
    CHECK(SSL_SESSION_is_resumable(NULL) == 0);
}

// A session's timeout is its client context's when the ticket arrived,
// or OpenSSL's default of 7200 seconds for a timeout of 0. The export
// keeps it.
static void test_session_timeout(void) {
    static const long set[] = {300, 0, 1209600};
    static const long want[] = {300, 7200, 1209600};
    for (size_t i = 0; i < sizeof set / sizeof set[0]; i++) {
        test_pair pair = {0};
        session_contexts(&pair, SSL_SESS_CACHE_CLIENT);
        (void)SSL_CTX_set_timeout(pair.client_ctx, set[i]);
        join_pair(&pair, 0);
        connect_pair(&pair);
        read_tickets(&pair);
        const SSL_SESSION *session = SSL_get_session(pair.client);
        REQUIRE(session != NULL);
        CHECK(SSL_SESSION_get_timeout(session) == want[i]);
        unsigned char *bytes = NULL;
        int len = i2d_SSL_SESSION(session, &bytes);
        const unsigned char *at = bytes;
        SSL_SESSION *imported = len > 0 ? d2i_SSL_SESSION(NULL, &at, len) : NULL;
        CHECK(imported != NULL && SSL_SESSION_get_timeout(imported) == want[i]);
        SSL_SESSION_free(imported);
        OPENSSL_free(bytes);
        free_pair(&pair);
    }
}

static void run_session_tests(void) {
    session_server_ctx = new_server_ctx("chain.pem", "key.pem");
    SSL_CTX_sess_set_new_cb(session_server_ctx, hear_session);
    test_new_session_callback(0);
    test_new_session_callback(1);
    test_new_session_callback_not_called();
    test_session_export();
    run_session_import_tests();
    test_session_single_use();
    test_session_not_resumable();
    test_session_timeout();
    SSL_CTX_free(session_server_ctx);
}

#endif
