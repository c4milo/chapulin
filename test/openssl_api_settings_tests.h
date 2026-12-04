// The settings curl makes of each context, and what the layer answers for
// what chapulin does not do (docs/openssl.md, "Where the layer differs
// from OpenSSL"): the read-ahead value, the read buffer's length, the consent
// to post-handshake authentication, the message and key log callbacks,
// the signature lists, early data, the text of an alert, and the marks
// of the error queue. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_SETTINGS_TESTS_H
#define OPENSSL_API_SETTINGS_TESTS_H

#include "openssl_api_test.h"

// How many times the layer called each callback below.
static int message_calls;
static int key_log_calls;

static void count_message(int write_p, int version, int content_type, const void *buf, size_t len,
                          SSL *ssl, void *arg) {
    (void)write_p;
    (void)version;
    (void)content_type;
    (void)buf;
    (void)len;
    (void)ssl;
    (void)arg;
    message_calls++;
}

static void count_key_log(const SSL *ssl, const char *line) {
    (void)ssl;
    (void)line;
    key_log_calls++;
}

// read_ahead reads back with the value it replaced, and the other
// settings take their values. A connection of the context then runs.
static void test_settings_taken(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_get_read_ahead(pair.client_ctx) == 0);
    CHECK(SSL_CTX_set_read_ahead(pair.client_ctx, 1) == 0);
    CHECK(SSL_CTX_set_read_ahead(pair.client_ctx, 1) == 1);
    CHECK(SSL_CTX_get_read_ahead(pair.client_ctx) == 1);
    SSL_CTX_set_default_read_buffer_len(pair.client_ctx, (size_t)0x401e * 4);
    SSL_CTX_set_post_handshake_auth(pair.client_ctx, 1);
    SSL_CTX_set_msg_callback(pair.client_ctx, count_message);
    CHECK(SSL_CTX_set_msg_callback_arg(pair.client_ctx, &pair) == 1);
    SSL_CTX_set_msg_callback(pair.server_ctx, count_message);
    SSL_CTX_set_keylog_callback(pair.client_ctx, count_key_log);
    SSL_CTX_set_keylog_callback(pair.server_ctx, count_key_log);
    CHECK(SSL_CTX_get_keylog_callback(pair.client_ctx) == count_key_log);
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(transfer(pair.client, pair.server, (const unsigned char *)"settings", 8));
    // The layer has no record and no secret to give either callback.
    CHECK(message_calls == 0 && key_log_calls == 0);
    free_pair(&pair);
}

// A signature list is refused on a context and on a connection, which
// then connects with chapulin's schemes.
static void test_sigalgs_refused(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    ERR_clear_error();
    CHECK(SSL_CTX_set1_sigalgs_list(pair.client_ctx, "ECDSA+SHA256:RSA-PSS+SHA256") == 0);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    CHECK(SSL_CTX_set1_sigalgs_list(pair.server_ctx, "ecdsa_secp256r1_sha256") == 0);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    join_pair(&pair, 0);
    CHECK(SSL_set1_sigalgs_list(pair.client, "ECDSA+SHA256") == 0);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    CHECK(ERR_peek_error() == 0);
    connect_pair(&pair);
    free_pair(&pair);
}

// A ticket allows no early data, a write of early data sends nothing,
// and a connection reports none sent.
static void test_early_data(void) {
    test_pair pair = {0};
    unsigned char out[4];
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_write(pair.server, "t", 1) == 1);
    CHECK(SSL_read(pair.client, out, sizeof out) == 1);
    SSL_SESSION *session = SSL_get1_session(pair.client);
    REQUIRE(session != NULL);
    CHECK(SSL_SESSION_get_max_early_data(session) == 0);
    CHECK(SSL_get_early_data_status(pair.client) == SSL_EARLY_DATA_NOT_SENT);
    // A client that sent its close_notify leaves its session resumable,
    // as OpenSSL's does (docs/openssl.md, "Session export").
    (void)SSL_shutdown(pair.client);
    SSL_free(pair.client);
    SSL_free(pair.server);
    join_pair(&pair, 0);
    CHECK(SSL_set_session(pair.client, session) == 1);
    size_t written = 7;
    ERR_clear_error();
    CHECK(SSL_write_early_data(pair.client, "early", 5, &written) == 0);
    CHECK(written == 0);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    CHECK(BIO_ctrl_pending(SSL_get_wbio(pair.client)) == 0);
    connect_pair(&pair);
    CHECK(SSL_session_reused(pair.client) == 1);
    CHECK(SSL_get_early_data_status(pair.client) == SSL_EARLY_DATA_NOT_SENT);
    SSL_SESSION_free(session);
    free_pair(&pair);
}

// OpenSSL's texts, with the level in the second byte and the
// description in the first.
static void test_alert_text(void) {
    CHECK(strcmp(SSL_alert_type_string_long(0x0100), "warning") == 0);
    CHECK(strcmp(SSL_alert_type_string_long(0x0230), "fatal") == 0);
    CHECK(strcmp(SSL_alert_type_string_long(0x0330), "unknown") == 0);
    CHECK(strcmp(SSL_alert_desc_string_long(0), "close notify") == 0);
    CHECK(strcmp(SSL_alert_desc_string_long(0x0230), "unknown CA") == 0);
    CHECK(strcmp(SSL_alert_desc_string_long(40), "handshake failure") == 0);
    CHECK(strcmp(SSL_alert_desc_string_long(120), "no application protocol") == 0);
    // Two of TLS 1.3's descriptions that OpenSSL has no text for.
    CHECK(strcmp(SSL_alert_desc_string_long(109), "unknown") == 0);
    CHECK(strcmp(SSL_alert_desc_string_long(116), "unknown") == 0);
}

// Queues one code of reason, through a call that fails with it.
static void queue_code(int reason) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    if (reason == ERR_R_UNSUPPORTED) {
        CHECK(SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA256") == 0);
    } else {
        CHECK(SSL_CTX_set1_groups_list(ctx, "X448") == 0);
    }
    SSL_CTX_free(ctx);
}

// ERR_pop_to_mark removes what came after the mark, and the mark.
static void test_error_marks(void) {
    ERR_clear_error();
    CHECK(ERR_set_mark() == 0);
    queue_code(ERR_R_PASSED_INVALID_ARGUMENT);
    CHECK(ERR_set_mark() == 1);
    queue_code(ERR_R_UNSUPPORTED);
    queue_code(ERR_R_UNSUPPORTED);
    CHECK(ERR_pop_to_mark() == 1);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    // The mark is gone, so a second pop empties the queue.
    CHECK(ERR_pop_to_mark() == 0);
    CHECK(ERR_peek_error() == 0);
    // Two marks on one code, each popped in turn.
    queue_code(ERR_R_UNSUPPORTED);
    CHECK(ERR_set_mark() == 1 && ERR_set_mark() == 1);
    CHECK(ERR_pop_to_mark() == 1 && ERR_pop_to_mark() == 1);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED && ERR_peek_error() == 0);
    // A queue that drops its marked code drops the mark with it.
    queue_code(ERR_R_UNSUPPORTED);
    CHECK(ERR_set_mark() == 1);
    for (int i = 0; i < 16; i++) {
        queue_code(ERR_R_PASSED_INVALID_ARGUMENT);
    }
    CHECK(ERR_pop_to_mark() == 0);
    CHECK(ERR_peek_error() == 0);
}

static void run_settings_tests(void) {
    test_settings_taken();
    test_sigalgs_refused();
    test_early_data();
    test_alert_text();
    test_error_marks();
}

#endif
