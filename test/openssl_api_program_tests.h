// The calls PostgreSQL's server and libpq make beside the handshake
// (docs/openssl.md, "The programs it is built toward"): the context's
// store, the info callback and the state text, a program's pointer, the
// password callback, a connection's own key, and text printed to a
// memory BIO. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_PROGRAM_TESTS_H
#define OPENSSL_API_PROGRAM_TESTS_H

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/x509_vfy.h>

#include "openssl_api_test.h"

// A client's store takes roots as the context does, and the client then
// verifies its server.
static void test_store_loads_roots(void) {
    test_pair pair = {0};
    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(pair.client_ctx != NULL);
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_PEER, NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(pair.client_ctx);
    REQUIRE(store != NULL);
    CHECK(SSL_CTX_get_cert_store(pair.client_ctx) == store);
    CHECK(X509_STORE_load_locations(store, NULL, NULL) == 0);
    ERR_clear_error();
    CHECK(X509_STORE_load_locations(store, fixture("root.pem"), NULL) == 1);
    CHECK(X509_STORE_set_flags(store, 0) == 1);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    free_pair(&pair);
}

// A certificate revocation list does not load, as PostgreSQL's server
// loads one.
static void test_store_takes_no_revocation_list(void) {
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    CHECK(X509_STORE_load_locations(store, fixture("revocation_list.pem"), NULL) == 0);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    SSL_CTX_free(ctx);
}

// The flags that ask for a revocation check are refused. The context
// remembers it, so a program that reads no result gets no connection:
// each side fails before it sends a byte.
static void test_store_flags_refused(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(pair.server_ctx);
    CHECK(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    join_pair(&pair, 0);
    CHECK(!handshake_pair(&pair, &client_result, &server_result));
    CHECK(server_result == -1 && SSL_get_error(pair.server, server_result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_INVALID_CONFIG);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(pair.client)) == 0);
    ERR_clear_error();
    free_pair(&pair);

    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(X509_STORE_set_flags(SSL_CTX_get_cert_store(pair.client_ctx), X509_V_FLAG_CRL_CHECK) ==
          0);
    ERR_clear_error();
    join_pair(&pair, 0);
    CHECK(SSL_connect(pair.client) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_INVALID_CONFIG);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(pair.server)) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// What the info callback heard, in order.
#define INFO_EVENTS_MAX 16
typedef struct {
    const SSL *ssl;
    int type;
    int val;
    const char *state;
} info_event;
static info_event info_events[INFO_EVENTS_MAX];
static size_t info_event_count;

static void info_callback(const SSL *ssl, int type, int val) {
    if (info_event_count < INFO_EVENTS_MAX) {
        info_events[info_event_count] = (info_event){ssl, type, val, SSL_state_string_long(ssl)};
        info_event_count++;
    }
}

// The index of the first event of ssl with type at or after from, or
// INFO_EVENTS_MAX where the callback heard none.
static size_t info_find(const SSL *ssl, int type, size_t from) {
    for (size_t i = from; i < info_event_count; i++) {
        if (info_events[i].ssl == ssl && info_events[i].type == type) {
            return i;
        }
    }
    return INFO_EVENTS_MAX;
}

// How many events the callback heard of ssl.
static size_t info_count(const SSL *ssl) {
    size_t count = 0;
    for (size_t i = 0; i < info_event_count; i++) {
        count += info_events[i].ssl == ssl;
    }
    return count;
}

static void info_pair(test_pair *pair, const char *root) {
    pair->client_ctx = new_client_ctx(root);
    pair->server_ctx = new_server_ctx("chain.pem", "key.pem");
    SSL_CTX_set_info_callback(pair->client_ctx, info_callback);
    SSL_CTX_set_info_callback(pair->server_ctx, info_callback);
    join_pair(pair, 0);
    info_event_count = 0;
}

// Each side hears the start and the end of its handshake, with the
// state's text at each, and then each close_notify as a warning.
static void test_info_callback(void) {
    test_pair pair = {0};
    unsigned char out[4];
    info_pair(&pair, "root.pem");
    CHECK(strcmp(SSL_state_string_long(pair.client), "before SSL initialization") == 0);
    connect_pair(&pair);
    size_t started = info_find(pair.client, SSL_CB_HANDSHAKE_START, 0);
    size_t done = info_find(pair.client, SSL_CB_HANDSHAKE_DONE, 0);
    REQUIRE(started == 0 && done != INFO_EVENTS_MAX && started < done);
    CHECK(info_events[started].val == 1 && info_events[done].val == 1);
    CHECK(strcmp(info_events[started].state, "before SSL initialization") == 0);
    CHECK(strcmp(info_events[done].state, "SSL negotiation finished successfully") == 0);
    CHECK(info_count(pair.client) == 2 && info_count(pair.server) == 2);
    CHECK(info_find(pair.server, SSL_CB_HANDSHAKE_START, 0) <
          info_find(pair.server, SSL_CB_HANDSHAKE_DONE, 0));

    CHECK(SSL_shutdown(pair.client) == 0);
    size_t sent = info_find(pair.client, SSL_CB_WRITE_ALERT, 0);
    REQUIRE(sent != INFO_EVENTS_MAX);
    CHECK(info_events[sent].val == 0x0100);
    CHECK(SSL_read(pair.server, out, sizeof out) == 0);
    size_t read = info_find(pair.server, SSL_CB_READ_ALERT, 0);
    REQUIRE(read != INFO_EVENTS_MAX);
    CHECK(info_events[read].val == 0x0100);
    CHECK(info_count(pair.client) == 3 && info_count(pair.server) == 3);
    ERR_clear_error();
    free_pair(&pair);
}

// A client that refuses its server's chain chose unknown_ca, alert 48,
// and the server read it: each side hears a fatal alert, and no end of a
// handshake. A connection in its handshake has no text of its own.
static void test_info_callback_alerts(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    info_pair(&pair, "other_root.pem");
    CHECK(SSL_connect(pair.client) == -1);
    CHECK(strcmp(SSL_state_string_long(pair.client), "unknown state") == 0);
    CHECK(!handshake_pair(&pair, &client_result, &server_result));
    for (int turn = 0; turn < PAIR_TURNS_MAX && would_block(pair.server, server_result); turn++) {
        server_result = SSL_accept(pair.server);
    }
    size_t sent = info_find(pair.client, SSL_CB_WRITE_ALERT, 0);
    size_t read = info_find(pair.server, SSL_CB_READ_ALERT, 0);
    REQUIRE(sent != INFO_EVENTS_MAX && read != INFO_EVENTS_MAX);
    CHECK(info_events[sent].val == ((2 << 8) | 48) && info_events[read].val == ((2 << 8) | 48));
    CHECK(info_find(pair.client, SSL_CB_HANDSHAKE_DONE, 0) == INFO_EVENTS_MAX);
    CHECK(info_find(pair.server, SSL_CB_HANDSHAKE_DONE, 0) == INFO_EVENTS_MAX);
    CHECK(strcmp(SSL_state_string_long(pair.client), "error") == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// The SSL keeps a program's pointer at idx 0 with no registration
// (openssl_api_ex_data_tests.h holds the rest). It has no compression to
// report.
static void test_app_data(void) {
    int mine = 0;
    SSL_CTX *ctx = new_client_ctx("root.pem");
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_get_app_data(ssl) == NULL);
    CHECK(SSL_set_app_data(ssl, &mine) == 1);
    CHECK(SSL_get_app_data(ssl) == &mine && SSL_get_ex_data(ssl, 0) == &mine);
    CHECK(SSL_set_ex_data(ssl, 32, &mine) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    ERR_clear_error();
    CHECK(SSL_get_ex_data(ssl, 32) == NULL && SSL_get_ex_data(ssl, -1) == NULL);
    CHECK(SSL_get_current_compression(ssl) == NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static int password_calls;

static int password_callback(char *buf, int size, int rwflag, void *userdata) {
    (void)rwflag;
    (void)userdata;
    if (size > 0) {
        buf[0] = '\0';
    }
    password_calls++;
    return 0;
}

// The context keeps the password callback and calls it for no key: a key
// under a password does not load, and a plain key loads as before.
static void test_password_callback(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    password_calls = 0;
    SSL_CTX_set_default_passwd_cb(ctx, password_callback);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, &password_calls);
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("chain.pem")) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture("password_key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    CHECK(SSL_CTX_check_private_key(ctx) == 0);
    ERR_clear_error();
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture("key.pem"), SSL_FILETYPE_PEM) == 1);
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    CHECK(password_calls == 0);
    SSL_CTX_free(ctx);
}

// One connection takes no key of its own, and answers for its context's.
static void test_connection_key(void) {
    SSL_CTX *with = new_server_ctx("chain.pem", "key.pem");
    SSL_CTX *without = SSL_CTX_new(TLS_server_method());
    REQUIRE(without != NULL);
    SSL *ssl = SSL_new(with);
    SSL *bare = SSL_new(without);
    REQUIRE(ssl != NULL && bare != NULL);
    CHECK(SSL_check_private_key(ssl) == 1);
    CHECK(SSL_check_private_key(bare) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_NO_CERTIFICATE_ASSIGNED);
    ERR_clear_error();
    CHECK(SSL_use_PrivateKey_file(bare, fixture("key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(SSL_check_private_key(bare) == 0);
    ERR_clear_error();
    SSL_free(ssl);
    SSL_free(bare);
    SSL_CTX_free(with);
    SSL_CTX_free(without);
}

// The length of a text that BIO_printf cannot format on its own frame.
#define LONG_TEXT_LEN 300

// BIO_printf writes what printf formats, of any length, and
// BIO_get_mem_ptr names the bytes a memory BIO holds at the call.
static void test_bio_printf(void) {
    char long_text[LONG_TEXT_LEN + 1];
    char two[2];
    BUF_MEM *held = NULL;
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    CHECK(BIO_get_mem_ptr(bio, &held) == 1);
    REQUIRE(held != NULL);
    CHECK(held->length == 0);
    CHECK(BIO_printf(bio, "/%s=", "CN") == 4);
    CHECK(BIO_printf(bio, "%d", 42) == 2);
    CHECK(BIO_get_mem_ptr(bio, &held) == 1);
    CHECK(held->length == 6 && held->max == 6 && memcmp(held->data, "/CN=42", 6) == 0);
    // A read takes bytes from the front, and the BUF_MEM names what is left.
    CHECK(BIO_read(bio, two, sizeof two) == 2);
    CHECK(BIO_get_mem_ptr(bio, &held) == 1);
    CHECK(held->length == 4 && memcmp(held->data, "N=42", 4) == 0);
    memset(long_text, 'x', LONG_TEXT_LEN);
    long_text[LONG_TEXT_LEN] = '\0';
    CHECK(BIO_printf(bio, "%s", long_text) == LONG_TEXT_LEN);
    CHECK(BIO_get_mem_ptr(bio, &held) == 1);
    CHECK(held->length == 4 + LONG_TEXT_LEN && held->data[4 + LONG_TEXT_LEN - 1] == 'x' &&
          memcmp(held->data + 4, long_text, LONG_TEXT_LEN) == 0);
    CHECK(BIO_get_mem_ptr(bio, NULL) == 0);
    // An allocation fails: the long text asks for one, and the BIO for room.
    allocations_before_failure = 0;
    CHECK(BIO_printf(bio, "%s", long_text) == -1);
    allocations_before_failure = -1;
    ERR_clear_error();
    BIO_free(bio);

    // A BIO over the program's bytes names them, and takes no write.
    BIO *fixed = BIO_new_mem_buf("abc", 3);
    REQUIRE(fixed != NULL);
    CHECK(BIO_printf(fixed, "%d", 1) == -1);
    ERR_clear_error();
    CHECK(BIO_get_mem_ptr(fixed, &held) == 1);
    CHECK(held->length == 3 && memcmp(held->data, "abc", 3) == 0);
    BIO_free(fixed);
}

static void run_program_tests(void) {
    test_store_loads_roots();
    test_store_takes_no_revocation_list();
    test_store_flags_refused();
    test_info_callback();
    test_info_callback_alerts();
    test_app_data();
    test_password_callback();
    test_connection_key();
    test_bio_printf();
}

#endif
