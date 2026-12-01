// Tests of a server's ALPN callback and of SSL_select_next_proto in the
// OpenSSL API: the callback chooses from the client's list, chapulin
// holds the choice to that list, and each answer of the callback reads as
// OpenSSL's guide states it (docs/openssl.md, "Where the layer differs").
#ifndef OPENSSL_API_ALPN_TESTS_H
#define OPENSSL_API_ALPN_TESTS_H

#include "openssl_api_test.h"

// The client's offer in these tests, and a server's own list, which
// prefers the client's second name.
static const unsigned char alpn_offer[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
static const unsigned char alpn_http_first[] = {8,   'h', 't', 't', 'p', '/',
                                                '1', '.', '1', 2,   'h', '2'};

// What the callback of these tests answers, and what it was given.
static struct {
    int calls;
    int answer;                // the SSL_TLSEXT_ERR_ value it returns
    const unsigned char *name; // what it selects, or NULL to select by SSL_select_next_proto
    unsigned char name_len;
    int first_of_in; // 1 to select the client's first name, where the client's list holds it
    unsigned char in[32];
    unsigned int in_len;
    void *arg;
} alpn_cb;

static int alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg) {
    unsigned char *selected = NULL;
    (void)ssl;
    alpn_cb.calls++;
    alpn_cb.arg = arg;
    alpn_cb.in_len = inlen;
    if (inlen <= sizeof alpn_cb.in) {
        memcpy(alpn_cb.in, in, inlen);
    }
    if (alpn_cb.first_of_in) {
        *out = in + 1;
        *outlen = in[0];
    } else if (alpn_cb.name != NULL) {
        *out = alpn_cb.name;
        *outlen = alpn_cb.name_len;
    } else if (SSL_select_next_proto(&selected, outlen, alpn_http_first, sizeof alpn_http_first, in,
                                     inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
    }
    return alpn_cb.answer;
}

// The two contexts of a pair whose server holds the callback, and whose
// client offers alpn_offer or nothing.
static void alpn_contexts(test_pair *pair, int answer, int client_offers) {
    memset(&alpn_cb, 0, sizeof alpn_cb);
    alpn_cb.answer = answer;
    pair->client_ctx = new_client_ctx("root.pem");
    pair->server_ctx = new_server_ctx("chain.pem", "key.pem");
    if (client_offers) {
        CHECK(SSL_CTX_set_alpn_protos(pair->client_ctx, alpn_offer, sizeof alpn_offer) == 0);
    }
    SSL_CTX_set_alpn_select_cb(pair->server_ctx, alpn_select, &alpn_cb);
}

static void start_alpn_pair(test_pair *pair, int answer, int client_offers) {
    alpn_contexts(pair, answer, client_offers);
    join_pair(pair, 0);
}

// 1 when ssl reports the len bytes at name as its protocol, or no
// protocol for a NULL name.
static int alpn_is(const SSL *ssl, const char *name) {
    const unsigned char *selected = NULL;
    unsigned int selected_len = 0;
    SSL_get0_alpn_selected(ssl, &selected, &selected_len);
    if (name == NULL) {
        return selected == NULL && selected_len == 0;
    }
    return selected != NULL && selected_len == strlen(name) &&
           memcmp(selected, name, selected_len) == 0;
}

static void test_alpn_callback_selects(void) {
    test_pair pair = {0};
    // The callback selects by its own order: the client's second name.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_OK, 1);
    connect_pair(&pair);
    CHECK(alpn_cb.calls == 1 && alpn_cb.arg == &alpn_cb);
    CHECK(alpn_cb.in_len == sizeof alpn_offer);
    CHECK(memcmp(alpn_cb.in, alpn_offer, sizeof alpn_offer) == 0);
    CHECK(alpn_is(pair.client, "http/1.1") && alpn_is(pair.server, "http/1.1"));
    free_pair(&pair);

    // A context with a callback selects by it alone: its own list, which
    // names h2 alone, is not read.
    alpn_contexts(&pair, SSL_TLSEXT_ERR_OK, 1);
    CHECK(SSL_CTX_set_alpn_protos(pair.server_ctx, alpn_offer, 3) == 0);
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(alpn_cb.calls == 1);
    CHECK(alpn_is(pair.client, "http/1.1") && alpn_is(pair.server, "http/1.1"));
    free_pair(&pair);

    // The callback selects a name where the client's list holds it. That
    // list lives for the call alone, so the layer keeps a copy, and the
    // name reads the same once the handshake buffer is gone.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_OK, 1);
    alpn_cb.first_of_in = 1;
    connect_pair(&pair);
    CHECK(alpn_is(pair.client, "h2") && alpn_is(pair.server, "h2"));
    free_pair(&pair);

    // SSL_TLSEXT_ERR_NOACK is no protocol.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_NOACK, 1);
    connect_pair(&pair);
    CHECK(alpn_cb.calls == 1);
    CHECK(alpn_is(pair.client, NULL) && alpn_is(pair.server, NULL));
    free_pair(&pair);

    // A client that offers no protocol asks the callback nothing.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_OK, 0);
    connect_pair(&pair);
    CHECK(alpn_cb.calls == 0);
    CHECK(alpn_is(pair.client, NULL) && alpn_is(pair.server, NULL));
    free_pair(&pair);
}

// Runs both handshakes of a pair whose server must fail, and requires
// the client to read the server's alert as the reason given.
static void expect_alpn_failure(test_pair *pair, int client_reason) {
    int client_result = 0;
    int server_result = 0;
    ERR_clear_error();
    CHECK(handshake_pair(pair, &client_result, &server_result) == 0);
    CHECK(alpn_cb.calls == 1);
    CHECK(server_result <= 0 && SSL_get_error(pair->server, server_result) == SSL_ERROR_SSL);
    ERR_clear_error();
    client_result = SSL_connect(pair->client);
    CHECK(client_result <= 0 && SSL_get_error(pair->client, client_result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == client_reason);
    ERR_clear_error();
}

static void test_alpn_callback_refuses(void) {
    static const unsigned char not_offered[] = "h3";
    static unsigned char too_long[40];
    test_pair pair = {0};
    memset(too_long, 'n', sizeof too_long);
    // Any answer but OK and NOACK ends the handshake with
    // no_application_protocol.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_ALERT_FATAL, 1);
    expect_alpn_failure(&pair, SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL);
    free_pair(&pair);
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_ALERT_WARNING, 1);
    expect_alpn_failure(&pair, SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL);
    free_pair(&pair);

    // A name the client did not offer: chapulin sends it to nobody.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_OK, 1);
    alpn_cb.name = not_offered;
    alpn_cb.name_len = 2;
    expect_alpn_failure(&pair, SSL_R_TLSV1_ALERT_INTERNAL_ERROR);
    free_pair(&pair);
    // A name longer than chapulin takes, a name of no byte, and no name.
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_OK, 1);
    alpn_cb.name = too_long;
    alpn_cb.name_len = sizeof too_long;
    expect_alpn_failure(&pair, SSL_R_TLSV1_ALERT_INTERNAL_ERROR);
    free_pair(&pair);
    start_alpn_pair(&pair, SSL_TLSEXT_ERR_OK, 1);
    alpn_cb.name = not_offered;
    alpn_cb.name_len = 0;
    expect_alpn_failure(&pair, SSL_R_TLSV1_ALERT_INTERNAL_ERROR);
    free_pair(&pair);
}

// One call of SSL_select_next_proto over a server list and a client
// list. Returns 1 when it answers result with the name given, which is
// NULL for no name.
static int select_is(const unsigned char *server, unsigned int server_len,
                     const unsigned char *client, unsigned int client_len, int result,
                     const char *name) {
    static unsigned char unwritten;
    unsigned char *out = &unwritten;
    unsigned char out_len = 99;
    if (SSL_select_next_proto(&out, &out_len, server, server_len, client, client_len) != result) {
        return 0;
    }
    if (name == NULL) {
        return out == NULL && out_len == 0;
    }
    return out != NULL && out_len == strlen(name) && memcmp(out, name, out_len) == 0;
}

static void test_select_next_proto(void) {
    static const unsigned char spdy[] = {6, 's', 'p', 'd', 'y', '/', '3'};
    static const unsigned char empty_then_h2[] = {0, 2, 'h', '2'};
    // "h2" whole, then the first 4 bytes of "http/1.1", with the bytes
    // that would finish that name behind the list's end.
    static const unsigned char cut[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    unsigned char *out = NULL;
    unsigned char out_len = 0;
    // The server's order decides, and the answer points into its list.
    CHECK(select_is(alpn_http_first, sizeof alpn_http_first, alpn_offer, sizeof alpn_offer,
                    OPENSSL_NPN_NEGOTIATED, "http/1.1"));
    CHECK(SSL_select_next_proto(&out, &out_len, alpn_http_first, sizeof alpn_http_first, alpn_offer,
                                sizeof alpn_offer) == OPENSSL_NPN_NEGOTIATED);
    CHECK(out == alpn_http_first + 1 && out_len == 8);
    CHECK(select_is(alpn_offer, sizeof alpn_offer, alpn_http_first, sizeof alpn_http_first,
                    OPENSSL_NPN_NEGOTIATED, "h2"));
    // No name on both lists: the client's first name.
    CHECK(
        select_is(spdy, sizeof spdy, alpn_offer, sizeof alpn_offer, OPENSSL_NPN_NO_OVERLAP, "h2"));
    CHECK(select_is(NULL, 0, alpn_offer, sizeof alpn_offer, OPENSSL_NPN_NO_OVERLAP, "h2"));
    // A client list with no whole first name of one byte or more.
    CHECK(
        select_is(alpn_http_first, sizeof alpn_http_first, NULL, 0, OPENSSL_NPN_NO_OVERLAP, NULL));
    CHECK(select_is(alpn_http_first, sizeof alpn_http_first, alpn_offer, 2, OPENSSL_NPN_NO_OVERLAP,
                    NULL));
    CHECK(select_is(alpn_http_first, sizeof alpn_http_first, empty_then_h2, sizeof empty_then_h2,
                    OPENSSL_NPN_NO_OVERLAP, NULL));
    // A server name of no byte is passed over.
    CHECK(select_is(empty_then_h2, sizeof empty_then_h2, alpn_offer, sizeof alpn_offer,
                    OPENSSL_NPN_NEGOTIATED, "h2"));
    // A name whose length byte runs past its list ends that list: the
    // client's cut "http/1.1" is no name, and neither is the server's.
    CHECK(select_is(alpn_http_first, 9, cut, 8, OPENSSL_NPN_NO_OVERLAP, "h2"));
    CHECK(select_is(cut, 8, alpn_http_first, sizeof alpn_http_first, OPENSSL_NPN_NEGOTIATED, "h2"));
    CHECK(select_is(cut + 3, 5, alpn_http_first, sizeof alpn_http_first, OPENSSL_NPN_NO_OVERLAP,
                    "http/1.1"));
}

static void run_alpn_tests(void) {
    test_select_next_proto();
    test_alpn_callback_selects();
    test_alpn_callback_refuses();
}

#endif
