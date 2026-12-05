// The groups a server may select (openssl/ssl_ctx.h,
// SSL_CTX_set1_groups_list; openssl/ssl.h, SSL_set1_groups_list): the call
// PostgreSQL's server makes with its ssl_groups setting. chapulin's server
// takes the set and keeps its own order among the groups in it
// (docs/decisions.md 260). The layer's client lists X25519MLKEM768 and
// X25519, each with a share, then P-256 with none. Included by
// test/openssl_api_test.c.
//
// SSL_get0_group_name gives the name of the group a handshake ran, which
// curl prints. OpenSSL 3.6.5 and 4.0.3 gave each name here. The layer's
// client lists neither ML-KEM-1024 nor secp521r1, so test/openssl-api.sh
// holds those two names: there OpenSSL's s_client offers each group to a
// server of the layer.
#ifndef OPENSSL_API_GROUPS_TESTS_H
#define OPENSSL_API_GROUPS_TESTS_H

#include "openssl_api_client_auth_tests.h"
#include "openssl_api_test.h"

// Whether the context takes the list, and else queues the reason wanted.
static int ctx_takes_groups(const char *list, int refusal) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    ERR_clear_error();
    long taken = SSL_CTX_set1_groups_list(ctx, list);
    CHECK(taken == 1 || ERR_GET_REASON(ERR_peek_error()) == refusal);
    ERR_clear_error();
    SSL_CTX_free(ctx);
    return taken == 1;
}

// The names and the syntax the layer reads, and what it refuses.
static void test_group_lists(void) {
    // PostgreSQL's default, every name in any case, each group twice, and
    // a name the layer does not know behind '?'.
    CHECK(ctx_takes_groups("X25519:prime256v1", 0));
    // PostgreSQL's SSL suite's list (docs/decisions.md 261), and P-521.
    CHECK(ctx_takes_groups("X25519:prime256v1:secp521r1", 0));
    CHECK(ctx_takes_groups("p-521:SECP521R1", 0));
    CHECK(ctx_takes_groups("x25519mlkem768:MLKEM1024:x25519:secp256r1:P-256", 0));
    CHECK(ctx_takes_groups("?brainpoolP256r1:X25519", 0));
    // A group the layer does not hold, a list that drops every name, and
    // lists with an empty name.
    CHECK(!ctx_takes_groups("X448", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("secp384r1", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("X448:X25519", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("?X448", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("X25519:", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups(":X25519", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups(NULL, ERR_R_PASSED_NULL_PARAMETER));
    // OpenSSL 3.5's key shares, removals and tuples, alone and behind a
    // '?', which would otherwise drop a group OpenSSL reads.
    CHECK(!ctx_takes_groups("*X25519", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("X25519:-P-256", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("X25519/P-256", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("DEFAULT", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("?*X25519:P-256", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("?-X25519:P-256", ERR_R_PASSED_INVALID_ARGUMENT));
    CHECK(!ctx_takes_groups("?X25519/X448:P-256", ERR_R_PASSED_INVALID_ARGUMENT));

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_set1_curves_list(ctx, "P-256") == 1);
    SSL_CTX_free(ctx);
}

// Whether SSL_get0_group_name gives name for ssl, or NULL where name is
// NULL. The call queues no error.
static int group_name_is(SSL *ssl, const char *name) {
    ERR_clear_error();
    const char *given = SSL_get0_group_name(ssl);
    CHECK(ERR_peek_error() == 0);
    if (given == NULL || name == NULL) {
        return given == NULL && name == NULL;
    }
    return strcmp(given, name) == 0;
}

// A handshake of the layer's client with a server whose context holds the
// list. Returns the group both sides report, by SSL_get_negotiated_group,
// or -1 when the handshake failed. Both sides name the group name after
// it, and after the client's close_notify. Neither side reports a group
// before the handshake, or after one that failed, where name is NULL.
static long connects_under_groups(const char *list, const char *name) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set1_groups_list(pair.server_ctx, list) == 1);
    join_pair(&pair, 0);
    CHECK(SSL_get_negotiated_group(pair.client) == NID_undef);
    CHECK(SSL_get_negotiated_group(pair.server) == NID_undef);
    CHECK(group_name_is(pair.client, NULL) && group_name_is(pair.server, NULL));
    int client_result = 0;
    int server_result = 0;
    long group = -1;
    if (handshake_pair(&pair, &client_result, &server_result)) {
        group = SSL_get_negotiated_group(pair.client);
        CHECK(SSL_get_negotiated_group(pair.server) == group);
        CHECK(name != NULL);
        (void)SSL_shutdown(pair.client);
    } else {
        CHECK(name == NULL);
    }
    CHECK(group_name_is(pair.client, name) && group_name_is(pair.server, name));
    ERR_clear_error();
    free_pair(&pair);
    return group;
}

// The server selects among the groups the list names: P-256 alone takes
// a HelloRetryRequest, and ML-KEM-1024 alone or secp521r1 alone, which
// the client does not list, shares nothing with the client.
// X25519MLKEM768 has no NID, so it reads as its code point beside
// TLSEXT_nid_unknown.
static void test_server_groups(void) {
    CHECK(connects_under_groups("X25519:prime256v1", "x25519") == NID_X25519);
    CHECK(connects_under_groups("X25519:prime256v1:secp521r1", "x25519") == NID_X25519);
    CHECK(connects_under_groups("X25519MLKEM768", "X25519MLKEM768") ==
          (TLSEXT_nid_unknown | 0x11ec));
    CHECK(connects_under_groups("P-256", "secp256r1") == NID_X9_62_prime256v1);
    CHECK(connects_under_groups("MLKEM1024", NULL) == -1);
    CHECK(connects_under_groups("secp521r1", NULL) == -1);
    // The names curl prints at line 3 for the three groups that have a NID.
    CHECK(strcmp(OBJ_nid2sn(NID_X25519), "X25519") == 0);
    CHECK(strcmp(OBJ_nid2sn(NID_X9_62_prime256v1), "prime256v1") == 0);
    CHECK(strcmp(OBJ_nid2sn(NID_secp521r1), "secp521r1") == 0);
}

// A connection takes a list of its own before its handshake, in place of
// the one it copied from its context at SSL_new, and no list after its
// handshake starts.
static void test_connection_groups(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set1_groups_list(pair.server_ctx, "MLKEM1024") == 1);
    join_pair(&pair, 0);
    CHECK(SSL_set1_groups_list(pair.server, "X25519") == 1);
    connect_pair(&pair);
    CHECK(SSL_set1_curves_list(pair.server, "P-256") == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    ERR_clear_error();
    free_pair(&pair);
}

// A client takes no list: its handshake fails before it sends a byte.
static void test_client_refuses_groups(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set1_groups_list(pair.client_ctx, "X25519") == 1);
    join_pair(&pair, 0);
    ERR_clear_error();
    CHECK(SSL_connect(pair.client) <= 0);
    CHECK(SSL_get_error(pair.client, 0) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    CHECK(BIO_ctrl_pending(SSL_get_wbio(pair.client)) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// A resumed session ran a key exchange too, so both sides name its
// group, as with OpenSSL. A client that sent its hello and read no
// answer names none, and no SSL names none.
static void test_group_name_of_each_state(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    join_pair(&pair, 0);
    SSL_SESSION *session = session_of_pair(&pair);

    join_pair(&pair, 0);
    CHECK(SSL_set_session(pair.client, session) == 1);
    CHECK(SSL_connect(pair.client) <= 0);
    CHECK(group_name_is(pair.client, NULL));
    connect_pair(&pair);
    CHECK(SSL_session_reused(pair.client) == 1 && SSL_session_reused(pair.server) == 1);
    CHECK(group_name_is(pair.client, "X25519MLKEM768"));
    CHECK(group_name_is(pair.server, "X25519MLKEM768"));
    CHECK(group_name_is(NULL, NULL));
    SSL_SESSION_free(session);
    free_pair(&pair);
}

// A handshake that fails after its key exchange names no group, on
// either side. OpenSSL names the group there
// (docs/openssl.md, "Where the layer differs from OpenSSL").
static void test_group_name_of_a_failed_handshake(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    CHECK(handshake_pair(&pair, &client_result, &server_result) == 0);
    CHECK(group_name_is(pair.client, NULL) && group_name_is(pair.server, NULL));
    CHECK(SSL_get_negotiated_group(pair.client) == NID_undef);
    ERR_clear_error();
    free_pair(&pair);
}

// A connection that failed after its handshake names no group: the
// layer reports a connection that is complete, and no other. The server
// reads a record with one byte changed. OpenSSL names the group there.
static void test_group_name_of_a_failed_connection(void) {
    test_pair pair = {0};
    unsigned char record[64];
    unsigned char out[8];
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    CHECK(group_name_is(pair.server, "X25519MLKEM768"));
    CHECK(SSL_write(pair.client, "data", 4) == 4);
    int record_len = BIO_read(SSL_get_rbio(pair.server), record, sizeof record);
    CHECK(record_len > 6);
    record[record_len - 1] ^= 1;
    CHECK(BIO_write(SSL_get_wbio(pair.client), record, record_len) == record_len);
    CHECK(SSL_read(pair.server, out, sizeof out) <= 0);
    CHECK(group_name_is(pair.server, NULL));
    CHECK(SSL_get_negotiated_group(pair.server) == NID_undef);
    ERR_clear_error();
    free_pair(&pair);
}

static void run_groups_tests(void) {
    test_group_lists();
    test_server_groups();
    test_group_name_of_each_state();
    test_group_name_of_a_failed_handshake();
    test_group_name_of_a_failed_connection();
    test_connection_groups();
    test_client_refuses_groups();
}

#endif
