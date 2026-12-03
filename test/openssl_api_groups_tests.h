// The groups a server may select (openssl/ssl_ctx.h,
// SSL_CTX_set1_groups_list; openssl/ssl.h, SSL_set1_groups_list): the call
// PostgreSQL's server makes with its ssl_groups setting. chapulin's server
// takes the set and keeps its own order among the groups in it
// (docs/decisions.md 257). The layer's client lists X25519MLKEM768 and
// X25519, each with a share, then P-256 with none. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_GROUPS_TESTS_H
#define OPENSSL_API_GROUPS_TESTS_H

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
    // PostgreSQL's SSL suite's list (docs/decisions.md 258), and P-521.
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

// A handshake of the layer's client with a server whose context holds the
// list. Returns the group both sides report, by SSL_get_negotiated_group,
// or -1 when the handshake failed. Neither side reports one before it.
static long connects_under_groups(const char *list) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_set1_groups_list(pair.server_ctx, list) == 1);
    join_pair(&pair, 0);
    CHECK(SSL_get_negotiated_group(pair.client) == NID_undef);
    CHECK(SSL_get_negotiated_group(pair.server) == NID_undef);
    int client_result = 0;
    int server_result = 0;
    long group = -1;
    if (handshake_pair(&pair, &client_result, &server_result)) {
        group = SSL_get_negotiated_group(pair.client);
        CHECK(SSL_get_negotiated_group(pair.server) == group);
    }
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
    CHECK(connects_under_groups("X25519:prime256v1") == NID_X25519);
    CHECK(connects_under_groups("X25519:prime256v1:secp521r1") == NID_X25519);
    CHECK(connects_under_groups("X25519MLKEM768") == (TLSEXT_nid_unknown | 0x11ec));
    CHECK(connects_under_groups("P-256") == NID_X9_62_prime256v1);
    CHECK(connects_under_groups("MLKEM1024") == -1);
    CHECK(connects_under_groups("secp521r1") == -1);
    // The names curl prints for the three groups that have a NID.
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

static void run_groups_tests(void) {
    test_group_lists();
    test_server_groups();
    test_connection_groups();
    test_client_refuses_groups();
}

#endif
