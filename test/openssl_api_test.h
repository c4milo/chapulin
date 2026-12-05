// What the tests of the OpenSSL API share (test/openssl_api_test.c): the
// check macro, the test identity's files, and a client and a server
// joined by a BIO pair in one process.
//
// The tests call what a program calls: <openssl/ssl.h> and nothing of the
// layer's own headers. So a case that passes here passes for a program.
#ifndef OPENSSL_API_TEST_H
#define OPENSSL_API_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static int failures;
static int checks;

// The most bytes one call of the layer asked its allocator for, since a
// test last set it to 0 (test/openssl_api_test.c).
static size_t allocation_largest;
// The allocations still to succeed before one fails, or a negative value
// for none: openssl_api_test.c's counting_malloc counts it down and
// fails the allocation that finds 0.
static long allocations_before_failure = -1;
// The blocks that the layer freed so far: counting_free counts each. A
// test reads it around a call that must free none.
static long blocks_freed;
// The blocks that the layer holds: counting_malloc and counting_free
// count each. A test reads it around a call that must keep none, and
// main requires 0 at the end.
static size_t blocks_live;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(condition)) {                                                                        \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);             \
        }                                                                                          \
    } while (0)

// A check that the rest of a test needs: an object the calls after it
// read. A test that cannot make its objects stops the program, because
// each call after it would read a null pointer.
#define REQUIRE(condition)                                                                         \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(condition)) {                                                                        \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);             \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

// The test identity (test/openssl-api-fixtures.sh): the directory comes
// from the command line, and each name is a file in it.
static const char *fixture_directory = "test/openssl_api_fixtures";
static char fixture_path[512];

static const char *fixture(const char *name) {
    (void)snprintf(fixture_path, sizeof fixture_path, "%s/%s", fixture_directory, name);
    return fixture_path;
}

// The name the test identity's certificates carry.
#define TEST_HOST "layer.example.test"

// The name a client verifies, by the call of the API line under test.
static int set_host(SSL *ssl, const char *name) {
#if CH_OPENSSL_API >= 4
    return SSL_set1_dnsname(ssl, name);
#else
    return SSL_set1_host(ssl, name);
#endif
}

// How many turns a handshake or a transfer over a pair may take. Each
// turn moves bytes one way, and the longest flight takes a few.
#define PAIR_TURNS_MAX 64

typedef struct {
    SSL_CTX *client_ctx;
    SSL_CTX *server_ctx;
    SSL *client;
    SSL *server;
} test_pair;

// A server context under the test identity of chain and key.
static SSL_CTX *new_server_ctx(const char *chain, const char *key) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture(chain)) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture(key), SSL_FILETYPE_PEM) == 1);
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    return ctx;
}

// A client context that verifies against the root file named.
static SSL_CTX *new_client_ctx(const char *root) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(ctx != NULL);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    CHECK(SSL_CTX_load_verify_file(ctx, fixture(root)) == 1);
    return ctx;
}

// Makes the two SSLs of pair from its contexts and joins them by a BIO
// pair whose halves hold ring bytes each, or the default for a 0.
static void join_pair(test_pair *pair, size_t ring) {
    BIO *client_bio = NULL;
    BIO *server_bio = NULL;
    pair->client = SSL_new(pair->client_ctx);
    pair->server = SSL_new(pair->server_ctx);
    REQUIRE(pair->client != NULL && pair->server != NULL);
    CHECK(BIO_new_bio_pair(&client_bio, ring, &server_bio, ring) == 1);
    SSL_set_bio(pair->client, client_bio, client_bio);
    SSL_set_bio(pair->server, server_bio, server_bio);
    CHECK(set_host(pair->client, TEST_HOST) == 1);
}

static void start_pair(test_pair *pair, const char *chain, const char *key) {
    pair->client_ctx = new_client_ctx("root.pem");
    pair->server_ctx = new_server_ctx(chain, key);
    join_pair(pair, 0);
}

static void free_pair(test_pair *pair) {
    SSL_free(pair->client);
    SSL_free(pair->server);
    SSL_CTX_free(pair->client_ctx);
    SSL_CTX_free(pair->server_ctx);
    memset(pair, 0, sizeof *pair);
}

// 1 when ret and its error say the call would block, which is the one
// result a turn over a pair may give beside success.
static int would_block(const SSL *ssl, int ret) {
    int error = SSL_get_error(ssl, ret);
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

// Runs both handshakes turn by turn. Returns 1 when both completed, and
// 0 as soon as one failed, with *client_result and *server_result the
// last result of each side.
static int handshake_pair(test_pair *pair, int *client_result, int *server_result) {
    int client_done = 0;
    int server_done = 0;
    for (int turn = 0; turn < PAIR_TURNS_MAX && !(client_done == 1 && server_done == 1); turn++) {
        if (client_done != 1) {
            client_done = SSL_connect(pair->client);
        }
        if (server_done != 1) {
            server_done = SSL_accept(pair->server);
        }
        int client_failed = client_done != 1 && !would_block(pair->client, client_done);
        int server_failed = server_done != 1 && !would_block(pair->server, server_done);
        if (client_failed || server_failed) {
            break;
        }
    }
    *client_result = client_done;
    *server_result = server_done;
    return client_done == 1 && server_done == 1;
}

static void connect_pair(test_pair *pair) {
    int client_result = 0;
    int server_result = 0;
    int connected = handshake_pair(pair, &client_result, &server_result);
    CHECK(connected);
    if (!connected) {
        ERR_print_errors_fp(stderr);
    }
}

// Moves len bytes from one side to the other in turns: a write of what
// is left, then reads of what arrived. Returns 1 when every byte arrived
// equal.
static int transfer(SSL *from, SSL *to, const unsigned char *bytes, size_t len) {
    static unsigned char arrived[1 << 17];
    size_t written = 0;
    size_t got = 0;
    int write_done = len == 0;
    for (int turn = 0; turn < PAIR_TURNS_MAX * 8 && got < len; turn++) {
        if (!write_done) {
            int rc = SSL_write_ex(from, bytes, len, &written);
            write_done = rc == 1;
            if (rc != 1 && !would_block(from, rc)) {
                return 0;
            }
        }
        size_t n = 0;
        int rc = SSL_read_ex(to, arrived + got, sizeof arrived - got, &n);
        if (rc != 1 && !would_block(to, rc)) {
            return 0;
        }
        got += n;
    }
    return write_done && written == len && got == len && memcmp(arrived, bytes, len) == 0;
}

#endif
