// A program's own pointers in the layer's objects (openssl/crypto.h,
// CRYPTO_get_ex_new_index and the CRYPTO_ ex_data calls; SSL_set_ex_data,
// SSL_CTX_set_ex_data, X509_STORE_set_ex_data and
// X509_STORE_CTX_get_ex_data): index 0 with no registration, as curl and
// Seastar use it, an index a program registers with its callbacks, and the
// SSL a verify callback finds through SSL_get_ex_data_X509_STORE_CTX_idx.
// The registry is the process's, so each case registers indexes of its
// own. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_EX_DATA_TESTS_H
#define OPENSSL_API_EX_DATA_TESTS_H

#include <stdint.h>

#include <openssl/crypto.h>
#include <openssl/x509_vfy.h>

#include "openssl_api_test.h"

// What the callbacks of the case's index saw. The parent's address is
// kept as a number, which stays readable after the object is freed.
static struct {
    int made;
    int freed;
    uintptr_t parent;
    void *freed_pointer;
    long argl;
    void *argp;
} ex_seen;

static void ex_new(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp) {
    ex_seen.made++;
    ex_seen.parent = (uintptr_t)parent;
    ex_seen.argl = argl;
    ex_seen.argp = argp;
    CHECK(ptr == NULL && CRYPTO_get_ex_data(ad, idx) == NULL);
}

static void ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp) {
    (void)ad;
    (void)idx;
    (void)argl;
    (void)argp;
    ex_seen.freed++;
    ex_seen.parent = (uintptr_t)parent;
    ex_seen.freed_pointer = ptr;
}

// Index 0 holds a pointer with no registration in each object that keeps
// a program's pointers, and an index past 31 holds none.
static void test_ex_data_index_zero(void) {
    static int marker;
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    CHECK(SSL_get_app_data(ssl) == NULL && SSL_CTX_get_app_data(ctx) == NULL);
    CHECK(SSL_set_app_data(ssl, &marker) == 1 && SSL_get_app_data(ssl) == &marker);
    CHECK(SSL_CTX_set_app_data(ctx, &marker) == 1 && SSL_CTX_get_app_data(ctx) == &marker);
    CHECK(X509_STORE_set_ex_data(store, 0, &marker) == 1);
    CHECK(X509_STORE_get_ex_data(store, 0) == &marker);
    CHECK(SSL_set_ex_data(ssl, 31, &marker) == 1 && SSL_get_ex_data(ssl, 31) == &marker);
    CHECK(SSL_set_ex_data(ssl, 32, &marker) == 0 && SSL_get_ex_data(ssl, 32) == NULL);
    CHECK(SSL_set_ex_data(ssl, -1, &marker) == 0 && SSL_get_ex_data(ssl, -1) == NULL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// An index of the SSL class: each SSL made after it runs new_func with
// its own address, the index's argl and argp, and no pointer yet, and
// SSL_free runs free_func with the pointer the program set. An index
// freed runs nothing for the SSLs made after it.
static void test_ex_data_registered(void) {
    static int marker;
    static int value;
    int idx = SSL_get_ex_new_index(7, &marker, ex_new, NULL, ex_free);
    CHECK(idx >= 1 && idx <= 31);
    memset(&ex_seen, 0, sizeof ex_seen);
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    uintptr_t address = (uintptr_t)ssl;
    CHECK(ex_seen.made == 1 && ex_seen.parent == address && ex_seen.argl == 7 &&
          ex_seen.argp == &marker);
    CHECK(SSL_set_ex_data(ssl, idx, &value) == 1 && SSL_get_ex_data(ssl, idx) == &value);
    SSL_free(ssl);
    CHECK(ex_seen.freed == 1 && ex_seen.parent == address && ex_seen.freed_pointer == &value);

    CHECK(CRYPTO_free_ex_index(CRYPTO_EX_INDEX_SSL, idx) == 1);
    CHECK(CRYPTO_free_ex_index(CRYPTO_EX_INDEX_SSL, idx) == 0);
    ERR_clear_error();
    ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    SSL_free(ssl);
    CHECK(ex_seen.made == 1 && ex_seen.freed == 1);

    // A context runs its class's callbacks the same way.
    int ctx_idx = SSL_CTX_get_ex_new_index(9, NULL, ex_new, NULL, ex_free);
    CHECK(ctx_idx >= 1);
    SSL_CTX *second = SSL_CTX_new(TLS_server_method());
    REQUIRE(second != NULL);
    CHECK(ex_seen.made == 2 && ex_seen.parent == (uintptr_t)second && ex_seen.argl == 9);
    CHECK(SSL_CTX_set_ex_data(second, ctx_idx, &value) == 1);
    SSL_CTX_free(second);
    CHECK(ex_seen.freed == 2 && ex_seen.freed_pointer == &value);
    CHECK(CRYPTO_free_ex_index(CRYPTO_EX_INDEX_SSL_CTX, ctx_idx) == 1);
    SSL_CTX_free(ctx);
}

// A context's store runs the callbacks of the X509_STORE class with its
// own address, apart from the context's.
static void test_ex_data_store(void) {
    static int value;
    int idx = X509_STORE_get_ex_new_index(5, NULL, ex_new, NULL, ex_free);
    CHECK(idx >= 1);
    memset(&ex_seen, 0, sizeof ex_seen);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    CHECK(ex_seen.made == 1 && ex_seen.parent == (uintptr_t)store && ex_seen.argl == 5);
    CHECK(X509_STORE_set_ex_data(store, idx, &value) == 1);
    CHECK(X509_STORE_get_ex_data(store, idx) == &value);
    SSL_CTX_free(ctx);
    CHECK(ex_seen.freed == 1 && ex_seen.parent == (uintptr_t)store &&
          ex_seen.freed_pointer == &value);
    CHECK(CRYPTO_free_ex_index(CRYPTO_EX_INDEX_X509_STORE, idx) == 1);
}

// A program's own object, of the APP class.
static void test_ex_data_own_object(void) {
    static int value;
    int owner = 0;
    CRYPTO_EX_DATA ad;
    int idx = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_APP, 3, NULL, ex_new, NULL, ex_free);
    CHECK(idx >= 1);
    memset(&ex_seen, 0, sizeof ex_seen);
    CHECK(CRYPTO_new_ex_data(CRYPTO_EX_INDEX_APP, &owner, &ad) == 1);
    CHECK(ex_seen.made == 1 && ex_seen.parent == (uintptr_t)&owner && ex_seen.argl == 3);
    CHECK(CRYPTO_set_ex_data(&ad, idx, &value) == 1 && CRYPTO_get_ex_data(&ad, idx) == &value);
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_APP, &owner, &ad);
    CHECK(ex_seen.freed == 1 && ex_seen.freed_pointer == &value);
    CHECK(CRYPTO_get_ex_data(&ad, idx) == NULL);
}

// The classes the layer refuses, a class out of range, and the first
// allocation of an object's pointers failing.
static void test_ex_data_refusals(void) {
    static int value;
    CHECK(CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_X509, 0, NULL, NULL, NULL, NULL) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX__COUNT, 0, NULL, NULL, NULL, NULL) == -1);
    CHECK(CRYPTO_get_ex_new_index(-1, 0, NULL, NULL, NULL, NULL) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    ERR_clear_error();
    CRYPTO_EX_DATA ad;
    CHECK(CRYPTO_new_ex_data(CRYPTO_EX_INDEX__COUNT, NULL, &ad) == 0);
    ERR_clear_error();

    CHECK(CRYPTO_new_ex_data(CRYPTO_EX_INDEX_APP, NULL, &ad) == 1);
    allocations_before_failure = 0;
    CHECK(CRYPTO_set_ex_data(&ad, 0, &value) == 0);
    allocations_before_failure = -1;
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_MALLOC_FAILURE);
    ERR_clear_error();
    CHECK(CRYPTO_get_ex_data(&ad, 0) == NULL);
    CHECK(CRYPTO_set_ex_data(&ad, 0, &value) == 1 && CRYPTO_get_ex_data(&ad, 0) == &value);
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_APP, NULL, &ad);
}

// The SSL and the pointers a verify callback reads from its store
// context.
static struct {
    SSL *ssl;
    int app_data_read;
} verify_seen;

static int verify_reads_ssl(int ok, X509_STORE_CTX *store_ctx) {
    static int marker;
    verify_seen.ssl = X509_STORE_CTX_get_ex_data(store_ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    CHECK(X509_STORE_CTX_set_app_data(store_ctx, &marker) == 1);
    verify_seen.app_data_read = X509_STORE_CTX_get_app_data(store_ctx) == &marker;
    return ok;
}

// The callback's context runs the callbacks of its class once for the
// one call. The SSL index is the same at each call, and a call takes no
// further slot: 40 calls pass the 31 slots of the class.
static void test_ex_data_verify_callback(void) {
    int idx = SSL_get_ex_data_X509_STORE_CTX_idx();
    CHECK(idx >= 1);
    for (int i = 0; i < 40; i++) {
        CHECK(SSL_get_ex_data_X509_STORE_CTX_idx() == idx);
    }
    int own = X509_STORE_CTX_get_ex_new_index(11, NULL, ex_new, NULL, ex_free);
    CHECK(own >= 1 && own != idx);
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_PEER, verify_reads_ssl);
    join_pair(&pair, 0);
    memset(&verify_seen, 0, sizeof verify_seen);
    memset(&ex_seen, 0, sizeof ex_seen);
    connect_pair(&pair);
    CHECK(verify_seen.ssl == pair.client && verify_seen.app_data_read);
    CHECK(ex_seen.made == 1 && ex_seen.freed == 1 && ex_seen.argl == 11);
    free_pair(&pair);
    CHECK(CRYPTO_free_ex_index(CRYPTO_EX_INDEX_X509_STORE_CTX, own) == 1);
}

// A class holds 31 registered indexes. The case runs last of all, because
// it leaves no index of the APP class for another.
static void test_ex_data_bound(void) {
    int last = 0;
    for (int i = 0; i < 40; i++) {
        int idx = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_APP, 0, NULL, NULL, NULL, NULL);
        if (idx < 0) {
            break;
        }
        last = idx;
    }
    CHECK(last == 31);
    CHECK(CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_APP, 0, NULL, NULL, NULL, NULL) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
}

static void run_ex_data_tests(void) {
    test_ex_data_index_zero();
    test_ex_data_registered();
    test_ex_data_store();
    test_ex_data_own_object();
    test_ex_data_refusals();
    test_ex_data_verify_callback();
    test_ex_data_bound();
}

#endif
