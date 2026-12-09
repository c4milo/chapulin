// Tests of a stack of certificates (openssl/x509.h, openssl/stack.h): a
// program's own stack, which curl makes of a PKCS #12 file's CA
// certificates, and the stack that a connection gives. Included by
// test/openssl_api_test.c.
//
// OpenSSL 3.6.5 and 4.0.3 gave each answer here, and OpenSSL 4.1.1 gave
// those of test_stack_thunk_setters.
#ifndef OPENSSL_API_STACK_TESTS_H
#define OPENSSL_API_STACK_TESTS_H

#include <openssl/stack.h>
#include <openssl/x509.h>

#include "openssl_api_client_certificate_tests.h"
#include "openssl_api_pem_tests.h"

// sk_X509_pop takes the certificate that was pushed last, and a push
// after it takes the place that it left. No stack, a stack of no
// certificate and a NULL item each give NULL, and queue no error.
static void test_stack_pop_order(void) {
    X509 *root = pem_fixture_certificate("root.pem");
    X509 *other = pem_fixture_certificate("other_root.pem");
    X509 *leaf = pem_fixture_certificate("chain.pem");
    STACK_OF(X509) *stack = sk_X509_new_null();
    REQUIRE(stack != NULL);
    ERR_clear_error();
    CHECK(sk_X509_pop(NULL) == NULL);
    CHECK(sk_X509_pop(stack) == NULL && sk_X509_num(stack) == 0);
    CHECK(ERR_peek_error() == 0);

    CHECK(sk_X509_push(stack, root) == 1);
    CHECK(sk_X509_push(stack, other) == 2);
    CHECK(sk_X509_push(stack, leaf) == 3);
    CHECK(sk_X509_pop(stack) == leaf && sk_X509_num(stack) == 2);
    CHECK(sk_X509_value(stack, 2) == NULL && sk_X509_value(stack, 1) == other);
    CHECK(sk_X509_pop(stack) == other && sk_X509_num(stack) == 1);
    CHECK(sk_X509_push(stack, leaf) == 2 && sk_X509_value(stack, 1) == leaf);
    CHECK(sk_X509_pop(stack) == leaf);
    CHECK(sk_X509_pop(stack) == root && sk_X509_num(stack) == 0);
    CHECK(sk_X509_pop(stack) == NULL && sk_X509_num(stack) == 0);

    CHECK(sk_X509_push(stack, NULL) == 1);
    CHECK(sk_X509_pop(stack) == NULL && sk_X509_num(stack) == 0);
    CHECK(ERR_peek_error() == 0);
    sk_X509_free(stack);
    X509_free(root);
    X509_free(other);
    X509_free(leaf);
}

// curl's loop: it takes each certificate off the stack and frees it or
// gives it away, and then frees the stack with what it still holds. A
// certificate that sk_X509_pop took is not the stack's any more, so
// sk_X509_pop_free leaves it whole. main counts the blocks that stay.
static void test_stack_pop_then_free(void) {
    STACK_OF(X509) *stack = sk_X509_new_null();
    REQUIRE(stack != NULL);
    CHECK(sk_X509_push(stack, pem_fixture_certificate("root.pem")) == 1);
    CHECK(sk_X509_push(stack, pem_fixture_certificate("other_root.pem")) == 2);
    CHECK(sk_X509_push(stack, pem_fixture_certificate("chain.pem")) == 3);
    X509 *taken = sk_X509_pop(stack);
    sk_X509_pop_free(stack, X509_free);
    CHECK(common_name_is(taken, TEST_HOST));
    X509_free(taken);
    sk_X509_pop_free(NULL, X509_free);

    // A stack of no certificate, as curl's loop leaves it.
    stack = sk_X509_new_null();
    REQUIRE(stack != NULL);
    CHECK(sk_X509_push(stack, pem_fixture_certificate("root.pem")) == 1);
    X509_free(sk_X509_pop(stack));
    CHECK(sk_X509_num(stack) == 0);
    sk_X509_pop_free(stack, X509_free);
}

// The stack that a connection gives holds a reference of its own to
// each certificate, as OpenSSL's does. So a program that takes one off
// it frees that one, and the connection keeps its peer's certificate.
static void test_stack_of_a_connection(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(pair.client);
    REQUIRE(chain != NULL);
    int count = sk_X509_num(chain);
    CHECK(count >= 1);
    X509 *taken = sk_X509_pop(chain);
    CHECK(taken != NULL && sk_X509_num(chain) == count - 1);
    CHECK(SSL_get_peer_cert_chain(pair.client) == chain);
    // The connection holds a reference of its own, so this call frees no block.
    long freed_before = blocks_freed;
    X509_free(taken);
    CHECK(blocks_freed == freed_before);
    CHECK(common_name_is(SSL_get0_peer_certificate(pair.client), TEST_HOST));
    free_pair(&pair);

    // A stack that the program left whole is freed with its connection.
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    CHECK(sk_X509_num(SSL_get_peer_cert_chain(pair.client)) >= 1);
    free_pair(&pair);
}

#if CH_OPENSSL_API >= 4
// The two calls that the sk_ macros of OpenSSL 4.1 add to a new stack
// return the stack they take, and NULL for NULL, and queue no error
// (docs/decisions.md 301). Each sk_X509_new_null above calls both.
static void test_stack_thunk_setters(void) {
    ERR_clear_error();
    CHECK(OPENSSL_sk_set_cmp_thunks(NULL, sk_X509_cmpfunc_thunk) == NULL);
    CHECK(OPENSSL_sk_set_copy_thunks(NULL, sk_X509_copyfunc_thunk) == NULL);
    OPENSSL_STACK *stack = OPENSSL_sk_new_null();
    REQUIRE(stack != NULL);
    CHECK(OPENSSL_sk_set_cmp_thunks(stack, sk_X509_cmpfunc_thunk) == stack);
    CHECK(OPENSSL_sk_set_copy_thunks(stack, sk_X509_copyfunc_thunk) == stack);
    CHECK(OPENSSL_sk_num(stack) == 0);
    CHECK(ERR_peek_error() == 0);
    OPENSSL_sk_free(stack);
}
#endif

static void run_stack_tests(void) {
#if CH_OPENSSL_API >= 4
    test_stack_thunk_setters();
#endif
    test_stack_pop_order();
    test_stack_pop_then_free();
    test_stack_of_a_connection();
}

#endif
