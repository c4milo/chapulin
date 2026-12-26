// Tests of the list of CA names that a context holds for its clients'
// certificates (openssl/ssl_ctx.h): SSL_CTX_get_client_CA_list and
// SSL_CTX_add_client_CA, and of SSL_CTX_add_extra_chain_cert, which the
// layer refuses. curl calls both adders for each CA certificate of a
// PKCS #12 file. Included by test/openssl_api_test.c.
//
// OpenSSL 3.6.5 and 4.0.3 gave each answer of the list here.
#ifndef OPENSSL_API_CA_LIST_TESTS_H
#define OPENSSL_API_CA_LIST_TESTS_H

#include "openssl_api_client_auth_tests.h"
#include "openssl_api_client_certificate_tests.h"
#include "openssl_api_pem_tests.h"

// The subject of chain.pem, as test/openssl-api-fixtures.sh's make_leaf
// writes it.
static const expected_entry ca_list_leaf_subject[] = {
    {"CN", "commonName", TEST_HOST, NID_commonName, V_ASN1_UTF8STRING},
};

// How many names ctx's list holds, or -1 for a context with no list.
static int ca_list_count(const SSL_CTX *ctx) {
    return sk_X509_NAME_num(SSL_CTX_get_client_CA_list(ctx));
}

// A new context holds a list of no name. Each certificate adds a copy
// of its subject behind the last name: one that the list holds already,
// and a leaf's too. The program keeps each certificate.
static void test_ca_list_add(void) {
    X509 *root = pem_fixture_certificate("root.pem");
    X509 *leaf = pem_fixture_certificate("chain.pem");
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    const STACK_OF(X509_NAME) *names = SSL_CTX_get_client_CA_list(ctx);
    CHECK(names != NULL && ca_list_count(ctx) == 0);

    // No certificate adds nothing, and queues no error.
    ERR_clear_error();
    CHECK(SSL_CTX_add_client_CA(ctx, NULL) == 0);
    CHECK(ERR_peek_error() == 0 && ca_list_count(ctx) == 0);

    CHECK(SSL_CTX_add_client_CA(ctx, root) == 1);
    CHECK(ca_list_count(ctx) == 1 && SSL_CTX_get_client_CA_list(ctx) == names);
    const X509_NAME *first = sk_X509_NAME_value(names, 0);
    check_name(first, test_root_subject, 2);
    CHECK(first != X509_get_subject_name(root));

    CHECK(SSL_CTX_add_client_CA(ctx, root) == 1);
    CHECK(SSL_CTX_add_client_CA(ctx, leaf) == 1);
    CHECK(ca_list_count(ctx) == 3);
    CHECK(sk_X509_NAME_value(names, 0) == first);
    check_name(sk_X509_NAME_value(names, 1), test_root_subject, 2);
    check_name(sk_X509_NAME_value(names, 2), ca_list_leaf_subject, 1);
    CHECK(ERR_peek_error() == 0);

    // The names are the list's own: they stay after the certificates.
    X509_free(root);
    X509_free(leaf);
    check_name(sk_X509_NAME_value(SSL_CTX_get_client_CA_list(ctx), 0), test_root_subject, 2);
    check_name(sk_X509_NAME_value(SSL_CTX_get_client_CA_list(ctx), 2), ca_list_leaf_subject, 1);
    SSL_CTX_free(ctx);
}

// A name goes behind the names of a list that the program gave. A
// context that took NULL holds no list, and makes one for the next name.
// A client's context and a context that made an SSL take a name too.
static void test_ca_list_add_to_each_list(void) {
    X509 *other = pem_fixture_certificate("other_root.pem");
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    STACK_OF(X509_NAME) *loaded = SSL_load_client_CA_file(fixture("client_root.pem"));
    REQUIRE(loaded != NULL);
    SSL_CTX_set_client_CA_list(ctx, loaded);
    CHECK(SSL_CTX_get_client_CA_list(ctx) == loaded && ca_list_count(ctx) == 1);
    CHECK(SSL_CTX_add_client_CA(ctx, other) == 1);
    CHECK(SSL_CTX_get_client_CA_list(ctx) == loaded && ca_list_count(ctx) == 2);
    check_name(sk_X509_NAME_value(loaded, 1), other_root_subject, 2);

    SSL_CTX_set_client_CA_list(ctx, NULL);
    CHECK(SSL_CTX_get_client_CA_list(ctx) == NULL && ca_list_count(ctx) == -1);
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_CTX_add_client_CA(ctx, other) == 1);
    CHECK(ca_list_count(ctx) == 1);
    check_name(sk_X509_NAME_value(SSL_CTX_get_client_CA_list(ctx), 0), other_root_subject, 2);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_add_client_CA(ctx, other) == 1);
    CHECK(ca_list_count(ctx) == 1);
    SSL_CTX_free(ctx);
    X509_free(other);
}

// The most allocations one SSL_CTX_add_client_CA makes, by far.
#define CA_LIST_ALLOCATIONS_MAX 16

// One allocation fails at each place of the call in turn, for a context
// with a list and for one with none. The call then adds a whole name or
// none, with an error queued, and main counts that no block stays.
static void test_ca_list_allocation_failures(int with_list) {
    X509 *root = pem_fixture_certificate("root.pem");
    long completed = 0;
    for (long at = 0; at < CA_LIST_ALLOCATIONS_MAX; at++) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        REQUIRE(ctx != NULL);
        if (!with_list) {
            SSL_CTX_set_client_CA_list(ctx, NULL);
        }
        ERR_clear_error();
        allocations_before_failure = at;
        int added = SSL_CTX_add_client_CA(ctx, root);
        int failed_one = allocations_before_failure < 0;
        allocations_before_failure = -1;
        CHECK(added == !failed_one);
        CHECK((ERR_peek_error() != 0) == failed_one);
        // A context with no list holds none, or an empty one, after a failure.
        CHECK(ca_list_count(ctx) == added || (!with_list && ca_list_count(ctx) == -1 && !added));
        if (added) {
            check_name(sk_X509_NAME_value(SSL_CTX_get_client_CA_list(ctx), 0), test_root_subject,
                       2);
        }
        completed += added;
        SSL_CTX_free(ctx);
        ERR_clear_error();
    }
    // The last turns failed no allocation: the call makes fewer.
    CHECK(completed > 0 && completed < CA_LIST_ALLOCATIONS_MAX);
    X509_free(root);
}

// The most allocations that SSL_CTX_new makes, with space to spare.
#define CA_LIST_CONTEXT_ALLOCATIONS_MAX 8

// SSL_CTX_new makes a whole context or none. For each of its allocations
// that fails, it returns NULL with an error queued and keeps no block:
// not the context, not its store, and not its list of no name.
static void test_ca_list_of_a_context_not_made(void) {
    long made = 0;
    for (long at = 0; at < CA_LIST_CONTEXT_ALLOCATIONS_MAX; at++) {
        size_t live_before = blocks_live;
        ERR_clear_error();
        allocations_before_failure = at;
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        int failed_one = allocations_before_failure < 0;
        allocations_before_failure = -1;
        CHECK((ctx == NULL) == failed_one);
        CHECK((ERR_peek_error() != 0) == failed_one);
        // A context not made keeps no block that it took.
        CHECK(!failed_one || blocks_live == live_before);
        made += ctx != NULL;
        SSL_CTX_free(ctx);
        ERR_clear_error();
    }
    // The last turns failed no allocation: the call makes fewer.
    CHECK(made > 0 && made < CA_LIST_CONTEXT_ALLOCATIONS_MAX);
}

// SSL_CTX_add_extra_chain_cert is refused, for a certificate and for
// none, and the program keeps its certificate: main counts the blocks.
// The chain of the context's identity stays as it was.
static void test_extra_chain_certificate_refused(void) {
    X509 *other = pem_fixture_certificate("other_root.pem");
    SSL_CTX *ctx = new_server_ctx("chain.pem", "key.pem");
    ERR_clear_error();
    CHECK(SSL_CTX_add_extra_chain_cert(ctx, other) == 0);
    CHECK(ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(SSL_CTX_add_extra_chain_cert(ctx, NULL) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    CHECK(common_name_is(other, "OpenSSL API other root"));
    X509_free(other);
    SSL_CTX_free(ctx);
}

static void run_ca_list_tests(void) {
    test_ca_list_add();
    test_ca_list_add_to_each_list();
    test_ca_list_allocation_failures(1);
    test_ca_list_allocation_failures(0);
    test_ca_list_of_a_context_not_made();
    test_extra_chain_certificate_refused();
}

#endif
