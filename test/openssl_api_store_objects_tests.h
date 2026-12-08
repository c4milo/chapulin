// Tests of the store's calls that Seastar makes, in the OpenSSL API
// (docs/openssl.md, "A store's objects, callback and parameters"): the
// objects of a store, the callback of a store, the flags that
// X509_STORE_set1_param gives a store, and a revocation list read from
// DER. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_STORE_OBJECTS_TESTS_H
#define OPENSSL_API_STORE_OBJECTS_TESTS_H

#include <openssl/x509_vfy.h>

#include "openssl_api_crl_tests.h"
#include "openssl_api_key_tests.h"
#include "openssl_api_pem_tests.h"
#include "openssl_api_store_tests.h"
#include "openssl_api_verify_tests.h"

// Room for crl_list.der and one byte more.
#define CRL_DER_LEN_MAX 512

// OpenSSL 4 marks X509_STORE_get0_objects deprecated and still has it,
// so the tests call it at both lines through this one function, with
// that warning off.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static STACK_OF(X509_OBJECT) * store_objects(X509_STORE *store) {
    return X509_STORE_get0_objects(store);
}
#pragma GCC diagnostic pop

// Requires the object at index of objects to be a root that holds the
// certificate of the fixture name.
static void expect_root_object(STACK_OF(X509_OBJECT) * objects, int index, const char *name) {
    const X509_OBJECT *object = sk_X509_OBJECT_value(objects, index);
    REQUIRE(object != NULL);
    CHECK(X509_OBJECT_get_type(object) == X509_LU_X509);
    CHECK(X509_OBJECT_get0_X509_CRL(object) == NULL);
    X509 *expected = pem_fixture_certificate(name);
    const X509 *held = X509_OBJECT_get0_X509(object);
    CHECK(held != NULL && pem_same_bytes(held, expected));
    X509_free(expected);
}

// An empty store gives an empty stack. Each call gives the same stack,
// and the roots and the lists that the store took since the last call
// join it. A root that the store holds already adds no object.
static void test_store_objects(void) {
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    ERR_clear_error();
    STACK_OF(X509_OBJECT) *objects = store_objects(store);
    REQUIRE(objects != NULL);
    CHECK(sk_X509_OBJECT_num(objects) == 0);
    CHECK(X509_STORE_load_file(store, fixture("root.pem")) == 1);
    CHECK(X509_STORE_load_file(store, fixture("crl_list.pem")) == 1);
    CHECK(store_objects(store) == objects);
    REQUIRE(sk_X509_OBJECT_num(objects) == 2);
    expect_root_object(objects, 0, "root.pem");
    const X509_OBJECT *list = sk_X509_OBJECT_value(objects, 1);
    CHECK(X509_OBJECT_get_type(list) == X509_LU_CRL);
    CHECK(X509_OBJECT_get0_X509(list) == NULL && X509_OBJECT_get0_X509_CRL(list) != NULL);
    CHECK(X509_OBJECT_get0_X509(NULL) == NULL && X509_OBJECT_get0_X509_CRL(NULL) == NULL);
    CHECK(X509_STORE_load_file(store, fixture("root.pem")) == 1);
    CHECK(X509_STORE_load_file(store, fixture("other_root.pem")) == 1);
    CHECK(X509_STORE_load_file(store, fixture("revocation_list.pem")) == 1);
    CHECK(store_objects(store) == objects);
    REQUIRE(sk_X509_OBJECT_num(objects) == 4);
    expect_root_object(objects, 2, "other_root.pem");
    CHECK(X509_OBJECT_get_type(sk_X509_OBJECT_value(objects, 3)) == X509_LU_CRL);
    CHECK(ERR_peek_error() == 0);
    // A store that a session started on gives its objects too.
    test_pair pair = {0};
    pair.client_ctx = new_store_client_ctx(store);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(store_objects(store) == objects && sk_X509_OBJECT_num(objects) == 4);
    free_pair(&pair);
    X509_STORE_free(store);
}

// What the store's callback of these tests heard, and what it answers.
static struct {
    int calls;
    int ok;              // the verdict the last call heard
    X509_STORE *store;   // X509_STORE_CTX_get0_store at that call
    int had_certificate; // 1 when X509_STORE_CTX_get_current_cert gave one
    int answer;          // what the callback returns, or -1 to return what it heard
} store_heard;

static int store_callback(int preverify_ok, X509_STORE_CTX *x509_ctx) {
    store_heard.calls++;
    store_heard.ok = preverify_ok;
    store_heard.store = X509_STORE_CTX_get0_store(x509_ctx);
    store_heard.had_certificate = X509_STORE_CTX_get_current_cert(x509_ctx) != NULL;
    return store_heard.answer < 0 ? preverify_ok : store_heard.answer;
}

// Starts a pair whose client's context has no callback, and whose store
// holds store_callback, which answers answer.
static void start_pair_with_store_callback(test_pair *pair, int answer) {
    memset(&store_heard, 0, sizeof store_heard);
    store_heard.answer = answer;
    pair->client_ctx = new_client_ctx("root.pem");
    pair->server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE_set_verify_cb_func(SSL_CTX_get_cert_store(pair->client_ctx), store_callback);
    join_pair(pair, 0);
}

// A client whose SSL has no callback calls its store's, as Seastar's
// client does, and the callback reads the store from its context.
static void test_store_callback_hears_the_server(void) {
    test_pair pair = {0};
    start_pair_with_store_callback(&pair, -1);
    connect_pair(&pair);
    CHECK(store_heard.calls == 1 && store_heard.ok == 1 && store_heard.had_certificate);
    CHECK(store_heard.store == SSL_CTX_get_cert_store(pair.client_ctx));
    free_pair(&pair);
    // A server that chapulin refused: the callback hears it and cannot
    // rescue it.
    start_pair_with_store_callback(&pair, 1);
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    CHECK(store_heard.calls == 1 && store_heard.ok == 0 && !store_heard.had_certificate);
    free_pair(&pair);
    // A callback that answers 0 refuses a server that chapulin verified.
    int client_result = 0;
    int server_result = 0;
    start_pair_with_store_callback(&pair, 0);
    CHECK(handshake_pair(&pair, &client_result, &server_result) == 0);
    CHECK(store_heard.calls == 1 && store_heard.ok == 1);
    CHECK(client_result <= 0 && SSL_get_error(pair.client, client_result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_ERR_UNSPECIFIED);
    ERR_clear_error();
    free_pair(&pair);
}

// The SSL's callback comes first, and the store's then hears nothing. A
// NULL callback takes the store's away.
static void test_store_callback_comes_second(void) {
    test_pair pair = {0};
    start_pair_with_store_callback(&pair, 0);
    memset(&heard, 0, sizeof heard);
    heard.answer = -1;
    SSL_set_verify(pair.client, SSL_VERIFY_PEER, recording_callback);
    connect_pair(&pair);
    CHECK(heard.calls == 1 && store_heard.calls == 0);
    free_pair(&pair);
    start_pair_with_store_callback(&pair, 0);
    X509_STORE_set_verify_cb(SSL_CTX_get_cert_store(pair.client_ctx), NULL);
    connect_pair(&pair);
    CHECK(store_heard.calls == 0);
    free_pair(&pair);
}

// X509_VERIFY_PARAM_free and X509_STORE_CTX_free take NULL, and
// X509_STORE_set1_param takes no parameters and sets nothing.
static void test_verify_params_null(void) {
    X509_VERIFY_PARAM_free(NULL);
    X509_STORE_CTX_free(NULL);
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(X509_STORE_set1_param(SSL_CTX_get_cert_store(pair.client_ctx), NULL) == 1);
    connect_pair(&pair);
    free_pair(&pair);
}

// Parameters of the two flags of a revocation list check, as Seastar sets
// them, reach the store: chapulin's client checks no list, so the client
// then refuses before it sends a byte.
static void test_verify_params_reach_the_store(void) {
    test_pair pair = {0};
    X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
    REQUIRE(param != NULL);
    CHECK(X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_CRL_CHECK) == 1);
    CHECK(X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_CRL_CHECK_ALL) == 1);
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(pair.client_ctx);
    CHECK(X509_STORE_load_locations(store, fixture("crl_list.pem"), NULL) == 1);
    CHECK(X509_STORE_set1_param(store, param) == 1);
    X509_VERIFY_PARAM_free(param);
    CHECK(ERR_peek_error() == 0);
    join_pair(&pair, 0);
    CHECK(SSL_connect(pair.client) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(pair.server)) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// A flag that chapulin does not take is refused when it is set, and
// parameters that hold the refusal make the store refuse each connection,
// as a refused X509_STORE_set_flags does.
static void test_verify_params_refused(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
    REQUIRE(param != NULL);
    CHECK(X509_VERIFY_PARAM_set_flags(param, OPENSSL_X509_STRICT_FLAG) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(X509_STORE_set1_param(SSL_CTX_get_cert_store(pair.server_ctx), param) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    X509_VERIFY_PARAM_free(param);
    ERR_clear_error();
    join_pair(&pair, 0);
    CHECK(!handshake_pair(&pair, &client_result, &server_result));
    CHECK(server_result == -1 && SSL_get_error(pair.server, server_result) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_INVALID_CONFIG);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(pair.client)) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// A list in DER, which a store then takes, as Seastar reads one. A list
// read over an earlier one replaces it.
static void test_crl_from_der(void) {
    BIO *bio = pem_file_bio("crl_list.der");
    X509_CRL *crl = d2i_X509_CRL_bio(bio, NULL);
    BIO_free(bio);
    REQUIRE(crl != NULL);
    bio = pem_file_bio("crl_list.der");
    X509_CRL *held = crl;
    CHECK(d2i_X509_CRL_bio(bio, &held) == held && held != crl && held != NULL);
    BIO_free(bio);
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    CHECK(X509_STORE_add_crl(store, held) == 1);
    const STACK_OF(X509_OBJECT) *objects = store_objects(store);
    CHECK(sk_X509_OBJECT_num(objects) == 1);
    CHECK(X509_OBJECT_get_type(sk_X509_OBJECT_value(objects, 0)) == X509_LU_CRL);
    X509_CRL_free(held);
    X509_STORE_free(store);
    CHECK(ERR_peek_error() == 0);
}

// What d2i_X509_CRL_bio refuses: a list in PEM, a certificate, no byte,
// a list with one byte after it, and no BIO. A refusal leaves the list
// that the second argument points at as it was.
static void test_crl_from_der_refused(void) {
    static const unsigned char tail[] = {0x00};
    unsigned char der[CRL_DER_LEN_MAX];
    size_t der_len = key_fixture_bytes("crl_list.der", der, sizeof der - 1);
    REQUIRE(der_len > 0);
    der[der_len] = tail[0];
    BIO *bio = pem_file_bio("crl_list.der");
    X509_CRL *kept = d2i_X509_CRL_bio(bio, NULL);
    BIO_free(bio);
    REQUIRE(kept != NULL);
    X509_CRL *held = kept;
    const char *refused[] = {"crl_list.pem", "keys_chain.der"};
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        bio = pem_file_bio(refused[i]);
        CHECK(d2i_X509_CRL_bio(bio, &held) == NULL && held == kept);
        CHECK(ERR_peek_error() != 0);
        ERR_clear_error();
        BIO_free(bio);
    }
    bio = BIO_new_mem_buf(der, (int)der_len + 1);
    REQUIRE(bio != NULL);
    CHECK(d2i_X509_CRL_bio(bio, &held) == NULL && held == kept);
    BIO_free(bio);
    bio = BIO_new_mem_buf(der, 0);
    REQUIRE(bio != NULL);
    CHECK(d2i_X509_CRL_bio(bio, &held) == NULL && held == kept);
    BIO_free(bio);
    CHECK(d2i_X509_CRL_bio(NULL, &held) == NULL && held == kept);
    ERR_clear_error();
    X509_CRL_free(kept);
}

static void run_store_objects_tests(void) {
    test_store_objects();
    test_store_callback_hears_the_server();
    test_store_callback_comes_second();
    test_verify_params_null();
    test_verify_params_reach_the_store();
    test_verify_params_refused();
    test_crl_from_der();
    test_crl_from_der_refused();
}

#endif
