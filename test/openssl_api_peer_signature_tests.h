// Tests of SSL_get_peer_signature_type_nid (openssl/tls1.h): the type of
// key that signed the peer's CertificateVerify, which curl prints for
// each connection. Included by test/openssl_api_test.c.
//
// OpenSSL 3.6.5 and 4.0.3 gave each answer here. chapulin's server signs
// with no ECDSA P-384 key, so test/openssl-api.sh holds that row: there
// OpenSSL's s_client presents a P-384 certificate to a server of the
// layer.
#ifndef OPENSSL_API_PEER_SIGNATURE_TESTS_H
#define OPENSSL_API_PEER_SIGNATURE_TESTS_H

#include <openssl/evp.h>
#include <openssl/objects.h>

#include "openssl_api_client_certificate_tests.h"

// A value that is no type of key: what a test's buffer holds before a call.
#define SIGNATURE_NOT_WRITTEN (-7)

// The type that SSL_get_peer_signature_type_nid gives for ssl, or
// SIGNATURE_NOT_WRITTEN where it returns 0. A call that returns 1 writes
// a type, one that returns 0 writes nothing, and neither queues an error.
static int signature_type_of(const SSL *ssl) {
    int type = SIGNATURE_NOT_WRITTEN;
    ERR_clear_error();
    int answered = SSL_get_peer_signature_type_nid(ssl, &type);
    CHECK(answered == 0 || answered == 1);
    CHECK((answered == 1) == (type != SIGNATURE_NOT_WRITTEN));
    CHECK(ERR_peek_error() == 0);
    return type;
}

// A client reads the type of its server's key once the handshake is
// complete, and not before. A server whose client signed nothing reads
// none. The answer stays after the close_notify.
static void test_signature_type_of_a_server(const char *chain, const char *key, int type,
                                            const char *short_name) {
    test_pair pair = {0};
    start_pair(&pair, chain, key);
    CHECK(signature_type_of(pair.client) == SIGNATURE_NOT_WRITTEN);
    CHECK(signature_type_of(pair.server) == SIGNATURE_NOT_WRITTEN);
    // One flight of the client: its handshake has started and verified nothing.
    CHECK(SSL_connect(pair.client) <= 0);
    CHECK(signature_type_of(pair.client) == SIGNATURE_NOT_WRITTEN);
    connect_pair(&pair);
    CHECK(signature_type_of(pair.client) == type);
    CHECK(signature_type_of(pair.server) == SIGNATURE_NOT_WRITTEN);
    // curl prints the type by its short name.
    CHECK(strcmp(OBJ_nid2sn(signature_type_of(pair.client)), short_name) == 0);
    (void)SSL_shutdown(pair.client);
    CHECK(signature_type_of(pair.client) == type);
    free_pair(&pair);
}

// A server reads the type of the key of a client that presented a
// certificate, while that client reads the server's.
static void test_signature_type_of_a_client(void) {
    test_pair pair = {0};
    start_presenting_pair(&pair, "client_root.pem", "client_chain.pem", "client_key.pem", 0);
    connect_pair(&pair);
    CHECK(signature_type_of(pair.server) == EVP_PKEY_EC);
    CHECK(signature_type_of(pair.client) == EVP_PKEY_EC);
    free_pair(&pair);

    start_presenting_pair(&pair, "client_rsa_root.pem", "client_rsa_chain.pem",
                          "client_rsa_key.pem", 0);
    connect_pair(&pair);
    CHECK(signature_type_of(pair.server) == EVP_PKEY_RSA_PSS);
    CHECK(signature_type_of(pair.client) == EVP_PKEY_EC);
    free_pair(&pair);

    // A server that asks, and whose client holds no certificate.
    start_asking_pair(&pair);
    SSL_set_verify(pair.server, SSL_VERIFY_PEER, NULL);
    connect_pair(&pair);
    CHECK(signature_type_of(pair.server) == SIGNATURE_NOT_WRITTEN);
    CHECK(signature_type_of(pair.client) == EVP_PKEY_EC);
    free_pair(&pair);
}

// A ticket authenticates a resumed session, so neither side read a
// signature. The answer is the connection's: the handshake before it,
// under the same contexts, gave the server's type.
static void test_signature_type_of_a_resumed_session(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    connect_pair(&pair);
    CHECK(signature_type_of(pair.client) == EVP_PKEY_EC);
    SSL_free(pair.client);
    SSL_free(pair.server);
    join_pair(&pair, 0);
    SSL_SESSION *session = session_of_pair(&pair);

    join_pair(&pair, 0);
    CHECK(SSL_set_session(pair.client, session) == 1);
    connect_pair(&pair);
    CHECK(SSL_session_reused(pair.client) == 1 && SSL_session_reused(pair.server) == 1);
    CHECK(signature_type_of(pair.client) == SIGNATURE_NOT_WRITTEN);
    CHECK(signature_type_of(pair.server) == SIGNATURE_NOT_WRITTEN);
    SSL_SESSION_free(session);
    free_pair(&pair);
}

// A handshake that failed gives no type, on either side.
static void test_signature_type_of_a_failed_handshake(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(set_host(pair.client, "wrong.example.test") == 1);
    CHECK(handshake_pair(&pair, &client_result, &server_result) == 0);
    CHECK(signature_type_of(pair.client) == SIGNATURE_NOT_WRITTEN);
    CHECK(signature_type_of(pair.server) == SIGNATURE_NOT_WRITTEN);
    free_pair(&pair);
}

// No SSL gives no type, as with OpenSSL. No buffer gives 0, where
// OpenSSL's program stops.
static void test_signature_type_null_arguments(void) {
    test_pair pair = {0};
    CHECK(signature_type_of(NULL) == SIGNATURE_NOT_WRITTEN);
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    ERR_clear_error();
    CHECK(SSL_get_peer_signature_type_nid(pair.client, NULL) == 0);
    CHECK(ERR_peek_error() == 0);
    CHECK(signature_type_of(pair.client) == EVP_PKEY_EC);
    free_pair(&pair);
}

static void run_peer_signature_tests(void) {
    CHECK(EVP_PKEY_EC == NID_X9_62_id_ecPublicKey && EVP_PKEY_RSA_PSS == NID_rsassaPss);
    test_signature_type_of_a_server("chain.pem", "key.pem", EVP_PKEY_EC, "id-ecPublicKey");
    test_signature_type_of_a_server("rsa_chain.pem", "rsa_key.pem", EVP_PKEY_RSA_PSS, "RSASSA-PSS");
    test_signature_type_of_a_client();
    test_signature_type_of_a_resumed_session();
    test_signature_type_of_a_failed_handshake();
    test_signature_type_null_arguments();
}

#endif
