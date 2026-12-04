// The certificate of a client's server (openssl/ssl.h,
// SSL_get1_peer_certificate; openssl/x509.h): what a client reads after
// a handshake, after one that a ticket resumed and after one that
// failed, and what each call of an X509 gives. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_PEER_TESTS_H
#define OPENSSL_API_PEER_TESTS_H

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "openssl_api_test.h"

// The longest certificate a fixture holds, in DER and in PEM.
#define FIXTURE_DER_MAX 2048
#define FIXTURE_PEM_MAX 4096

// The value of one base64 character, or -1 for any other byte.
static int base64_value(char ch) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *at = ch != '\0' ? strchr(alphabet, ch) : NULL;
    return at != NULL ? (int)(at - alphabet) : -1;
}

// Decodes the base64 text between two places of a PEM file, and passes
// over each byte that is no base64 character: the line ends and the
// padding. Returns the bytes written.
static size_t base64_decode(const char *text, const char *end, unsigned char *out, size_t cap) {
    size_t len = 0;
    unsigned int bits = 0;
    int held = 0;
    for (const char *p = text; p < end; p++) {
        int value = base64_value(*p);
        if (value < 0) {
            continue;
        }
        bits = (bits << 6) | (unsigned int)value;
        held += 6;
        if (held >= 8 && len < cap) {
            held -= 8;
            out[len++] = (unsigned char)(bits >> held);
        }
    }
    return len;
}

// The first certificate of a PEM fixture, in DER. Returns its length, or
// 0 for a file this cannot read.
static size_t fixture_der(const char *name, unsigned char *der, size_t cap) {
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static char pem[FIXTURE_PEM_MAX];
    FILE *file = fopen(fixture(name), "rb");
    if (file == NULL) {
        return 0;
    }
    size_t pem_len = fread(pem, 1, sizeof pem - 1, file);
    (void)fclose(file);
    pem[pem_len] = '\0';
    const char *body = strstr(pem, begin);
    const char *end = body != NULL ? strstr(body, "-----END") : NULL;
    if (end == NULL) {
        return 0;
    }
    return base64_decode(body + sizeof begin - 1, end, der, cap);
}

// Whether an X509 holds the len bytes at der, through each form of
// i2d_X509.
static void check_der(const X509 *x, const unsigned char *der, size_t len) {
    unsigned char written[FIXTURE_DER_MAX + 1];
    unsigned char *at = written;
    unsigned char *allocated = NULL;
    REQUIRE(len != 0 && len <= FIXTURE_DER_MAX);
    CHECK(i2d_X509(x, NULL) == (int)len);
    written[len] = 0x5a;
    CHECK(i2d_X509(x, &at) == (int)len);
    CHECK(at == written + len && written[len] == 0x5a && memcmp(written, der, len) == 0);
    CHECK(i2d_X509(x, &allocated) == (int)len);
    REQUIRE(allocated != NULL);
    CHECK(memcmp(allocated, der, len) == 0);
    OPENSSL_free(allocated);
    CHECK(i2d_X509(NULL, NULL) < 0);
}

// A client reads the leaf it verified, and keeps it past the SSL. A
// server reads none, and no side reads one before its handshake.
static void test_peer_certificate(const char *chain, const char *key) {
    static unsigned char der[FIXTURE_DER_MAX];
    test_pair pair = {0};
    size_t der_len = fixture_der(chain, der, sizeof der);
    start_pair(&pair, chain, key);
    CHECK(SSL_get0_peer_certificate(pair.client) == NULL);
    CHECK(SSL_get1_peer_certificate(pair.client) == NULL);
    connect_pair(&pair);
    const X509 *own = SSL_get0_peer_certificate(pair.client);
    X509 *kept = SSL_get_peer_certificate(pair.client);
    REQUIRE(own != NULL && kept == own);
    check_der(own, der, der_len);
    CHECK(SSL_get0_peer_certificate(pair.server) == NULL);
    CHECK(SSL_get1_peer_certificate(pair.server) == NULL);
    CHECK(X509_up_ref(kept) == 1);
    X509_free(kept);
    free_pair(&pair);
    // The caller's reference outlives the connection and its context.
    check_der(kept, der, der_len);
    X509_free(kept);
    X509_free(NULL);
}

// X509_digest hashes the certificate's DER, under a digest the layer has.
static void test_digest(void) {
    static unsigned char der[FIXTURE_DER_MAX];
    unsigned char want[EVP_MAX_MD_SIZE];
    unsigned char got[EVP_MAX_MD_SIZE + 1];
    unsigned int want_len = 0;
    unsigned int got_len = 0;
    test_pair pair = {0};
    size_t der_len = fixture_der("chain.pem", der, sizeof der);
    start_pair(&pair, "chain.pem", "key.pem");
    connect_pair(&pair);
    const X509 *leaf = SSL_get0_peer_certificate(pair.client);
    REQUIRE(leaf != NULL);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    REQUIRE(ctx != NULL);
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha384(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, der, der_len) == 1);
    CHECK(EVP_DigestFinal_ex(ctx, want, &want_len) == 1 && want_len == 48);
    EVP_MD_CTX_free(ctx);
    got[48] = 0x5a;
    CHECK(X509_digest(leaf, EVP_sha384(), got, &got_len) == 1);
    CHECK(got_len == 48 && got[48] == 0x5a && memcmp(got, want, 48) == 0);
    CHECK(X509_digest(leaf, EVP_sha256(), got, NULL) == 1);
    // chapulin has no MD5, so the digest fails as its init does.
    CHECK(X509_digest(leaf, EVP_md5(), got, &got_len) == 0);
    ERR_clear_error();
    free_pair(&pair);
}

// A connection that a ticket resumed read no certificate. It reports the
// one of the handshake that gave the ticket, through the session.
static void test_resumed_peer_certificate(void) {
    static unsigned char der[FIXTURE_DER_MAX];
    test_pair pair = {0};
    unsigned char out[4];
    size_t der_len = fixture_der("chain.pem", der, sizeof der);
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    (void)SSL_CTX_set_session_cache_mode(pair.client_ctx, SSL_SESS_CACHE_CLIENT);
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_write(pair.server, "t", 1) == 1);
    CHECK(SSL_read(pair.client, out, sizeof out) == 1);
    SSL_SESSION *session = SSL_get1_session(pair.client);
    REQUIRE(session != NULL);
    // A client that sent its close_notify leaves its session resumable,
    // as OpenSSL's does (docs/openssl.md, "Session export").
    (void)SSL_shutdown(pair.client);
    SSL_free(pair.client);
    SSL_free(pair.server);
    join_pair(&pair, 0);
    CHECK(SSL_set_session(pair.client, session) == 1);
    SSL_SESSION_free(session);
    CHECK(SSL_get0_peer_certificate(pair.client) == NULL);
    connect_pair(&pair);
    CHECK(SSL_session_reused(pair.client) == 1);
    const X509 *leaf = SSL_get0_peer_certificate(pair.client);
    REQUIRE(leaf != NULL);
    check_der(leaf, der, der_len);
    free_pair(&pair);
}

// A client that refused its server holds no certificate of it.
static void test_refused_peer_certificate(void) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    pair.client_ctx = new_client_ctx("other_root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    CHECK(!handshake_pair(&pair, &client_result, &server_result));
    CHECK(client_result != 1 && SSL_get_verify_result(pair.client) != X509_V_OK);
    CHECK(SSL_get0_peer_certificate(pair.client) == NULL);
    CHECK(SSL_get1_peer_certificate(pair.client) == NULL);
    ERR_clear_error();
    free_pair(&pair);
}

// The most allocations one connection of the pair makes, by far.
#define PAIR_ALLOCATIONS_MAX 64

// One allocation fails at each place of a connection in turn. The
// connection then fails or completes, no call reads through a NULL
// pointer, and a client that completed holds its server's certificate.
static void test_allocation_failures(void) {
    long completed = 0;
    for (long at = 0; at < PAIR_ALLOCATIONS_MAX; at++) {
        test_pair pair = {0};
        int client_result = 0;
        int server_result = 0;
        pair.client_ctx = new_client_ctx("root.pem");
        pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
        allocations_before_failure = at;
        BIO *client_bio = NULL;
        BIO *server_bio = NULL;
        pair.client = SSL_new(pair.client_ctx);
        pair.server = SSL_new(pair.server_ctx);
        int joined = pair.client != NULL && pair.server != NULL &&
                     BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1;
        if (joined) {
            SSL_set_bio(pair.client, client_bio, client_bio);
            SSL_set_bio(pair.server, server_bio, server_bio);
            (void)set_host(pair.client, TEST_HOST);
            if (handshake_pair(&pair, &client_result, &server_result)) {
                CHECK(SSL_get0_peer_certificate(pair.client) != NULL);
                completed += allocations_before_failure >= 0;
            }
        }
        allocations_before_failure = -1;
        ERR_clear_error();
        free_pair(&pair);
    }
    // The last turns failed no allocation: a connection makes fewer.
    CHECK(completed > 0);
}

static void run_peer_tests(void) {
    test_peer_certificate("chain.pem", "key.pem");
    test_peer_certificate("rsa_chain.pem", "rsa_key.pem");
    test_digest();
    test_resumed_peer_certificate();
    test_refused_peer_certificate();
    test_allocation_failures();
}

#endif
