// Tests of the OpenSSL API that run no handshake: memory, the error
// queue, the BIO kinds and the settings a context takes.
#ifndef OPENSSL_API_BASICS_TESTS_H
#define OPENSSL_API_BASICS_TESTS_H

#include "openssl_api_test.h"

static void test_version(void) {
    CHECK(OPENSSL_VERSION_MAJOR == CH_OPENSSL_API);
    CHECK(OpenSSL_version_num() == (unsigned long)OPENSSL_VERSION_NUMBER);
    CHECK(OPENSSL_version_major() == (unsigned int)CH_OPENSSL_API);
    CHECK(strstr(OpenSSL_version(OPENSSL_VERSION), "chapulin") != NULL);
    CHECK(OPENSSL_init_ssl(0, NULL) == 1);
    CHECK(SSL_library_init() == 1);
}

static void test_error_queue(void) {
    ERR_clear_error();
    CHECK(ERR_get_error() == 0);
    // A call that fails queues a code the program can read and print.
    CHECK(SSL_CTX_new(NULL) == NULL);
    unsigned long code = ERR_peek_error();
    CHECK(ERR_GET_LIB(code) == ERR_LIB_SSL);
    CHECK(ERR_GET_REASON(code) == SSL_R_NULL_SSL_METHOD_PASSED);
    CHECK(ERR_peek_last_error() == code);
    char text[256];
    ERR_error_string_n(code, text, sizeof text);
    CHECK(strstr(text, "SSL routines") != NULL);
    CHECK(strstr(text, "null ssl method passed") != NULL);
    CHECK(ERR_get_error() == code);
    CHECK(ERR_get_error() == 0);
    // The queue holds 16 codes and drops the oldest for a newer one.
    for (int i = 0; i < 20; i++) {
        CHECK(SSL_CTX_new(NULL) == NULL);
    }
    int held = 0;
    while (ERR_get_error() != 0) {
        held++;
    }
    CHECK(held == 16);
}

// A memory BIO that a program writes and reads in turns, and never
// empties: each round leaves one byte. The bytes arrive in order, and the
// storage stays near the bytes held, because a write first moves them to
// the front.
static void test_memory_bio_stays_small(void) {
    BIO *bio = BIO_new(BIO_s_mem());
    char round[100];
    int in_order = 1;
    REQUIRE(bio != NULL);
    CHECK(BIO_write(bio, "x", 1) == 1);
    allocation_largest = 0;
    for (int i = 0; i < 2000 && in_order; i++) {
        char expected_first = i == 0 ? 'x' : (char)(i - 1);
        memset(round, (char)i, sizeof round);
        in_order = BIO_write(bio, round, sizeof round) == (int)sizeof round &&
                   BIO_read(bio, round, sizeof round) == (int)sizeof round &&
                   round[0] == expected_first && round[1] == (char)i;
    }
    CHECK(in_order);
    CHECK(BIO_pending(bio) == 1);
    CHECK(allocation_largest <= 1024);
    CHECK(BIO_free(bio) == 1);
}

static void test_memory_bio(void) {
    BIO *bio = BIO_new(BIO_s_mem());
    char out[16];
    REQUIRE(bio != NULL);
    CHECK(BIO_read(bio, out, sizeof out) == -1);
    CHECK(BIO_should_retry(bio) != 0);
    CHECK(BIO_write(bio, "abcdef", 6) == 6);
    CHECK(BIO_pending(bio) == 6);
    CHECK(BIO_read(bio, out, 4) == 4 && memcmp(out, "abcd", 4) == 0);
    CHECK(BIO_read(bio, out, sizeof out) == 2 && memcmp(out, "ef", 2) == 0);
    CHECK(BIO_eof(bio) == 1);
    CHECK(BIO_free(bio) == 1);
    // A BIO over the caller's bytes reads them and takes no write.
    bio = BIO_new_mem_buf("xyz", -1);
    CHECK(bio != NULL && BIO_pending(bio) == 3);
    CHECK(BIO_write(bio, "a", 1) == -1);
    CHECK(BIO_read(bio, out, sizeof out) == 3);
    CHECK(BIO_read(bio, out, sizeof out) == 0);
    CHECK(BIO_free(bio) == 1);
    ERR_clear_error();
}

static void test_pair_bio(void) {
    BIO *left = NULL;
    BIO *right = NULL;
    char out[8];
    CHECK(BIO_new_bio_pair(&left, 4, &right, 4) == 1);
    CHECK(BIO_read(right, out, sizeof out) == -1 && BIO_should_read(right) != 0);
    // A half holds 4 bytes: a longer write takes 4, and the next takes none.
    CHECK(BIO_write(left, "123456", 6) == 4);
    CHECK(BIO_write(left, "56", 2) == -1 && BIO_should_write(left) != 0);
    CHECK(BIO_ctrl_pending(right) == 4 && BIO_ctrl_wpending(left) == 4);
    CHECK(BIO_read(right, out, 3) == 3 && memcmp(out, "123", 3) == 0);
    // The ring wraps: two more bytes go in behind the one that is left.
    CHECK(BIO_write(left, "56", 2) == 2);
    CHECK(BIO_read(right, out, sizeof out) == 3 && memcmp(out, "456", 3) == 0);
    // A half that closed its writes ends its peer's input.
    CHECK(BIO_shutdown_wr(left) == 1);
    CHECK(BIO_read(right, out, sizeof out) == 0 && BIO_should_retry(right) == 0);
    CHECK(BIO_free(left) == 1);
    CHECK(BIO_write(right, "x", 1) == -1);
    CHECK(BIO_free(right) == 1);
    ERR_clear_error();
}

static void test_versions(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    REQUIRE(ctx != NULL);
    // A floor at or under TLS 1.3 holds, and a ceiling under it does not.
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1);
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1);
    CHECK(SSL_CTX_get_min_proto_version(ctx) == TLS1_3_VERSION);
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1);
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) == 0);
    CHECK(SSL_CTX_get_max_proto_version(ctx) == TLS1_3_VERSION);
    CHECK(SSL_CTX_set_min_proto_version(ctx, 0x0305) == 0);
    CHECK(SSL_CTX_set_min_proto_version(ctx, 0) == 1);
    // OpenSSL 4 refuses SSL 3.0 as a bound, and OpenSSL 3 takes it.
    CHECK(SSL_CTX_set_min_proto_version(ctx, SSL3_VERSION) == (CH_OPENSSL_API >= 4 ? 0 : 1));
    SSL_CTX_free(ctx);
    ERR_clear_error();
}

static void test_alpn_and_suites(void) {
    static const unsigned char two[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    static const unsigned char twice[] = {2, 'h', '2', 2, 'h', '2'};
    static const unsigned char cut[] = {5, 'h', '2'};
    static const unsigned char empty_name[] = {0};
    unsigned char nine[9 * 2];
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    REQUIRE(ctx != NULL);
    // SSL_CTX_set_alpn_protos returns 0 for a list it took.
    CHECK(SSL_CTX_set_alpn_protos(ctx, two, sizeof two) == 0);
    CHECK(SSL_CTX_set_alpn_protos(ctx, twice, sizeof twice) == 1);
    CHECK(SSL_CTX_set_alpn_protos(ctx, cut, sizeof cut) == 1);
    CHECK(SSL_CTX_set_alpn_protos(ctx, empty_name, sizeof empty_name) == 1);
    for (size_t i = 0; i < 9; i++) {
        nine[2 * i] = 1;
        nine[2 * i + 1] = (unsigned char)('a' + i);
    }
    CHECK(SSL_CTX_set_alpn_protos(ctx, nine, 8 * 2) == 0);
    CHECK(SSL_CTX_set_alpn_protos(ctx, nine, sizeof nine) == 1);
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256") ==
          1);
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256") == 0);
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_CCM_SHA256") == 0);
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:") == 0);
    CHECK(SSL_CTX_set_ciphersuites(ctx, "") == 0);
    CHECK(SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL") == 1);
    SSL_CTX_free(ctx);
    ERR_clear_error();
}

static void test_context_settings(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK((SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET) != 0);
    CHECK((SSL_CTX_clear_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET) == 0);
    CHECK((SSL_CTX_get_mode(ctx) & SSL_MODE_AUTO_RETRY) != 0);
    CHECK((SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE) & SSL_MODE_ENABLE_PARTIAL_WRITE) !=
          0);
    CHECK(SSL_CTX_get_verify_mode(ctx) == SSL_VERIFY_NONE);
    CHECK(SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF) == SSL_SESS_CACHE_SERVER);
    CHECK(SSL_CTX_get_timeout(ctx) == 604800);
    CHECK(SSL_CTX_set_timeout(ctx, 3600) == 604800);
    CHECK(SSL_CTX_check_private_key(ctx) == 0);
    // A file that is no PEM chain, a key before its chain, and DER.
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("key.pem")) == 0);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture("key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(SSL_CTX_use_certificate_file(ctx, fixture("chain.pem"), SSL_FILETYPE_ASN1) == 0);
    // A key that is not the certificate's is refused.
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("chain.pem")) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture("rsa_key.pem"), SSL_FILETYPE_PEM) == 0);
    CHECK(SSL_CTX_check_private_key(ctx) == 0);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture("key.pem"), SSL_FILETYPE_PEM) == 1);
    CHECK(SSL_CTX_check_private_key(ctx) == 1);
    CHECK(SSL_CTX_load_verify_locations(ctx, NULL, NULL) == 0);
    CHECK(SSL_CTX_load_verify_file(ctx, fixture("missing.pem")) == 0);
    CHECK(SSL_CTX_load_verify_file(ctx, fixture("key.pem")) == 0);
    CHECK(SSL_CTX_load_verify_dir(ctx, fixture("roots_directory")) == 1);
    SSL_CTX_free(ctx);
    ERR_clear_error();
}

static void run_basics_tests(void) {
    test_version();
    test_error_queue();
    test_memory_bio();
    test_memory_bio_stays_small();
    test_pair_bio();
    test_versions();
    test_alpn_and_suites();
    test_context_settings();
}

#endif
