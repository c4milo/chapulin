// Tests of the digest calls that Seastar names: a digest by its name, one
// digest in one call, and a block of bytes as base64 text
// (docs/openssl.md, "Digests and HMAC"; docs/decisions.md 300). The
// base64 vectors are RFC 4648 section 10's. Included by
// test/openssl_api_test.c after openssl_api_digest_tests.h, whose
// vectors and helpers these tests read.
#ifndef OPENSSL_API_FETCH_TESTS_H
#define OPENSSL_API_FETCH_TESTS_H

#include <limits.h>

#include <openssl/evp.h>

#include "openssl_api_test.h"

// The base64 text of SHA-256 and of SHA-512 over "abc".
#define ABC_SHA256_BASE64 "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
#define ABC_SHA512_BASE64                                                                          \
    "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw=="
// The longest input whose base64 text is at most INT_MAX bytes long: its
// text is 2,147,483,644 bytes, and one byte more makes 2,147,483,648.
#define BASE64_INPUT_LEN_MAX 1610612733

// 1 when the digest that EVP_MD_fetch gives for name hashes "abc" to hex,
// through EVP_Digest, and EVP_MD_free takes it.
static int fetched_digest_is(const char *name, const char *hex) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    if (md == NULL) {
        return 0;
    }
    int ok = EVP_Digest("abc", 3, out, &out_len, md, NULL) == 1 &&
             out_len == (unsigned int)EVP_MD_get_size(md) && is_hex(out, out_len, hex);
    EVP_MD_free(md);
    return ok;
}

static void test_fetch_names(void) {
    static const char *const sha256[] = {"SHA2-256", "SHA-256", "SHA256", "sha256"};
    static const char *const sha384[] = {"SHA2-384", "SHA-384", "SHA384", "sha2-384"};
    static const char *const sha512[] = {"SHA2-512", "SHA-512", "SHA512", "Sha-512"};
    static const char *const sha512_256[] = {"SHA2-512/256", "SHA-512/256", "SHA512-256",
                                             "sha512-256"};
    for (size_t i = 0; i < sizeof sha256 / sizeof sha256[0]; i++) {
        CHECK(fetched_digest_is(sha256[i], ABC_SHA256));
        CHECK(fetched_digest_is(sha384[i], ABC_SHA384));
        CHECK(fetched_digest_is(sha512[i], ABC_SHA512));
        CHECK(fetched_digest_is(sha512_256[i], ABC_SHA512_256));
    }
    // Properties of no word ask for nothing.
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA256", "");
    CHECK(md != NULL && EVP_MD_get_size(md) == 32);
    EVP_MD_free(md);
    EVP_MD_free(NULL);
}

// 1 when EVP_MD_fetch refuses name under ctx and properties, with reason
// the last error queued.
static int fetch_refused(OSSL_LIB_CTX *ctx, const char *name, const char *properties, int reason) {
    ERR_clear_error();
    const EVP_MD *md = EVP_MD_fetch(ctx, name, properties);
    int refused = md == NULL && last_error_is(reason);
    ERR_clear_error();
    return refused;
}

// chapulin has no MD5, SHA-1 or SHA-224, so no name gives one of them
// (docs/decisions.md 300). Seastar's WebSocket server fetches "SHA1",
// reads the NULL, and fails its handshake.
static void test_fetch_refused(void) {
    static const char *const lacked[] = {
        "SHA1",   "SHA-1",    "sha1",    "SSL3-SHA1",    "MD5",      "md5", "SSL3-MD5",
        "SHA224", "SHA2-224", "SHA-224", "SHA2-512/224", "SHA3-256", "",    "SHA256 "};
    for (size_t i = 0; i < sizeof lacked / sizeof lacked[0]; i++) {
        CHECK(fetch_refused(NULL, lacked[i], NULL, ERR_R_UNSUPPORTED));
    }
    CHECK(fetch_refused(NULL, NULL, NULL, ERR_R_PASSED_NULL_PARAMETER));
    // The layer has no provider and no library context to honor them.
    CHECK(fetch_refused(NULL, "SHA256", "fips=yes", ERR_R_UNSUPPORTED));
    CHECK(fetch_refused(NULL, "SHA256", "provider=default", ERR_R_UNSUPPORTED));
    static int not_a_context;
    CHECK(fetch_refused((OSSL_LIB_CTX *)&not_a_context, "SHA256", NULL, ERR_R_UNSUPPORTED));
}

// One digest in one call keeps no allocation, writes no length where
// size is NULL, and fails as EVP_DigestInit_ex fails.
static void test_one_call_digest(void) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    size_t live = blocks_live;
    CHECK(EVP_Digest("abc", 3, out, NULL, EVP_sha384(), NULL) == 1);
    CHECK(is_hex(out, 48, ABC_SHA384));
    CHECK(EVP_Digest(NULL, 0, out, &out_len, EVP_sha256(), NULL) == 1);
    CHECK(out_len == 32 && is_hex(out, out_len, EMPTY_SHA256));
    CHECK(EVP_Digest(TWO_BLOCKS, strlen(TWO_BLOCKS), out, &out_len, EVP_sha256(), NULL) == 1);
    CHECK(is_hex(out, out_len, TWO_BLOCKS_SHA256));
    CHECK(blocks_live == live);
    ERR_clear_error();
    out_len = 7;
    CHECK(EVP_Digest("abc", 3, out, &out_len, EVP_sha1(), NULL) == 0);
    CHECK(last_error_is(ERR_R_UNSUPPORTED) && out_len == 7);
    CHECK(EVP_Digest("abc", 3, out, &out_len, NULL, NULL) == 0);
    CHECK(last_error_is(ERR_R_PASSED_NULL_PARAMETER) && out_len == 7);
    static int not_an_engine;
    CHECK(EVP_Digest("abc", 3, out, &out_len, EVP_sha256(), (ENGINE *)&not_an_engine) == 0);
    CHECK(last_error_is(ERR_R_UNSUPPORTED) && out_len == 7);
    ERR_clear_error();
}

// 1 when EVP_EncodeBlock writes text and its NUL for the len bytes at
// bytes, and no byte after the NUL.
static int encodes_to(const char *bytes, int len, const char *text) {
    unsigned char buffer[128];
    size_t text_len = strlen(text);
    memset(buffer, 'x', sizeof buffer);
    int got = EVP_EncodeBlock(buffer, (const unsigned char *)bytes, len);
    return got == (int)text_len && memcmp(buffer, text, text_len) == 0 &&
           buffer[text_len] == '\0' && buffer[text_len + 1] == 'x';
}

static void test_encode_block(void) {
    CHECK(encodes_to("", 0, ""));
    CHECK(encodes_to("f", 1, "Zg=="));
    CHECK(encodes_to("fo", 2, "Zm8="));
    CHECK(encodes_to("foo", 3, "Zm9v"));
    CHECK(encodes_to("foob", 4, "Zm9vYg=="));
    CHECK(encodes_to("fooba", 5, "Zm9vYmE="));
    CHECK(encodes_to("foobar", 6, "Zm9vYmFy"));
    // Seastar's flow: a digest by its name, then its base64 text.
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA512", NULL);
    REQUIRE(md != NULL);
    CHECK(EVP_Digest("abc", 3, digest, &digest_len, md, NULL) == 1);
    EVP_MD_free(md);
    CHECK(encodes_to((const char *)digest, (int)digest_len, ABC_SHA512_BASE64));
    CHECK(EVP_Digest("abc", 3, digest, &digest_len, EVP_sha256(), NULL) == 1);
    CHECK(encodes_to((const char *)digest, (int)digest_len, ABC_SHA256_BASE64));
}

static void test_encode_block_refused(void) {
    unsigned char buffer[8];
    memset(buffer, 'x', sizeof buffer);
    // An n of 0 or less writes the NUL alone, as OpenSSL does.
    CHECK(EVP_EncodeBlock(buffer, NULL, 0) == 0 && buffer[0] == '\0' && buffer[1] == 'x');
    buffer[0] = 'x';
    CHECK(EVP_EncodeBlock(buffer, (const unsigned char *)"f", -1) == 0 && buffer[0] == '\0');
    buffer[0] = 'x';
    ERR_clear_error();
    CHECK(EVP_EncodeBlock(NULL, (const unsigned char *)"f", 1) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_PASSED_NULL_PARAMETER);
    CHECK(EVP_EncodeBlock(buffer, NULL, 1) == -1 && buffer[0] == 'x');
    ERR_clear_error();
    // The first input whose text is longer than INT_MAX. The refusal reads
    // no byte of f, so one byte stands for the input.
    CHECK(EVP_EncodeBlock(buffer, (const unsigned char *)"f", BASE64_INPUT_LEN_MAX + 1) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    CHECK(EVP_EncodeBlock(buffer, (const unsigned char *)"f", INT_MAX) == -1 && buffer[0] == 'x');
    ERR_clear_error();
}

static void run_fetch_tests(void) {
    test_fetch_names();
    test_fetch_refused();
    test_one_call_digest();
    test_encode_block();
    test_encode_block_refused();
}

#endif
