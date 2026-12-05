// Tests of the digests, HMAC and CRYPTO_memcmp of the OpenSSL API: each
// is chapulin's call behind OpenSSL's names (docs/openssl.md, "Digests
// and HMAC"). The vectors are FIPS 180-4's messages and RFC 4231's test
// cases 1, 2 and 6.
#ifndef OPENSSL_API_DIGEST_TESTS_H
#define OPENSSL_API_DIGEST_TESTS_H

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "openssl_api_test.h"

#define ABC_SHA256 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#define ABC_SHA384                                                                                 \
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c8" \
    "25a7"
#define ABC_SHA512                                                                                 \
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3fe" \
    "ebbd454d4423643ce80e2a9ac94fa54ca49f"
// FIPS 180-4 section 6.7 and its example of SHA-512/256 over "abc".
#define ABC_SHA512_256 "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
#define TWO_BLOCKS "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
#define TWO_BLOCKS_SHA256 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
#define EMPTY_SHA256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// RFC 4231, test case 2: the key "Jefe".
#define JEFE_MESSAGE "what do ya want for nothing?"
#define JEFE_SHA256 "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
#define JEFE_SHA384                                                                                \
    "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab2" \
    "1649"
#define JEFE_SHA512                                                                                \
    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0" \
    "e6fdcaeab1a34d4a6b4b636e070a38bce737"
// RFC 4231, test case 1: a key of 20 bytes of 0x0b.
#define HI_THERE_SHA256 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
// RFC 4231, test case 6: a key of 131 bytes of 0xaa, longer than a block.
#define LONG_KEY_MESSAGE "Test Using Larger Than Block-Size Key - Hash Key First"
#define LONG_KEY_SHA256 "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
#define LONG_KEY_SHA512                                                                            \
    "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a" \
    "1e5295e64f73f63f0aec8b915a985d786598"
// HMAC-SHA-256 of no byte under a key of no byte.
#define EMPTY_KEY_SHA256 "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"

// 1 when the len bytes at bytes read as hex, in lowercase hex.
static int is_hex(const unsigned char *bytes, size_t len, const char *hex) {
    static const char digits[] = "0123456789abcdef";
    char text[2 * EVP_MAX_MD_SIZE + 1];
    if (len > EVP_MAX_MD_SIZE) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        text[2 * i] = digits[bytes[i] >> 4];
        text[2 * i + 1] = digits[bytes[i] & 15];
    }
    text[2 * len] = '\0';
    return strcmp(text, hex) == 0;
}

// 1 when the last error on the queue is reason, of the EVP library.
static int last_error_is(int reason) {
    unsigned long error = ERR_peek_last_error();
    return ERR_GET_LIB(error) == ERR_LIB_EVP && ERR_GET_REASON(error) == reason;
}

// 1 when md's digest of message is hex, with the message added in two
// parts that meet at split.
static int digest_is(const EVP_MD *md, const char *message, size_t split, const char *hex) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    size_t len = strlen(message);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    REQUIRE(ctx != NULL);
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, message, split) == 1);
    CHECK(EVP_DigestUpdate(ctx, message + split, len - split) == 1);
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 1);
    CHECK(out_len == (unsigned int)EVP_MD_get_size(md));
    EVP_MD_CTX_free(ctx);
    return is_hex(out, out_len, hex);
}

static void test_digest_vectors(void) {
    CHECK(digest_is(EVP_sha256(), "abc", 0, ABC_SHA256));
    CHECK(digest_is(EVP_sha256(), "abc", 1, ABC_SHA256));
    CHECK(digest_is(EVP_sha384(), "abc", 2, ABC_SHA384));
    CHECK(digest_is(EVP_sha512(), "abc", 3, ABC_SHA512));
    CHECK(digest_is(EVP_sha512_256(), "abc", 1, ABC_SHA512_256));
    CHECK(digest_is(EVP_sha256(), TWO_BLOCKS, 0, TWO_BLOCKS_SHA256));
    CHECK(digest_is(EVP_sha256(), TWO_BLOCKS, 55, TWO_BLOCKS_SHA256));
    CHECK(digest_is(EVP_sha256(), "", 0, EMPTY_SHA256));
    CHECK(EVP_MD_get_size(EVP_sha256()) == 32 && EVP_MD_get_size(EVP_sha384()) == 48);
    CHECK(EVP_MD_size(EVP_sha512()) == 64 && EVP_MAX_MD_SIZE == 64);
    CHECK(EVP_MD_get_size(EVP_md5()) == 16 && EVP_MD_get_size(EVP_sha1()) == 20);
    CHECK(EVP_MD_get_size(EVP_sha224()) == 28 && EVP_MD_get_size(EVP_sha512_256()) == 32);
}

// One context runs digest after digest, and each call outside an init
// and its final fails.
static void test_digest_context(void) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_create();
    REQUIRE(ctx != NULL);
    ERR_clear_error();
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 0);
    CHECK(last_error_is(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED));
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 0);
    // A context that never ran a digest has none to run again.
    CHECK(EVP_DigestInit_ex(ctx, NULL, NULL) == 0);
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 1);
    CHECK(EVP_DigestFinal_ex(ctx, out, NULL) == 1);
    CHECK(is_hex(out, 32, ABC_SHA256));
    // The final ended that digest.
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 0);
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 0);
    // A NULL type runs the digest of the last init.
    CHECK(EVP_DigestInit_ex(ctx, NULL, NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, NULL, 0) == 1);
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 1);
    CHECK(is_hex(out, out_len, EMPTY_SHA256));
    // An init gives up the bytes of the init before it.
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, "given up", 8) == 1);
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha384(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 1);
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 1);
    CHECK(is_hex(out, out_len, ABC_SHA384));
    // A context that is freed inside a digest gives its block back.
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha512(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 1);
    EVP_MD_CTX_destroy(ctx);
    EVP_MD_CTX_free(NULL);
    ERR_clear_error();
}

// chapulin has no MD5, and the layer says so with OpenSSL's own macro
// (openssl/configuration.h, docs/decisions.md 290). A program that tests
// the macro, as curl does, then takes MD5 from its own code. EVP_md5
// stays declared for a program that names it under no test of the macro,
// and the test below holds its refusal.
#ifndef OPENSSL_NO_MD5
#error "the layer has no MD5, so its headers define OPENSSL_NO_MD5"
#endif

// chapulin has no MD5, SHA-1 or SHA-224. Each has a name and a length,
// and no digest and no HMAC runs under it.
static void test_digest_chapulin_lacks(const EVP_MD *md) {
    unsigned char out[EVP_MAX_MD_SIZE];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    HMAC_CTX *hmac = HMAC_CTX_new();
    REQUIRE(md != NULL && ctx != NULL && hmac != NULL);
    ERR_clear_error();
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 0);
    CHECK(last_error_is(ERR_R_UNSUPPORTED));
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 0);
    CHECK(EVP_DigestFinal_ex(ctx, out, NULL) == 0);
    // A refused init after a good one leaves no digest to add to.
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1);
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 0);
    CHECK(EVP_DigestUpdate(ctx, "abc", 3) == 0);
    ERR_clear_error();
    CHECK(HMAC_Init_ex(hmac, "key", 3, md, NULL) == 0);
    CHECK(last_error_is(ERR_R_UNSUPPORTED));
    CHECK(HMAC_Update(hmac, (const unsigned char *)"abc", 3) == 0);
    CHECK(HMAC_Final(hmac, out, NULL) == 0);
    HMAC_CTX_free(hmac);
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
}

// The layer has no engine: an impl that is not NULL is refused.
static void test_digest_engine_refused(void) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    HMAC_CTX *hmac = HMAC_CTX_new();
    REQUIRE(ctx != NULL && hmac != NULL);
    ENGINE *engine = (void *)ctx;
    ERR_clear_error();
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha256(), engine) == 0);
    CHECK(last_error_is(ERR_R_UNSUPPORTED));
    CHECK(HMAC_Init_ex(hmac, "key", 3, EVP_sha256(), engine) == 0);
    CHECK(HMAC_Update(hmac, (const unsigned char *)"abc", 3) == 0);
    HMAC_CTX_free(hmac);
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
}

// 1 when the HMAC of message under md and the key is hex, with the
// message added in two parts that meet at split.
static int hmac_is(const EVP_MD *md, const void *key, int key_len, const char *message,
                   size_t split, const char *hex) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    const unsigned char *bytes = (const unsigned char *)message;
    size_t len = strlen(message);
    HMAC_CTX *ctx = HMAC_CTX_new();
    REQUIRE(ctx != NULL);
    CHECK(HMAC_Init_ex(ctx, key, key_len, md, NULL) == 1);
    CHECK(HMAC_Update(ctx, bytes, split) == 1);
    CHECK(HMAC_Update(ctx, bytes + split, len - split) == 1);
    CHECK(HMAC_Final(ctx, out, &out_len) == 1);
    CHECK(out_len == (unsigned int)EVP_MD_get_size(md));
    HMAC_CTX_free(ctx);
    return is_hex(out, out_len, hex);
}

static void test_hmac_vectors(void) {
    unsigned char key[131];
    memset(key, 0x0b, 20);
    CHECK(hmac_is(EVP_sha256(), key, 20, "Hi There", 0, HI_THERE_SHA256));
    CHECK(hmac_is(EVP_sha256(), key, 20, "Hi There", 3, HI_THERE_SHA256));
    CHECK(hmac_is(EVP_sha256(), "Jefe", 4, JEFE_MESSAGE, 0, JEFE_SHA256));
    CHECK(hmac_is(EVP_sha384(), "Jefe", 4, JEFE_MESSAGE, 7, JEFE_SHA384));
    CHECK(hmac_is(EVP_sha512(), "Jefe", 4, JEFE_MESSAGE, 28, JEFE_SHA512));
    memset(key, 0xaa, sizeof key);
    CHECK(hmac_is(EVP_sha256(), key, sizeof key, LONG_KEY_MESSAGE, 0, LONG_KEY_SHA256));
    CHECK(hmac_is(EVP_sha512(), key, sizeof key, LONG_KEY_MESSAGE, 20, LONG_KEY_SHA512));
    // A key of no byte is a key.
    CHECK(hmac_is(EVP_sha256(), "", 0, "", 0, EMPTY_KEY_SHA256));
}

// Runs one message through ctx, which an init already started, and
// requires its HMAC to be hex.
static void expect_hmac(HMAC_CTX *ctx, const char *message, const char *hex) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    CHECK(HMAC_Update(ctx, (const unsigned char *)message, strlen(message)) == 1);
    CHECK(HMAC_Final(ctx, out, &out_len) == 1);
    CHECK(is_hex(out, out_len, hex));
}

// One context runs message after message. A NULL key keeps the key, a
// NULL hash keeps the hash, and each init starts an empty message.
static void test_hmac_context(void) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned char key[20];
    HMAC_CTX *ctx = HMAC_CTX_new();
    REQUIRE(ctx != NULL);
    ERR_clear_error();
    CHECK(HMAC_Update(ctx, (const unsigned char *)"abc", 3) == 0);
    CHECK(last_error_is(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED));
    CHECK(HMAC_Final(ctx, out, NULL) == 0);
    // No key yet, then no hash yet, then a length under 0.
    CHECK(HMAC_Init_ex(ctx, NULL, 0, EVP_sha256(), NULL) == 0);
    CHECK(HMAC_Update(ctx, (const unsigned char *)"abc", 3) == 0);
    HMAC_CTX_free(ctx);
    ctx = HMAC_CTX_new();
    REQUIRE(ctx != NULL);
    CHECK(HMAC_Init_ex(ctx, "Jefe", 4, NULL, NULL) == 0);
    CHECK(HMAC_Init_ex(ctx, "Jefe", -1, EVP_sha256(), NULL) == 0);
    ERR_clear_error();
    CHECK(HMAC_Init_ex(ctx, "Jefe", 4, EVP_sha256(), NULL) == 1);
    expect_hmac(ctx, JEFE_MESSAGE, JEFE_SHA256);
    // The final ended that message.
    CHECK(HMAC_Update(ctx, (const unsigned char *)"abc", 3) == 0);
    // The same key and hash again, and the message starts empty.
    CHECK(HMAC_Init_ex(ctx, NULL, 0, NULL, NULL) == 1);
    expect_hmac(ctx, JEFE_MESSAGE, JEFE_SHA256);
    // The same key under another hash.
    CHECK(HMAC_Init_ex(ctx, NULL, 0, EVP_sha512(), NULL) == 1);
    expect_hmac(ctx, JEFE_MESSAGE, JEFE_SHA512);
    // An init gives up the bytes of the init before it.
    CHECK(HMAC_Init_ex(ctx, NULL, 0, EVP_sha256(), NULL) == 1);
    CHECK(HMAC_Update(ctx, (const unsigned char *)"given up", 8) == 1);
    CHECK(HMAC_Init_ex(ctx, NULL, 0, NULL, NULL) == 1);
    expect_hmac(ctx, JEFE_MESSAGE, JEFE_SHA256);
    // Another key under the hash that the context holds.
    memset(key, 0x0b, sizeof key);
    CHECK(HMAC_Init_ex(ctx, key, sizeof key, NULL, NULL) == 1);
    expect_hmac(ctx, "Hi There", HI_THERE_SHA256);
    // A context that is freed inside a message gives its blocks back.
    CHECK(HMAC_Init_ex(ctx, NULL, 0, NULL, NULL) == 1);
    CHECK(HMAC_Update(ctx, (const unsigned char *)"abc", 3) == 1);
    HMAC_CTX_free(ctx);
    HMAC_CTX_free(NULL);
    ERR_clear_error();
}

// chapulin hashes SHA-512/256 and has no HMAC over it: HMAC_Init_ex
// refuses it, where OpenSSL computes it, and a digest still runs.
static void test_hmac_sha512_256_refused(void) {
    unsigned char out[EVP_MAX_MD_SIZE];
    HMAC_CTX *hmac = HMAC_CTX_new();
    REQUIRE(hmac != NULL);
    ERR_clear_error();
    CHECK(HMAC_Init_ex(hmac, "Jefe", 4, EVP_sha512_256(), NULL) == 0);
    CHECK(last_error_is(ERR_R_UNSUPPORTED));
    CHECK(HMAC_Update(hmac, (const unsigned char *)"abc", 3) == 0);
    CHECK(HMAC_Final(hmac, out, NULL) == 0);
    // A context that holds a hash keeps it after the refusal.
    CHECK(HMAC_Init_ex(hmac, "Jefe", 4, EVP_sha256(), NULL) == 1);
    CHECK(HMAC_Init_ex(hmac, NULL, 0, EVP_sha512_256(), NULL) == 0);
    CHECK(HMAC_Init_ex(hmac, NULL, 0, NULL, NULL) == 1);
    expect_hmac(hmac, JEFE_MESSAGE, JEFE_SHA256);
    HMAC_CTX_free(hmac);
    ERR_clear_error();
}

// A context keeps each update's bytes until the final. A message that
// outgrows its block again and again gives the HMAC of one update.
static void test_hmac_long_message(void) {
    static unsigned char message[5000];
    unsigned char whole[EVP_MAX_MD_SIZE];
    unsigned char parts[EVP_MAX_MD_SIZE];
    HMAC_CTX *ctx = HMAC_CTX_new();
    REQUIRE(ctx != NULL);
    for (size_t i = 0; i < sizeof message; i++) {
        message[i] = (unsigned char)(i * 7 + 1);
    }
    CHECK(HMAC_Init_ex(ctx, "Jefe", 4, EVP_sha256(), NULL) == 1);
    CHECK(HMAC_Update(ctx, message, sizeof message) == 1);
    CHECK(HMAC_Final(ctx, whole, NULL) == 1);
    // A new context, whose block starts small and grows under the updates.
    HMAC_CTX_free(ctx);
    ctx = HMAC_CTX_new();
    REQUIRE(ctx != NULL);
    CHECK(HMAC_Init_ex(ctx, "Jefe", 4, EVP_sha256(), NULL) == 1);
    for (size_t off = 0; off < sizeof message; off += 7) {
        size_t n = sizeof message - off < 7 ? sizeof message - off : 7;
        CHECK(HMAC_Update(ctx, message + off, n) == 1);
    }
    CHECK(HMAC_Final(ctx, parts, NULL) == 1);
    CHECK(memcmp(whole, parts, 32) == 0);
    // The whole message is in the HMAC: one changed byte changes it.
    message[sizeof message - 1] ^= 1;
    CHECK(HMAC_Init_ex(ctx, NULL, 0, NULL, NULL) == 1);
    CHECK(HMAC_Update(ctx, message, sizeof message) == 1);
    CHECK(HMAC_Final(ctx, parts, NULL) == 1);
    CHECK(memcmp(whole, parts, 32) != 0);
    HMAC_CTX_free(ctx);
}

static void test_constant_time_compare(void) {
    static const unsigned char left[] = "the same sixteen";
    unsigned char right[sizeof left];
    memcpy(right, left, sizeof left);
    CHECK(CRYPTO_memcmp(left, right, sizeof left) == 0);
    CHECK(CRYPTO_memcmp(NULL, NULL, 0) == 0);
    right[0] ^= 1;
    CHECK(CRYPTO_memcmp(left, right, sizeof left) != 0);
    // The bytes after the first one are equal.
    CHECK(CRYPTO_memcmp(left + 1, right + 1, sizeof left - 1) == 0);
    right[0] ^= 1;
    right[sizeof right - 1] ^= 0x80;
    CHECK(CRYPTO_memcmp(left, right, sizeof left) != 0);
    CHECK(CRYPTO_memcmp(left, right, sizeof left - 1) == 0);
}

static void run_digest_tests(void) {
    test_digest_vectors();
    test_digest_context();
    test_digest_chapulin_lacks(EVP_md5());
    test_digest_chapulin_lacks(EVP_sha1());
    test_digest_chapulin_lacks(EVP_sha224());
    test_digest_engine_refused();
    test_hmac_sha512_256_refused();
    test_hmac_vectors();
    test_hmac_context();
    test_hmac_long_message();
    test_constant_time_compare();
}

#endif
