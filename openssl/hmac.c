// HMAC: HMAC_CTX and the HMAC_ calls. Contract in openssl/hmac.h.
//
// chapulin computes an HMAC in one call, ch_hmac, over a whole key and a
// whole message (hash.h). So a context keeps a copy of the key and the
// bytes of each update, and HMAC_Final makes the one call. This file
// computes nothing itself: it holds bytes, and wipes each block before
// it frees it.
#include <openssl/hmac.h>

#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>

#include "chapulin_object.h"
#include "cpu_statement.h"
#include "error_queue.h"
#include "evp_digest.h"

// The buffer a context's first update asks for, in bytes. Each next
// allocation is twice the last, or the message's length where that is
// more.
#define MESSAGE_FIRST_CAP 256

struct hmac_ctx_st {
    // The hash of the last init, or NULL before the first.
    const EVP_MD *md;
    // A copy of the key, key_len bytes in a block of its own, or NULL
    // before the first key. A key of no byte still holds a block.
    uint8_t *key;
    size_t key_len;
    // The bytes of each update since the last init: message_len of them
    // in a block of message_cap.
    uint8_t *message;
    size_t message_len;
    size_t message_cap;
    // 1 between an init and the final that ends its message.
    int started;
};

HMAC_CTX *HMAC_CTX_new(void) {
    return OPENSSL_zalloc(sizeof(HMAC_CTX));
}

void HMAC_CTX_free(HMAC_CTX *ctx) {
    if (ctx == NULL) {
        return;
    }
    OPENSSL_clear_free(ctx->key, ctx->key_len);
    OPENSSL_clear_free(ctx->message, ctx->message_cap);
    OPENSSL_free(ctx);
}

// Replaces ctx's key with a copy of the len bytes at key. Returns 0, with
// the old key gone, when the allocation fails.
static int key_replace(HMAC_CTX *ctx, const void *key, size_t len) {
    OPENSSL_clear_free(ctx->key, ctx->key_len);
    ctx->key_len = 0;
    // A block of one byte for a key of none, so that a key is set.
    ctx->key = OPENSSL_malloc(len != 0 ? len : 1);
    if (ctx->key == NULL) {
        return 0;
    }
    memcpy(ctx->key, key, len);
    ctx->key_len = len;
    return 1;
}

// Takes the hash and the key an init names. Returns 1 when ctx then
// holds both, and queues the error otherwise.
static int settings_take(HMAC_CTX *ctx, const void *key, int len, const EVP_MD *md) {
    if (md != NULL && md->algorithm == 0) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED,
                 "chapulin has no HMAC over MD5, SHA-1 or SHA-224: its hashes are SHA-256, "
                 "SHA-384 and SHA-512");
        return 0;
    }
    if (md != NULL && md->algorithm == EVP_DIGEST_SHA512_256) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED,
                 "chapulin has no HMAC over SHA-512/256: its hashes are SHA-256, SHA-384 and "
                 "SHA-512");
        return 0;
    }
    if (md != NULL) {
        ctx->md = md;
    }
    if (key != NULL && (len < 0 || !key_replace(ctx, key, (size_t)len))) {
        ERRQ_PUT(ERR_LIB_EVP, len < 0 ? ERR_R_PASSED_INVALID_ARGUMENT : ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    if (ctx->md == NULL || ctx->key == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER, "the HMAC has no hash or no key yet");
        return 0;
    }
    return 1;
}

int HMAC_Init_ex(HMAC_CTX *ctx, const void *key, int len, const EVP_MD *md, ENGINE *impl) {
    // The message of an earlier init is given up, whatever this one answers.
    OPENSSL_cleanse(ctx->message, ctx->message_len);
    ctx->message_len = 0;
    ctx->started = 0;
    if (impl != NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED, "the layer has no engine: impl must be NULL");
        return 0;
    }
    if (!settings_take(ctx, key, len, md)) {
        return 0;
    }
    ctx->started = 1;
    return 1;
}

// Gives ctx's message space for len more bytes. Returns 0 when the sum
// does not fit a size_t or the allocation fails. A larger block is a new
// one, so that the old one is wiped before it is freed.
static int message_reserve(HMAC_CTX *ctx, size_t len) {
    if (len > SIZE_MAX - ctx->message_len) {
        return 0;
    }
    size_t need = ctx->message_len + len;
    if (need <= ctx->message_cap) {
        return 1;
    }
    size_t cap = ctx->message_cap != 0 ? ctx->message_cap : MESSAGE_FIRST_CAP;
    while (cap < need) {
        cap = cap <= SIZE_MAX / 2 ? cap * 2 : need;
    }
    uint8_t *block = OPENSSL_malloc(cap);
    if (block == NULL) {
        return 0;
    }
    if (ctx->message_len != 0) {
        memcpy(block, ctx->message, ctx->message_len);
    }
    OPENSSL_clear_free(ctx->message, ctx->message_cap);
    ctx->message = block;
    ctx->message_cap = cap;
    return 1;
}

// 1 when an init started a message in ctx and no final has ended it.
// Queues the error otherwise.
static int message_runs(const HMAC_CTX *ctx) {
    if (!ctx->started) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                 "no HMAC_Init_ex started this message");
        return 0;
    }
    return 1;
}

int HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len) {
    if (!message_runs(ctx)) {
        return 0;
    }
    if (len == 0) {
        return 1;
    }
    if (!message_reserve(ctx, len)) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    memcpy(ctx->message + ctx->message_len, data, len);
    ctx->message_len += len;
    return 1;
}

int HMAC_Final(HMAC_CTX *ctx, unsigned char *md, unsigned int *len) {
    if (!message_runs(ctx)) {
        return 0;
    }
    uint64_t entered = cpu_timing_enter();
    int rc = ch_hmac(cpu_statement_value(), ctx->md->algorithm, ctx->key, ctx->key_len,
                     ctx->message, ctx->message_len, md, (size_t)ctx->md->size);
    cpu_timing_leave(entered);
    OPENSSL_cleanse(ctx->message, ctx->message_len);
    ctx->message_len = 0;
    ctx->started = 0;
    if (rc != CH_OK) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR, "chapulin refused the layer's CPU statement");
        return 0;
    }
    if (len != NULL) {
        *len = (unsigned int)ctx->md->size;
    }
    return 1;
}
