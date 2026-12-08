// Message digests: EVP_MD, its names, EVP_MD_CTX and the EVP_Digest
// calls. Contract in openssl/evp.h.
//
// Each digest is chapulin's hash (hash.h). This file picks the hash by
// its number and moves the program's bytes to chapulin's three calls. It
// computes nothing itself.
#include "evp_digest.h"

#include <string.h>
#include <strings.h>

#include <openssl/crypto.h>

#include "chapulin_object.h"
#include "cpu_statement.h"
#include "error_queue.h"

// The digest lengths of the three hashes chapulin lacks, in bytes: RFC
// 1321 for MD5, and FIPS 180-4 for SHA-1 and SHA-224.
#define MD5_LEN 16
#define SHA1_LEN 20
#define SHA224_LEN 28

static const EVP_MD digest_md5 = {0, MD5_LEN};
static const EVP_MD digest_sha1 = {0, SHA1_LEN};
static const EVP_MD digest_sha224 = {0, SHA224_LEN};
static const EVP_MD digest_sha256 = {CH_HASH_ALGORITHM_SHA256, CH_SHA256_LEN};
static const EVP_MD digest_sha384 = {CH_HASH_ALGORITHM_SHA384, CH_SHA384_LEN};
static const EVP_MD digest_sha512 = {CH_HASH_ALGORITHM_SHA512, CH_SHA512_LEN};
static const EVP_MD digest_sha512_256 = {EVP_DIGEST_SHA512_256, CH_SHA512_256_LEN};

// One digest by each of the two names OpenSSL gives it.
typedef struct {
    const char *short_name;
    const char *long_name;
    const EVP_MD *digest;
} digest_name;

const EVP_MD *EVP_get_digestbyname(const char *name) {
    static const digest_name names[] = {
        {SN_md5,        LN_md5,        &digest_md5       },
        {SN_sha1,       LN_sha1,       &digest_sha1      },
        {SN_sha224,     LN_sha224,     &digest_sha224    },
        {SN_sha256,     LN_sha256,     &digest_sha256    },
        {SN_sha384,     LN_sha384,     &digest_sha384    },
        {SN_sha512,     LN_sha512,     &digest_sha512    },
        {SN_sha512_256, LN_sha512_256, &digest_sha512_256},
    };
    if (name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        // OpenSSL matches an algorithm's name in any letter case.
        if (strcasecmp(name, names[i].short_name) == 0 ||
            strcasecmp(name, names[i].long_name) == 0) {
            return names[i].digest;
        }
    }
    return NULL;
}

// One digest by one of the names OpenSSL's provider gives it.
typedef struct {
    const char *name;
    const EVP_MD *digest;
} fetch_name;

EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties) {
    // OpenSSL's EVP_MD-SHA2 page names each digest three ways. chapulin
    // has no MD5, SHA-1 or SHA-224, so no name of them is here
    // (docs/decisions.md 300).
    static const fetch_name names[] = {
        {"SHA2-256",     &digest_sha256    },
        {"SHA-256",      &digest_sha256    },
        {"SHA256",       &digest_sha256    },
        {"SHA2-384",     &digest_sha384    },
        {"SHA-384",      &digest_sha384    },
        {"SHA384",       &digest_sha384    },
        {"SHA2-512",     &digest_sha512    },
        {"SHA-512",      &digest_sha512    },
        {"SHA512",       &digest_sha512    },
        {"SHA2-512/256", &digest_sha512_256},
        {"SHA-512/256",  &digest_sha512_256},
        {"SHA512-256",   &digest_sha512_256},
    };
    if (ctx != NULL || (properties != NULL && properties[0] != '\0')) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED,
                 "the layer has no library context and no provider: ctx must be NULL, and "
                 "properties NULL or empty");
        return NULL;
    }
    if (algorithm == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER, "no algorithm is named");
        return NULL;
    }
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        // OpenSSL matches an algorithm's name in any letter case.
        if (strcasecmp(algorithm, names[i].name) == 0) {
            // The object is constant. EVP_MD_free leaves it as it is, and
            // no call of the layer writes through an EVP_MD.
            return (EVP_MD *)names[i].digest;
        }
    }
    ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED,
             "chapulin has no MD5, SHA-1 or SHA-224, and no digest of another name: its digests "
             "are SHA-256, SHA-384, SHA-512 and SHA-512/256");
    return NULL;
}

void EVP_MD_free(EVP_MD *md) {
    // Every digest is a constant object, so a free leaves it as it is.
    (void)md;
}

const EVP_MD *EVP_md5(void) {
    return &digest_md5;
}

const EVP_MD *EVP_sha1(void) {
    return &digest_sha1;
}

const EVP_MD *EVP_sha224(void) {
    return &digest_sha224;
}

const EVP_MD *EVP_sha256(void) {
    return &digest_sha256;
}

const EVP_MD *EVP_sha384(void) {
    return &digest_sha384;
}

const EVP_MD *EVP_sha512(void) {
    return &digest_sha512;
}

const EVP_MD *EVP_sha512_256(void) {
    return &digest_sha512_256;
}

int EVP_MD_get_size(const EVP_MD *md) {
    return md->size;
}

struct evp_md_ctx_st {
    // The digest of the last init, or NULL before the first.
    const EVP_MD *md;
    // 1 between an init that started state and the final that ends it.
    // chapulin's update and final assert a started state, so every call
    // below reads this first.
    int started;
    union {
        ch_sha256_state sha256;
        ch_sha384_state sha384;
        ch_sha512_state sha512;
        ch_sha512_256_state sha512_256;
    } state;
};

EVP_MD_CTX *EVP_MD_CTX_new(void) {
    return OPENSSL_zalloc(sizeof(EVP_MD_CTX));
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx) {
    // A context that is freed before its final still holds a hash state.
    OPENSSL_clear_free(ctx, sizeof *ctx);
}

// Starts ctx's state under its digest. Returns chapulin's result.
static int state_start(EVP_MD_CTX *ctx) {
    uint32_t cpu = cpu_statement_value();
    switch (ctx->md->algorithm) {
    case CH_HASH_ALGORITHM_SHA256:
        return ch_sha256_init(&ctx->state.sha256, cpu);
    case CH_HASH_ALGORITHM_SHA384:
        return ch_sha384_init(&ctx->state.sha384, cpu);
    case CH_HASH_ALGORITHM_SHA512:
        return ch_sha512_init(&ctx->state.sha512, cpu);
    default:
        return ch_sha512_256_init(&ctx->state.sha512_256, cpu);
    }
}

static void state_add(EVP_MD_CTX *ctx, const uint8_t *bytes, size_t len) {
    switch (ctx->md->algorithm) {
    case CH_HASH_ALGORITHM_SHA256:
        ch_sha256_update(&ctx->state.sha256, bytes, len);
        break;
    case CH_HASH_ALGORITHM_SHA384:
        ch_sha384_update(&ctx->state.sha384, bytes, len);
        break;
    case CH_HASH_ALGORITHM_SHA512:
        ch_sha512_update(&ctx->state.sha512, bytes, len);
        break;
    default:
        ch_sha512_256_update(&ctx->state.sha512_256, bytes, len);
        break;
    }
}

// Writes the digest and wipes the state, as each of chapulin's finals does.
static void state_end(EVP_MD_CTX *ctx, uint8_t *out) {
    switch (ctx->md->algorithm) {
    case CH_HASH_ALGORITHM_SHA256:
        ch_sha256_final(&ctx->state.sha256, out);
        break;
    case CH_HASH_ALGORITHM_SHA384:
        ch_sha384_final(&ctx->state.sha384, out);
        break;
    case CH_HASH_ALGORITHM_SHA512:
        ch_sha512_final(&ctx->state.sha512, out);
        break;
    default:
        ch_sha512_256_final(&ctx->state.sha512_256, out);
        break;
    }
}

// The digest an init runs, or NULL after a refusal: type, or else the
// digest of ctx's last init.
static const EVP_MD *digest_to_start(const EVP_MD_CTX *ctx, const EVP_MD *type,
                                     const ENGINE *impl) {
    const EVP_MD *md = type != NULL ? type : ctx->md;
    if (impl != NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED, "the layer has no engine: impl must be NULL");
        return NULL;
    }
    if (md == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER, "no digest is set");
        return NULL;
    }
    if (md->algorithm == 0) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED,
                 "chapulin has no MD5, SHA-1 or SHA-224: its digests are SHA-256, SHA-384, "
                 "SHA-512 and SHA-512/256");
        return NULL;
    }
    return md;
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl) {
    const EVP_MD *md = digest_to_start(ctx, type, impl);
    // A state that an earlier init started is given up: the new one is
    // written over it, and a refusal leaves no digest to add to.
    ctx->started = 0;
    if (md == NULL) {
        return 0;
    }
    ctx->md = md;
    uint64_t entered = cpu_timing_enter();
    int rc = state_start(ctx);
    cpu_timing_leave(entered);
    if (rc != CH_OK) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR, "chapulin refused the layer's CPU statement");
        return 0;
    }
    ctx->started = 1;
    return 1;
}

// 1 when an init started ctx and no final has ended it. Queues the error
// otherwise.
static int digest_runs(const EVP_MD_CTX *ctx) {
    if (!ctx->started) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                 "no EVP_DigestInit_ex started this digest");
        return 0;
    }
    return 1;
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt) {
    if (!digest_runs(ctx)) {
        return 0;
    }
    uint64_t entered = cpu_timing_enter();
    state_add(ctx, d, cnt);
    cpu_timing_leave(entered);
    return 1;
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s) {
    if (!digest_runs(ctx)) {
        return 0;
    }
    uint64_t entered = cpu_timing_enter();
    state_end(ctx, md);
    cpu_timing_leave(entered);
    ctx->started = 0;
    if (s != NULL) {
        *s = (unsigned int)ctx->md->size;
    }
    return 1;
}

int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size,
               const EVP_MD *type, ENGINE *impl) {
    EVP_MD_CTX ctx;
    memset(&ctx, 0, sizeof ctx);
    // The final wipes the hash state, as each of chapulin's finals does,
    // and a refused init starts none. So no hash state stays on the stack.
    return EVP_DigestInit_ex(&ctx, type, impl) == 1 && EVP_DigestUpdate(&ctx, data, count) == 1 &&
           EVP_DigestFinal_ex(&ctx, md, size) == 1;
}
