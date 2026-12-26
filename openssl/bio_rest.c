// Contract in bio_rest.h.
#include "bio_rest.h"

#include <limits.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>

#include "error_queue.h"

// The first buffer's length. Each buffer after it is twice as long.
#define BIO_REST_FIRST_CAP 4096

static int grow(bio_rest *rest) {
    size_t cap = rest->cap == 0 ? BIO_REST_FIRST_CAP : rest->cap * 2;
    uint8_t *grown = OPENSSL_malloc(cap);
    if (grown == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    if (rest->len != 0) {
        memcpy(grown, rest->bytes, rest->len);
    }
    OPENSSL_clear_free(rest->bytes, rest->cap);
    rest->bytes = grown;
    rest->cap = cap;
    return 1;
}

int bio_rest_read(BIO *bio, bio_rest *rest) {
    rest->bytes = NULL;
    rest->len = 0;
    rest->cap = 0;
    // Each pass that goes on reads one byte or more, so the bound ends
    // the loop after BIO_REST_LEN_MAX bytes.
    for (size_t pass = 0; pass <= BIO_REST_LEN_MAX; pass++) {
        if (rest->len == rest->cap && !grow(rest)) {
            bio_rest_free(rest);
            return 0;
        }
        size_t space = rest->cap - rest->len;
        int n = BIO_read(bio, rest->bytes + rest->len, space > INT_MAX ? INT_MAX : (int)space);
        if (n <= 0) {
            return 1;
        }
        rest->len += (size_t)n;
        if (rest->len > BIO_REST_LEN_MAX) {
            break;
        }
    }
    ERRQ_PUT(ERR_LIB_BIO, ERR_R_UNSUPPORTED, "the BIO holds more than 16 MiB");
    bio_rest_free(rest);
    return 0;
}

void bio_rest_free(bio_rest *rest) {
    OPENSSL_clear_free(rest->bytes, rest->cap);
    rest->bytes = NULL;
    rest->len = 0;
    rest->cap = 0;
}
