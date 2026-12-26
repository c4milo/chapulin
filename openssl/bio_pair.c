// The BIO pair: two BIOs joined back to back (openssl/bio.h). Each half
// holds the bytes written to it in a ring, and its peer reads them. A
// program puts one half under an SSL and moves the other half's bytes
// itself, which is how it runs TLS over a transport of its own.
#include "bio_types.h"

#include <limits.h>
#include <string.h>

#include "error_queue.h"

// A half's ring when the program names no size: 17 KiB, as in OpenSSL,
// which holds one whole record.
#define PAIR_RING_DEFAULT ((size_t)17 * 1024)

typedef struct {
    BIO *peer;
    unsigned char *ring;
    size_t cap;
    size_t first;   // index of the oldest byte
    size_t len;     // bytes held, written here and not yet read by the peer
    size_t request; // bytes the last read of this half asked for and did not get
    int closed;     // 1 once BIO_shutdown_wr ended this half's writes
} pair_half;

static int pair_create(BIO *b) {
    pair_half *half = OPENSSL_zalloc(sizeof *half);
    if (half == NULL) {
        return 0;
    }
    half->cap = PAIR_RING_DEFAULT;
    b->ptr = half;
    return 1;
}

static int pair_destroy(BIO *b) {
    pair_half *half = b->ptr;
    if (half == NULL) {
        return 1;
    }
    if (half->peer != NULL) {
        pair_half *other = half->peer->ptr;
        other->peer = NULL;
        half->peer->init = 0;
    }
    OPENSSL_clear_free(half->ring, half->cap);
    OPENSSL_free(half);
    b->ptr = NULL;
    return 1;
}

// Copies n bytes into the ring at index at, or out of it, in the one or
// two runs the ring's end cuts them into.
static void ring_put(pair_half *half, size_t at, const char *in, size_t n) {
    size_t start = at % half->cap;
    size_t run = half->cap - start < n ? half->cap - start : n;
    memcpy(half->ring + start, in, run);
    memcpy(half->ring, in + run, n - run);
}

static void ring_take(const pair_half *half, size_t at, char *out, size_t n) {
    size_t start = at % half->cap;
    size_t run = half->cap - start < n ? half->cap - start : n;
    memcpy(out, half->ring + start, run);
    memcpy(out + run, half->ring, n - run);
}

static int pair_write(BIO *b, const char *in, int in_len) {
    pair_half *half = b->ptr;
    BIO_clear_retry_flags(b);
    if (half->peer == NULL || half->closed) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_OPERATION_FAIL, "the pair is broken, or this half closed");
        return -1;
    }
    size_t space = half->cap - half->len;
    if (space == 0) {
        BIO_set_retry_write(b);
        return -1;
    }
    size_t n = space < (size_t)in_len ? space : (size_t)in_len;
    ring_put(half, half->first + half->len, in, n);
    half->len += n;
    return (int)n;
}

static int pair_read(BIO *b, char *out, int out_len) {
    pair_half *half = b->ptr;
    BIO_clear_retry_flags(b);
    if (half->peer == NULL) {
        return 0;
    }
    pair_half *source = half->peer->ptr;
    if (source->len == 0) {
        if (source->closed) {
            BIO_set_flags(b, BIO_FLAGS_IN_EOF);
            return 0;
        }
        half->request = (size_t)out_len;
        BIO_set_retry_read(b);
        return -1;
    }
    size_t n = source->len < (size_t)out_len ? source->len : (size_t)out_len;
    ring_take(source, source->first, out, n);
    source->first = (source->first + n) % source->cap;
    source->len -= n;
    half->request = 0;
    return (int)n;
}

static long as_long(size_t n) {
    return n > LONG_MAX ? LONG_MAX : (long)n;
}

static long pair_ctrl(BIO *b, int cmd, long larg, void *parg) {
    pair_half *half = b->ptr;
    const pair_half *source = half->peer != NULL ? half->peer->ptr : NULL;
    (void)parg;
    switch (cmd) {
    case BIO_C_SET_WRITE_BUF_SIZE:
        if (half->peer != NULL || larg <= 0) {
            return 0;
        }
        half->cap = (size_t)larg;
        return 1;
    case BIO_C_GET_WRITE_BUF_SIZE:
        return as_long(half->cap);
    case BIO_C_GET_WRITE_GUARANTEE:
        return half->peer == NULL || half->closed ? 0 : as_long(half->cap - half->len);
    case BIO_C_GET_READ_REQUEST:
        return as_long(half->request);
    case BIO_C_SHUTDOWN_WR:
        half->closed = 1;
        return 1;
    case BIO_CTRL_PENDING:
        return source != NULL ? as_long(source->len) : 0;
    case BIO_CTRL_WPENDING:
        return as_long(half->len);
    case BIO_CTRL_EOF:
        return source == NULL || (source->len == 0 && source->closed);
    case BIO_CTRL_FLUSH:
        return 1;
    default:
        return 0;
    }
}

static const BIO_METHOD pair_method = {
    .type = BIO_TYPE_BIO,
    .name = "BIO pair",
    .bwrite = pair_write,
    .bread = pair_read,
    .ctrl = pair_ctrl,
    .create = pair_create,
    .destroy = pair_destroy,
};

const BIO_METHOD *BIO_s_bio(void) {
    return &pair_method;
}

// Makes one half with a ring of size bytes, or the default for a 0.
static BIO *new_half(size_t size) {
    BIO *bio = BIO_new(BIO_s_bio());
    if (bio == NULL) {
        return NULL;
    }
    pair_half *half = bio->ptr;
    if (size != 0) {
        half->cap = size;
    }
    half->ring = OPENSSL_malloc(half->cap);
    if (half->ring == NULL) {
        (void)BIO_free(bio);
        return NULL;
    }
    return bio;
}

int BIO_new_bio_pair(BIO **bio1, size_t writebuf1, BIO **bio2, size_t writebuf2) {
    BIO *first = new_half(writebuf1);
    BIO *second = new_half(writebuf2);
    if (first == NULL || second == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE, NULL);
        (void)BIO_free(first);
        (void)BIO_free(second);
        *bio1 = NULL;
        *bio2 = NULL;
        return 0;
    }
    ((pair_half *)first->ptr)->peer = second;
    ((pair_half *)second->ptr)->peer = first;
    first->init = 1;
    second->init = 1;
    *bio1 = first;
    *bio2 = second;
    return 1;
}
