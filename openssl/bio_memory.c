// The memory BIO: bytes the BIO holds, written at the end and read from
// the front (openssl/bio.h).
#include "bio_types.h"

#include <limits.h>
#include <string.h>

#include <openssl/buffer.h>

#include "error_queue.h"

// How much a memory BIO's storage grows by at least, in bytes.
#define MEMORY_GROW_MIN 1024

typedef struct {
    const unsigned char *bytes; // what a read takes from: owned, or the caller's memory
    unsigned char *owned;       // the storage a write grows, NULL for the caller's memory
    size_t off;                 // the next byte a read takes
    size_t len;                 // the bytes written, off included
    size_t cap;                 // the bytes the storage holds, 0 for the caller's memory
    int eof_return;             // what a read of an empty BIO returns
    BUF_MEM view;               // what BIO_get_mem_ptr gives, written at each such call
} memory_store;

static int memory_create(BIO *b) {
    memory_store *store = OPENSSL_zalloc(sizeof *store);
    if (store == NULL) {
        return 0;
    }
    store->eof_return = -1;
    b->ptr = store;
    b->init = 1;
    return 1;
}

static int memory_destroy(BIO *b) {
    memory_store *store = b->ptr;
    if (store != NULL && !(b->flags & BIO_FLAGS_MEM_RDONLY)) {
        OPENSSL_clear_free(store->owned, store->cap);
    }
    OPENSSL_free(store);
    b->ptr = NULL;
    return 1;
}

static int memory_read(BIO *b, char *out, int out_len) {
    memory_store *store = b->ptr;
    BIO_clear_retry_flags(b);
    size_t held = store->len - store->off;
    if (held == 0) {
        if (store->eof_return != 0) {
            BIO_set_retry_read(b);
        }
        return store->eof_return;
    }
    size_t take = held < (size_t)out_len ? held : (size_t)out_len;
    memcpy(out, store->bytes + store->off, take);
    store->off += take;
    if (store->off == store->len && !(b->flags & BIO_FLAGS_MEM_RDONLY)) {
        store->off = 0;
        store->len = 0;
    }
    return (int)take;
}

// Makes space for more bytes behind the bytes held. The bytes a read took
// leave space at the front, so the bytes left move there first: a BIO
// that a program writes and reads in turns, and never empties, then
// keeps its storage near the bytes it holds.
static int memory_reserve(memory_store *store, size_t more) {
    if (store->off != 0) {
        memmove(store->owned, store->owned + store->off, store->len - store->off);
        store->len -= store->off;
        store->off = 0;
    }
    if (store->cap - store->len >= more) {
        return 1;
    }
    size_t grow = more > MEMORY_GROW_MIN ? more : MEMORY_GROW_MIN;
    size_t cap = store->cap + (store->cap > grow ? store->cap : grow);
    unsigned char *grown = OPENSSL_realloc(store->owned, cap);
    if (grown == NULL) {
        return 0;
    }
    store->owned = grown;
    store->bytes = grown;
    store->cap = cap;
    return 1;
}

static int memory_write(BIO *b, const char *in, int in_len) {
    memory_store *store = b->ptr;
    BIO_clear_retry_flags(b);
    if (b->flags & BIO_FLAGS_MEM_RDONLY) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_UNSUPPORTED, "a BIO of BIO_new_mem_buf takes no write");
        return -1;
    }
    if (!memory_reserve(store, (size_t)in_len)) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE, NULL);
        return -1;
    }
    memcpy(store->owned + store->len, in, (size_t)in_len);
    store->len += (size_t)in_len;
    return in_len;
}

static long memory_reset(const BIO *b, memory_store *store) {
    store->off = 0;
    if (!(b->flags & BIO_FLAGS_MEM_RDONLY)) {
        store->len = 0;
    }
    return 1;
}

// Points *parg at the store's BUF_MEM, which the call writes to name
// the bytes the BIO holds now.
static long memory_view(memory_store *store, void *parg) {
    if (parg == NULL) {
        return 0;
    }
    store->view.length = store->len - store->off;
    // OpenSSL's struct names the bytes without const. A BIO of
    // BIO_new_mem_buf holds the caller's bytes, and the layer writes
    // none of them through this pointer.
    store->view.data = store->bytes != NULL ? (char *)(store->bytes + store->off) : NULL;
    store->view.max = store->view.length;
    store->view.flags = 0;
    *(BUF_MEM **)parg = &store->view;
    return 1;
}

static long memory_ctrl(BIO *b, int cmd, long larg, void *parg) {
    memory_store *store = b->ptr;
    size_t held = store->len - store->off;
    switch (cmd) {
    case BIO_CTRL_RESET:
        return memory_reset(b, store);
    case BIO_CTRL_EOF:
        return held == 0;
    case BIO_CTRL_INFO:
        if (parg != NULL) {
            *(const unsigned char **)parg = store->bytes + store->off;
        }
        return held > LONG_MAX ? LONG_MAX : (long)held;
    case BIO_CTRL_PENDING:
        return held > LONG_MAX ? LONG_MAX : (long)held;
    case BIO_C_GET_BUF_MEM_PTR:
        return memory_view(store, parg);
    case BIO_C_SET_BUF_MEM_EOF_RETURN:
        store->eof_return = (int)larg;
        return 1;
    case BIO_CTRL_GET_CLOSE:
        return b->shutdown;
    case BIO_CTRL_SET_CLOSE:
        b->shutdown = (int)larg;
        return 1;
    case BIO_CTRL_FLUSH:
        return 1;
    default:
        return 0;
    }
}

static const BIO_METHOD memory_method = {
    .type = BIO_TYPE_MEM,
    .name = "memory buffer",
    .bwrite = memory_write,
    .bread = memory_read,
    .ctrl = memory_ctrl,
    .create = memory_create,
    .destroy = memory_destroy,
};

const BIO_METHOD *BIO_s_mem(void) {
    return &memory_method;
}

BIO *BIO_new_mem_buf(const void *buf, int len) {
    if (buf == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER, "BIO_new_mem_buf takes bytes");
        return NULL;
    }
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return NULL;
    }
    memory_store *store = bio->ptr;
    // The caller's memory, which the BIO reads and never writes or frees.
    store->bytes = buf;
    store->len = len < 0 ? strlen(buf) : (size_t)len;
    store->eof_return = 0;
    bio->flags |= BIO_FLAGS_MEM_RDONLY;
    return bio;
}
