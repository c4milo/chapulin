// The calls every kind of BIO shares. Contract in openssl/bio.h.
#include "bio_types.h"

#include <limits.h>
#include <string.h>

#include "error_queue.h"

BIO *BIO_new(const BIO_METHOD *type) {
    if (type == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER, "BIO_new takes a kind");
        return NULL;
    }
    BIO *bio = OPENSSL_zalloc(sizeof *bio);
    if (bio == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    bio->method = type;
    bio->shutdown = BIO_CLOSE;
    atomic_init(&bio->references, 1);
    if (type->create != NULL && type->create(bio) <= 0) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_INIT_FAIL, "the kind's create call refused");
        OPENSSL_free(bio);
        return NULL;
    }
    if (type->create == NULL) {
        bio->init = 1;
    }
    return bio;
}

int BIO_up_ref(BIO *a) {
    if (a == NULL) {
        return 0;
    }
    return atomic_fetch_add(&a->references, 1) > 0;
}

int BIO_free(BIO *a) {
    if (a == NULL) {
        return 0;
    }
    if (atomic_fetch_sub(&a->references, 1) > 1) {
        return 1;
    }
    if (a->method->destroy != NULL) {
        (void)a->method->destroy(a);
    }
    OPENSSL_free(a);
    return 1;
}

void BIO_vfree(BIO *a) {
    (void)BIO_free(a);
}

// Frees a and the BIOs behind it. It stops at a BIO that another holder
// keeps, because what lies behind that BIO is that holder's.
void BIO_free_all(BIO *a) {
    while (a != NULL) {
        BIO *next = a->next_bio;
        int shared = atomic_load(&a->references) > 1;
        (void)BIO_free(a);
        if (shared) {
            return;
        }
        a = next;
    }
}

static int usable(const BIO *b) {
    if (b == NULL || b->method == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    if (!b->init) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_INIT_FAIL, "the BIO is not ready: it has no descriptor yet");
        return 0;
    }
    return 1;
}

// A kind's read call returns what BIO_read returns: 0 for an input that
// ended, and less for a call to make again or a failure. So BIO_read
// hands that value on unchanged.
int BIO_read(BIO *b, void *data, int dlen) {
    if (dlen <= 0) {
        return 0;
    }
    if (!usable(b)) {
        return -1;
    }
    if (b->method->bread != NULL) {
        return b->method->bread(b, data, dlen);
    }
    if (b->method->bread_ex == NULL) {
        return -2;
    }
    size_t readbytes = 0;
    int ok = b->method->bread_ex(b, data, (size_t)dlen, &readbytes);
    return ok > 0 ? (int)readbytes : ok;
}

int BIO_read_ex(BIO *b, void *data, size_t dlen, size_t *readbytes) {
    *readbytes = 0;
    if (!usable(b) || dlen == 0) {
        return 0;
    }
    if (b->method->bread_ex != NULL) {
        return b->method->bread_ex(b, data, dlen, readbytes) > 0;
    }
    int n = BIO_read(b, data, dlen > INT_MAX ? INT_MAX : (int)dlen);
    if (n <= 0) {
        return 0;
    }
    *readbytes = (size_t)n;
    return 1;
}

int BIO_write(BIO *b, const void *data, int dlen) {
    if (dlen <= 0) {
        return 0;
    }
    if (!usable(b)) {
        return -1;
    }
    if (b->method->bwrite != NULL) {
        return b->method->bwrite(b, data, dlen);
    }
    if (b->method->bwrite_ex == NULL) {
        return -2;
    }
    size_t written = 0;
    int ok = b->method->bwrite_ex(b, data, (size_t)dlen, &written);
    return ok > 0 ? (int)written : ok;
}

int BIO_write_ex(BIO *b, const void *data, size_t dlen, size_t *written) {
    *written = 0;
    if (!usable(b) || dlen == 0) {
        return 0;
    }
    if (b->method->bwrite_ex != NULL) {
        return b->method->bwrite_ex(b, data, dlen, written) > 0;
    }
    int n = BIO_write(b, data, dlen > INT_MAX ? INT_MAX : (int)dlen);
    if (n <= 0) {
        return 0;
    }
    *written = (size_t)n;
    return 1;
}

int BIO_puts(BIO *bp, const char *buf) {
    if (bp != NULL && bp->method != NULL && bp->method->bputs != NULL && bp->init) {
        return bp->method->bputs(bp, buf);
    }
    size_t len = strlen(buf);
    return BIO_write(bp, buf, len > INT_MAX ? INT_MAX : (int)len);
}

long BIO_ctrl(BIO *bp, int cmd, long larg, void *parg) {
    if (bp == NULL || bp->method == NULL || bp->method->ctrl == NULL) {
        return -2;
    }
    return bp->method->ctrl(bp, cmd, larg, parg);
}

long BIO_int_ctrl(BIO *bp, int cmd, long larg, int iarg) {
    int value = iarg;
    return BIO_ctrl(bp, cmd, larg, &value);
}

void *BIO_ptr_ctrl(BIO *bp, int cmd, long larg) {
    void *answer = NULL;
    return BIO_ctrl(bp, cmd, larg, (void *)&answer) <= 0 ? NULL : answer;
}

size_t BIO_ctrl_pending(BIO *b) {
    long n = BIO_ctrl(b, BIO_CTRL_PENDING, 0, NULL);
    return n > 0 ? (size_t)n : 0;
}

size_t BIO_ctrl_wpending(BIO *b) {
    long n = BIO_ctrl(b, BIO_CTRL_WPENDING, 0, NULL);
    return n > 0 ? (size_t)n : 0;
}

#if CH_OPENSSL_API >= 4
int BIO_eof(BIO *b) {
    return (int)BIO_ctrl(b, BIO_CTRL_EOF, 0, NULL);
}
#endif

void BIO_set_flags(BIO *b, int flags) {
    b->flags |= flags;
}

void BIO_clear_flags(BIO *b, int flags) {
    b->flags &= ~flags;
}

int BIO_test_flags(const BIO *b, int flags) {
    return b->flags & flags;
}

int BIO_get_retry_reason(BIO *bio) {
    return bio->retry_reason;
}

void BIO_set_retry_reason(BIO *bio, int reason) {
    bio->retry_reason = reason;
}

BIO *BIO_push(BIO *b, BIO *append) {
    if (b == NULL) {
        return append;
    }
    BIO *last = b;
    while (last->next_bio != NULL) {
        last = last->next_bio;
    }
    last->next_bio = append;
    if (append != NULL) {
        append->prev_bio = last;
    }
    return b;
}

BIO *BIO_pop(BIO *b) {
    if (b == NULL) {
        return NULL;
    }
    BIO *behind = b->next_bio;
    if (b->prev_bio != NULL) {
        b->prev_bio->next_bio = behind;
    }
    if (behind != NULL) {
        behind->prev_bio = b->prev_bio;
    }
    b->next_bio = NULL;
    b->prev_bio = NULL;
    return behind;
}

BIO *BIO_next(BIO *b) {
    return b != NULL ? b->next_bio : NULL;
}

int BIO_method_type(const BIO *b) {
    return b->method->type;
}

const char *BIO_method_name(const BIO *b) {
    return b->method->name;
}

void BIO_set_data(BIO *a, void *ptr) {
    a->ptr = ptr;
}

void *BIO_get_data(BIO *a) {
    return a->ptr;
}

void BIO_set_init(BIO *a, int init) {
    a->init = init;
}

int BIO_get_init(BIO *a) {
    return a->init;
}

void BIO_set_shutdown(BIO *a, int shut) {
    a->shutdown = shut;
}

int BIO_get_shutdown(BIO *a) {
    return a->shutdown;
}
