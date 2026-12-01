// A kind of BIO that a program writes: BIO_meth_new and the calls that
// fill it (openssl/bio.h).
#include "bio_types.h"

#include <stdatomic.h>

#include "error_queue.h"

int BIO_get_new_index(void) {
    static atomic_int next_index = BIO_TYPE_START;
    int index = atomic_fetch_add(&next_index, 1);
    // An index is one byte of the type: BIO_TYPE_MASK. 128 kinds fit.
    return index > BIO_TYPE_MASK ? -1 : index;
}

BIO_METHOD *BIO_meth_new(int type, const char *name) {
    BIO_METHOD *method = OPENSSL_zalloc(sizeof *method);
    if (method == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    method->type = type;
    method->name = name;
    return method;
}

void BIO_meth_free(BIO_METHOD *biom) {
    OPENSSL_free(biom);
}

int BIO_meth_set_write(BIO_METHOD *biom, int (*write)(BIO *, const char *, int)) {
    biom->bwrite = write;
    return 1;
}

int BIO_meth_set_write_ex(BIO_METHOD *biom, int (*bwrite)(BIO *, const char *, size_t, size_t *)) {
    biom->bwrite_ex = bwrite;
    return 1;
}

int BIO_meth_set_read(BIO_METHOD *biom, int (*read)(BIO *, char *, int)) {
    biom->bread = read;
    return 1;
}

int BIO_meth_set_read_ex(BIO_METHOD *biom, int (*bread)(BIO *, char *, size_t, size_t *)) {
    biom->bread_ex = bread;
    return 1;
}

int BIO_meth_set_puts(BIO_METHOD *biom, int (*puts)(BIO *, const char *)) {
    biom->bputs = puts;
    return 1;
}

int BIO_meth_set_ctrl(BIO_METHOD *biom, long (*ctrl)(BIO *, int, long, void *)) {
    biom->ctrl = ctrl;
    return 1;
}

int BIO_meth_set_create(BIO_METHOD *biom, int (*create)(BIO *)) {
    biom->create = create;
    return 1;
}

int BIO_meth_set_destroy(BIO_METHOD *biom, int (*destroy)(BIO *)) {
    biom->destroy = destroy;
    return 1;
}
