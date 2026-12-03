// The file BIO: a file that the BIO opens to read (openssl/bio.h).
//
// OpenSSL's BIO_s_file also writes, appends, and takes a FILE that the
// program opened. The layer's reads of PEM text need a file to read
// alone, so BIO_C_SET_FILENAME refuses a mode that writes.
#include "bio_types.h"

#include <errno.h>
#include <stdio.h>

#include <openssl/bioerr.h>

#include "error_queue.h"

static int file_read(BIO *b, char *out, int out_len) {
    FILE *file = b->ptr;
    BIO_clear_retry_flags(b);
    size_t n = fread(out, 1, (size_t)out_len, file);
    if (n == 0 && ferror(file)) {
        ERRQ_PUT_SYSTEM(errno, "fread");
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_SYS_LIB, NULL);
        return -1;
    }
    return (int)n;
}

// Closes the file the BIO holds, where the BIO owns it.
static void file_release(BIO *b) {
    if (b->ptr != NULL && b->shutdown) {
        (void)fclose(b->ptr);
    }
    b->ptr = NULL;
    b->init = 0;
}

// BIO_C_SET_FILENAME: opens name in binary mode, as OpenSSL does where
// BIO_FP_TEXT is clear. Returns 1, or 0 with an error queued.
static long file_open(BIO *b, long mode, const char *name) {
    if ((mode & ~(long)BIO_CLOSE) != BIO_FP_READ) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_UNSUPPORTED, "the layer opens a file to read alone");
        return 0;
    }
    if (name == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER, "no file name");
        return 0;
    }
    file_release(b);
    FILE *file = fopen(name, "rb");
    if (file == NULL) {
        int error = errno;
        ERRQ_PUT_SYSTEM(error, "fopen");
        ERRQ_PUT(ERR_LIB_BIO, error == ENOENT ? BIO_R_NO_SUCH_FILE : ERR_R_SYS_LIB, NULL);
        return 0;
    }
    b->ptr = file;
    b->shutdown = (int)(mode & BIO_CLOSE);
    b->init = 1;
    return 1;
}

static long file_ctrl(BIO *b, int cmd, long larg, void *parg) {
    switch (cmd) {
    case BIO_C_SET_FILENAME:
        return file_open(b, larg, parg);
    case BIO_CTRL_EOF:
        return b->ptr != NULL && feof((FILE *)b->ptr);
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

// A file BIO starts with no file, and reads nothing until it has one.
static int file_create(BIO *b) {
    b->ptr = NULL;
    b->init = 0;
    return 1;
}

static int file_destroy(BIO *b) {
    file_release(b);
    return 1;
}

static const BIO_METHOD file_method = {
    .type = BIO_TYPE_FILE,
    .name = "FILE pointer",
    .bread = file_read,
    .ctrl = file_ctrl,
    .create = file_create,
    .destroy = file_destroy,
};

const BIO_METHOD *BIO_s_file(void) {
    return &file_method;
}
