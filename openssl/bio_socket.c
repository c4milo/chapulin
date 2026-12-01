// The socket BIO: read() and write() on a descriptor the program opened
// (openssl/bio.h). The layer makes no socket and opens no connection
// here.
#include "bio_types.h"

#include <errno.h>
#include <unistd.h>

#include "error_queue.h"

static int socket_read(BIO *b, char *out, int out_len) {
    BIO_clear_retry_flags(b);
    ssize_t n = read(b->num, out, (size_t)out_len);
    if (n == 0) {
        BIO_set_flags(b, BIO_FLAGS_IN_EOF);
    }
    if (n < 0 && BIO_sock_should_retry(-1)) {
        BIO_set_retry_read(b);
    }
    return (int)n;
}

static int socket_write(BIO *b, const char *in, int in_len) {
    BIO_clear_retry_flags(b);
    ssize_t n = write(b->num, in, (size_t)in_len);
    if (n <= 0 && BIO_sock_should_retry((int)n)) {
        BIO_set_retry_write(b);
    }
    return (int)n;
}

static long set_descriptor(BIO *b, long close_flag, const int *descriptor) {
    if (descriptor == NULL) {
        return 0;
    }
    if (b->init && b->shutdown) {
        (void)close(b->num);
    }
    b->num = *descriptor;
    b->shutdown = (int)close_flag;
    b->init = 1;
    b->flags = 0;
    return 1;
}

static long get_descriptor(const BIO *b, int *descriptor) {
    if (!b->init) {
        return -1;
    }
    if (descriptor != NULL) {
        *descriptor = b->num;
    }
    return b->num;
}

static long socket_ctrl(BIO *b, int cmd, long larg, void *parg) {
    switch (cmd) {
    case BIO_C_SET_FD:
        return set_descriptor(b, larg, parg);
    case BIO_C_GET_FD:
        return get_descriptor(b, parg);
    case BIO_CTRL_GET_CLOSE:
        return b->shutdown;
    case BIO_CTRL_SET_CLOSE:
        b->shutdown = (int)larg;
        return 1;
    case BIO_CTRL_EOF:
        return (b->flags & BIO_FLAGS_IN_EOF) != 0;
    case BIO_CTRL_FLUSH:
        return 1;
    default:
        return 0;
    }
}

static int socket_create(BIO *b) {
    b->init = 0;
    b->num = -1;
    return 1;
}

static int socket_destroy(BIO *b) {
    if (b->init && b->shutdown) {
        (void)close(b->num);
    }
    return 1;
}

static const BIO_METHOD socket_method = {
    .type = BIO_TYPE_SOCKET,
    .name = "socket",
    .bwrite = socket_write,
    .bread = socket_read,
    .ctrl = socket_ctrl,
    .create = socket_create,
    .destroy = socket_destroy,
};

const BIO_METHOD *BIO_s_socket(void) {
    return &socket_method;
}

BIO *BIO_new_socket(int sock, int close_flag) {
    BIO *bio = BIO_new(BIO_s_socket());
    if (bio != NULL) {
        (void)BIO_set_fd(bio, sock, close_flag);
    }
    return bio;
}
