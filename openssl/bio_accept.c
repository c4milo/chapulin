// The accept BIO: a listening socket that hands out one socket BIO for
// each connection (openssl/bio.h). No TLS byte passes here.
#include "bio_types.h"

#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bio_address.h"
#include "error_queue.h"

typedef struct {
    char *host;    // NULL for every address
    char *service; // the port, as text
    int bind_mode; // BIO_BIND_ bits
    int nonblocking;
} accept_state;

static int accept_create(BIO *b) {
    accept_state *state = OPENSSL_zalloc(sizeof *state);
    if (state == NULL) {
        return 0;
    }
    b->ptr = state;
    b->num = -1;
    b->init = 0;
    return 1;
}

static int accept_destroy(BIO *b) {
    accept_state *state = b->ptr;
    if (b->num >= 0 && b->shutdown) {
        (void)close(b->num);
    }
    if (state != NULL) {
        OPENSSL_free(state->host);
        OPENSSL_free(state->service);
        OPENSSL_free(state);
    }
    b->ptr = NULL;
    return 1;
}

// Cuts "port", "host:port" or "[host]:port" into state's host and
// service. A host of "*" or none is every address. Returns 0 when the
// text has no port or the allocation fails.
static int parse_host_port(accept_state *state, const char *host_port) {
    const char *colon = strrchr(host_port, ':');
    const char *service = colon != NULL ? colon + 1 : host_port;
    size_t host_len = colon != NULL ? (size_t)(colon - host_port) : 0;
    const char *host = host_port;
    if (host_len >= 2 && host[0] == '[' && host[host_len - 1] == ']') {
        host++;
        host_len -= 2;
    }
    if (*service == '\0') {
        return 0;
    }
    state->service = OPENSSL_strdup(service);
    if (state->service == NULL) {
        return 0;
    }
    if (host_len == 0 || (host_len == 1 && host[0] == '*')) {
        return 1;
    }
    state->host = OPENSSL_zalloc(host_len + 1);
    if (state->host == NULL) {
        return 0;
    }
    memcpy(state->host, host, host_len);
    return 1;
}

// Makes the listening socket: the first address of the lookup that
// binds. Returns 1, or 0 with an error queued.
static long start_listening(BIO *b, const accept_state *state) {
    BIO_ADDRINFO *found = NULL;
    if (!BIO_lookup_ex(state->host, state->service, BIO_LOOKUP_SERVER, AF_UNSPEC, SOCK_STREAM, 0,
                       &found)) {
        return 0;
    }
    int options = state->bind_mode | (state->nonblocking ? BIO_SOCK_NONBLOCK : 0);
    for (const BIO_ADDRINFO *ai = found; ai != NULL && b->num < 0; ai = BIO_ADDRINFO_next(ai)) {
        int sock = BIO_socket(BIO_ADDRINFO_family(ai), SOCK_STREAM, 0, 0);
        if (sock < 0) {
            continue;
        }
        if (BIO_listen(sock, BIO_ADDRINFO_address(ai), options)) {
            b->num = sock;
        } else {
            (void)close(sock);
        }
    }
    BIO_ADDRINFO_free(found);
    if (b->num < 0) {
        return 0;
    }
    ERR_clear_error();
    b->init = 1;
    return 1;
}

// Accepts one connection and puts its socket BIO behind b.
static long accept_one(BIO *b, const accept_state *state) {
    BIO_clear_retry_flags(b);
    int sock = BIO_accept_ex(b->num, NULL, state->nonblocking ? BIO_SOCK_NONBLOCK : 0);
    if (sock < 0) {
        if (BIO_sock_should_retry(-1)) {
            BIO_set_retry_special(b);
            b->retry_reason = BIO_RR_ACCEPT;
        }
        return -1;
    }
    BIO *connection = BIO_new_socket(sock, BIO_CLOSE);
    if (connection == NULL) {
        (void)close(sock);
        return 0;
    }
    // One connection waits behind the accept BIO at a time: a program
    // that took none of the last one loses it here.
    BIO_free_all(BIO_pop(b));
    (void)BIO_push(b, connection);
    return 1;
}

static long accept_ctrl(BIO *b, int cmd, long larg, void *parg) {
    accept_state *state = b->ptr;
    switch (cmd) {
    case BIO_C_DO_STATE_MACHINE:
        return b->num < 0 ? start_listening(b, state) : accept_one(b, state);
    case BIO_C_SET_BIND_MODE:
        state->bind_mode = (int)larg;
        return 1;
    case BIO_C_GET_BIND_MODE:
        return state->bind_mode;
    case BIO_C_SET_NBIO:
        state->nonblocking = larg != 0;
        return 1;
    case BIO_C_GET_FD:
        if (parg != NULL) {
            *(int *)parg = b->num;
        }
        return b->num;
    case BIO_CTRL_GET_CLOSE:
        return b->shutdown;
    case BIO_CTRL_SET_CLOSE:
        b->shutdown = (int)larg;
        return 1;
    default:
        return 0;
    }
}

static const BIO_METHOD accept_method = {
    .type = BIO_TYPE_ACCEPT,
    .name = "socket accept",
    .ctrl = accept_ctrl,
    .create = accept_create,
    .destroy = accept_destroy,
};

const BIO_METHOD *BIO_s_accept(void) {
    return &accept_method;
}

BIO *BIO_new_accept(const char *host_port) {
    BIO *bio = BIO_new(BIO_s_accept());
    if (bio == NULL) {
        return NULL;
    }
    if (host_port == NULL || !parse_host_port(bio->ptr, host_port)) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_PASSED_INVALID_ARGUMENT, "BIO_new_accept takes [host:]port");
        (void)BIO_free(bio);
        return NULL;
    }
    return bio;
}
