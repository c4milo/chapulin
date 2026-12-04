// A store: X509_STORE_new and the X509_STORE calls, the file lookup, and
// the context's store. Contract in openssl/x509_vfy.h and
// openssl/ssl_ctx.h.
//
// OpenSSL's store holds roots, certificate revocation lists and the
// flags of a verification. The layer's store holds the roots and lists
// that chapulin's sessions take, and the flags that choose which of them
// a session takes: the two of a check against the lists, which a server
// makes of its client's chain (docs/decisions.md 262), and the two that
// choose which roots end a path (docs/decisions.md 263).
#include "ssl_calls.h"

#include <openssl/x509_vfy.h>

#include "error_queue.h"

// The flags X509_STORE_set_flags takes.
#define STORE_FLAGS_TAKEN                                                                          \
    (X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL | X509_V_FLAG_TRUSTED_FIRST |               \
     X509_V_FLAG_PARTIAL_CHAIN)

// A lookup method: the call that gives a store's lookup of the method's
// kind. X509_LOOKUP_file gives the one method the layer has.
struct x509_lookup_method_st {
    X509_LOOKUP *(*lookup)(X509_STORE *xs);
};

static X509_LOOKUP *store_file_lookup(X509_STORE *xs) {
    return &xs->file_lookup;
}

static X509_LOOKUP_METHOD file_method = {store_file_lookup};

X509_STORE *X509_STORE_new(void) {
    X509_STORE *store = OPENSSL_zalloc(sizeof *store);
    if (store == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    atomic_init(&store->references, 1);
    store->file_lookup.store = store;
    // Last, so each callback of the program's indexes reads a whole store.
    (void)CRYPTO_new_ex_data(CRYPTO_EX_INDEX_X509_STORE, store, &store->ex_data);
    return store;
}

int X509_STORE_up_ref(X509_STORE *xs) {
    return atomic_fetch_add(&xs->references, 1) > 0;
}

void X509_STORE_free(X509_STORE *xs) {
    if (xs == NULL || atomic_fetch_sub(&xs->references, 1) > 1) {
        return;
    }
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_X509_STORE, xs, &xs->ex_data);
    trust_roots_free(&xs->roots);
    OPENSSL_free(xs);
}

X509_STORE *SSL_CTX_get_cert_store(const SSL_CTX *ctx) {
    return ctx->store;
}

void SSL_CTX_set_cert_store(SSL_CTX *ctx, X509_STORE *store) {
    X509_STORE_free(ctx->store);
    ctx->store = store;
}

void SSL_CTX_set1_cert_store(SSL_CTX *ctx, X509_STORE *store) {
    if (store != NULL) {
        (void)X509_STORE_up_ref(store);
    }
    SSL_CTX_set_cert_store(ctx, store);
}

// 1 while the program may still change the roots and the lists of xs.
// A store that a session read refuses, with an error queued: the
// session points into both.
static int store_changeable(const X509_STORE *xs) {
    if (atomic_load(&xs->in_use)) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                 "a session started on the store: load roots and lists before the first "
                 "handshake call");
        return 0;
    }
    return 1;
}

int X509_STORE_load_file(X509_STORE *xs, const char *file) {
    return store_changeable(xs) && trust_roots_add_file(&xs->roots, file);
}

int X509_STORE_load_path(X509_STORE *xs, const char *path) {
    return store_changeable(xs) && trust_roots_add_directory(&xs->roots, path);
}

int X509_STORE_load_locations(X509_STORE *xs, const char *file, const char *dir) {
    if (file == NULL && dir == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER, "no file and no directory of roots");
        return 0;
    }
    if (file != NULL && !X509_STORE_load_file(xs, file)) {
        return 0;
    }
    return dir == NULL || X509_STORE_load_path(xs, dir);
}

int X509_STORE_set_default_paths(X509_STORE *xs) {
    return store_changeable(xs) && trust_roots_add_defaults(&xs->roots);
}

// OpenSSL queues ERR_R_X509_LIB for an object that it does not add,
// NULL among them.
int X509_STORE_add_cert(X509_STORE *xs, CH_OPENSSL_API_CONST X509 *x) {
    if (x == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_X509_LIB, "no certificate");
        return 0;
    }
    return store_changeable(xs) && trust_roots_add_certificate(&xs->roots, x);
}

int X509_STORE_add_crl(X509_STORE *xs, X509_CRL *x) {
    if (x == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_X509_LIB, "no revocation list");
        return 0;
    }
    return store_changeable(xs) && trust_roots_add_crl(&xs->roots, x);
}

X509_LOOKUP_METHOD *X509_LOOKUP_file(void) {
    return &file_method;
}

X509_LOOKUP *X509_STORE_add_lookup(X509_STORE *xs, X509_LOOKUP_METHOD *m) {
    if (m == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER, "no lookup method");
        return NULL;
    }
    return m->lookup(xs);
}

// OpenSSL's X509_load_crl_file reads the X509 CRL blocks of a file and
// returns how many it added. ch_crls_from_pem takes or refuses a file
// whole, so the layer adds every list of the file or none.
int X509_load_crl_file(X509_LOOKUP *ctx, const char *file, int type) {
    if (type != X509_FILETYPE_PEM) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED, "the layer reads PEM files of lists alone");
        return 0;
    }
    trust_roots *roots = &ctx->store->roots;
    size_t before = roots->crl_count;
    if (!store_changeable(ctx->store) || !trust_roots_add_crl_file(roots, file)) {
        return 0;
    }
    return (int)(roots->crl_count - before);
}

int X509_STORE_set_ex_data(X509_STORE *xs, int idx, void *data) {
    return CRYPTO_set_ex_data(&xs->ex_data, idx, data);
}

void *X509_STORE_get_ex_data(const X509_STORE *xs, int idx) {
    return CRYPTO_get_ex_data(&xs->ex_data, idx);
}

int X509_STORE_set_flags(X509_STORE *xs, unsigned long flags) {
    if ((flags & ~(unsigned long)STORE_FLAGS_TAKEN) == 0) {
        // OpenSSL sets the flags beside the ones set before. A session
        // reads them when it starts (ssl_config.c).
        xs->flags |= flags;
        return 1;
    }
    // A program may not read this result, as PostgreSQL's server does
    // not, so the store remembers the refusal and config_start fails
    // each connection that reads the store.
    xs->refused = 1;
    ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
             "chapulin takes no verification flag but the two of a revocation list check, "
             "X509_V_FLAG_PARTIAL_CHAIN and X509_V_FLAG_TRUSTED_FIRST");
    return 0;
}
