// A context's store: SSL_CTX_get_cert_store and the X509_STORE calls.
// Contract in openssl/x509_vfy.h and openssl/ssl_ctx.h.
//
// OpenSSL's store holds roots, certificate revocation lists and the
// flags of a verification. chapulin takes roots alone, so the store is a
// name for the context's roots, and a flag is refused.
#include "ssl_calls.h"

#include <openssl/x509_vfy.h>

#include "error_queue.h"

X509_STORE *SSL_CTX_get_cert_store(const SSL_CTX *ctx) {
    // The store names its context, so a const context gives it with no
    // cast: the program changes the context's roots through it.
    return &ctx->store.ctx->store;
}

int X509_STORE_load_locations(X509_STORE *s, const char *file, const char *dir) {
    return SSL_CTX_load_verify_locations(s->ctx, file, dir);
}

int X509_STORE_set_ex_data(X509_STORE *xs, int idx, void *data) {
    return CRYPTO_set_ex_data(&xs->ex_data, idx, data);
}

void *X509_STORE_get_ex_data(const X509_STORE *xs, int idx) {
    return CRYPTO_get_ex_data(&xs->ex_data, idx);
}

int X509_STORE_set_flags(X509_STORE *xs, unsigned long flags) {
    if (flags == 0) {
        return 1;
    }
    // A program may not read this result, as PostgreSQL's server does
    // not, so the context remembers the refusal and config_start fails
    // each connection for it.
    xs->ctx->store_refused = 1;
    ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
             "chapulin takes no verification flag and checks no certificate revocation list");
    return 0;
}
