// A context's store: SSL_CTX_get_cert_store and the X509_STORE calls.
// Contract in openssl/x509_vfy.h and openssl/ssl_ctx.h.
//
// OpenSSL's store holds roots, certificate revocation lists and the
// flags of a verification. The store is a name for the context's roots
// and revocation lists, and it takes the two flags of a check against the
// lists, which a server makes of its client's chain (docs/decisions.md
// 259).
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
    const unsigned long crl_flags = X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL;
    if ((flags & ~crl_flags) == 0) {
        // OpenSSL sets the flags beside the ones set before, and checks the
        // lists only under X509_V_FLAG_CRL_CHECK. A client's context
        // refuses them when its connection starts (ssl_config.c).
        xs->ctx->crl_flags |= flags;
        return 1;
    }
    // A program may not read this result, as PostgreSQL's server does
    // not, so the context remembers the refusal and config_start fails
    // each connection for it.
    xs->ctx->store_refused = 1;
    ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
             "chapulin takes no verification flag but the two of a revocation list check");
    return 0;
}
