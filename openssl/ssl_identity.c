// The identity one connection presents: its context's, or one of its
// own that SSL_use_PrivateKey_file makes from the context's chain that
// waits for its key. A program such as libpq loads the chain on the
// context and the key on the connection, as OpenSSL allows. Contract in
// openssl/ssl.h and ssl_calls.h.
#include "ssl_calls.h"

#include <openssl/crypto.h>

#include "cpu_statement.h"
#include "error_queue.h"

own_identity *ssl_identity(const SSL *s) {
    return s->identity != NULL ? s->identity : &s->ctx->identity;
}

void ssl_identity_free(SSL *s) {
    if (s->identity != NULL) {
        own_identity_free(s->identity);
        OPENSSL_free(s->identity);
        s->identity = NULL;
    }
}

// Makes s's identity, with a copy of the context's chain that waits for
// its key. Returns 1, or 0 with an error queued and s as it was.
static int identity_make(SSL *s) {
    own_identity *identity = OPENSSL_zalloc(sizeof *identity);
    if (identity == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    if (!own_identity_copy_waiting(identity, &s->ctx->identity)) {
        OPENSSL_free(identity);
        return 0;
    }
    s->identity = identity;
    return 1;
}

int SSL_use_PrivateKey_file(SSL *ssl, const char *file, int type) {
    if (!ssl_key_filetype_is_known(type)) {
        return 0;
    }
    if (ssl->phase != SSL_PHASE_NEW) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                 "the connection's handshake has started");
        return 0;
    }
    int made = ssl->identity == NULL;
    if (made && !identity_make(ssl)) {
        return 0;
    }
    // chapulin computes the key's public half and signs with it once, so
    // the call runs under the timing its sessions run under.
    uint64_t entered = cpu_timing_enter();
    int loaded = own_identity_load_key(ssl->identity, file, type == SSL_FILETYPE_ASN1,
                                       cpu_statement_value());
    cpu_timing_leave(entered);
    if (!loaded && made) {
        ssl_identity_free(ssl);
    }
    return loaded;
}

// OpenSSL's header names the connection ctx, and so does this one.
int SSL_check_private_key(const SSL *ctx) {
    if (ctx->identity == NULL) {
        return SSL_CTX_check_private_key(ctx->ctx);
    }
    if (!own_identity_is_set(ctx->identity)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NO_CERTIFICATE_ASSIGNED, NULL);
        return 0;
    }
    return 1;
}

X509 *SSL_get_certificate(const SSL *ssl) {
    return ssl != NULL ? own_identity_certificate(ssl_identity(ssl)) : NULL;
}

EVP_PKEY *SSL_get_privatekey(const SSL *ssl) {
    return ssl != NULL ? own_identity_private_key(ssl_identity(ssl)) : NULL;
}
