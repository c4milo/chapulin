// The verify callback, and the X509_STORE_CTX it reads. Contracts in
// openssl/x509_vfy.h and ssl_calls.h.
//
// chapulin verifies the peer's chain itself: a server's chain and name
// in every handshake of a client, and a client's chain where a server
// asked for one. It gives its caller the certificates of a chain it
// verified, and none of one it refused. So the callback hears one
// verdict, chapulin's. It can refuse a peer that chapulin verified. It
// cannot accept one that chapulin refused: that session is dead before
// the callback runs.
#include "ssl_calls.h"

#include <stdatomic.h>

#include "error_queue.h"

// The alert a side sends when its callback refuses the peer: RFC 9846
// §6.2's certificate_unknown, for a certificate that is not acceptable
// for a reason the other alerts do not name.
#define ALERT_CERTIFICATE_UNKNOWN 46

struct x509_store_ctx_st {
    int error;
    // The leaf of the chain chapulin verified, or NULL for a chain it
    // refused, of which it gives no certificate.
    X509 *current;
    // The SSL that called the callback, at the index ssl_index holds. It
    // is a member of its own, so a handshake allocates nothing to give it.
    SSL *ssl;
    X509_STORE *store; // the store of the SSL's context, or NULL
    CRYPTO_EX_DATA ex_data;
};

// The index SSL_get_ex_data_X509_STORE_CTX_idx registered, or 0 before
// its first call.
static atomic_int ssl_index;

int SSL_get_ex_data_X509_STORE_CTX_idx(void) {
    int registered = atomic_load(&ssl_index);
    if (registered > 0) {
        return registered;
    }
    int taken = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_X509_STORE_CTX, 0, NULL, NULL, NULL, NULL);
    if (taken < 0) {
        return -1;
    }
    // Two threads may register at once. The first to store its index
    // keeps it, and the other gives its own back.
    int expected = 0;
    if (!atomic_compare_exchange_strong(&ssl_index, &expected, taken)) {
        (void)CRYPTO_free_ex_index(CRYPTO_EX_INDEX_X509_STORE_CTX, taken);
        return expected;
    }
    return taken;
}

// 1 when idx is the index at which the context holds its SSL.
static int is_ssl_index(int idx) {
    return idx > 0 && idx == atomic_load(&ssl_index);
}

int X509_STORE_CTX_set_ex_data(X509_STORE_CTX *ctx, int idx, void *data) {
    if (is_ssl_index(idx)) {
        ctx->ssl = data;
        return 1;
    }
    return CRYPTO_set_ex_data(&ctx->ex_data, idx, data);
}

void *X509_STORE_CTX_get_ex_data(const X509_STORE_CTX *ctx, int idx) {
    return is_ssl_index(idx) ? ctx->ssl : CRYPTO_get_ex_data(&ctx->ex_data, idx);
}

int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx) {
    return ctx->error;
}

void X509_STORE_CTX_set_error(X509_STORE_CTX *ctx, int s) {
    ctx->error = s;
}

int X509_STORE_CTX_get_error_depth(const X509_STORE_CTX *ctx) {
    (void)ctx;
    return 0; // chapulin reports one verdict and no place in the chain
}

X509 *X509_STORE_CTX_get_current_cert(const X509_STORE_CTX *ctx) {
    return ctx->current;
}

X509_STORE *X509_STORE_CTX_get0_store(const X509_STORE_CTX *ctx) {
    return ctx->store;
}

void X509_STORE_CTX_free(X509_STORE_CTX *ctx) {
    // Each context lives on the stack of run_callback, for one call of a
    // callback, and the layer makes no other.
    (void)ctx;
}

// The callback that hears the verdict of s: the one SSL_set_verify or its
// context gave it, or else its store's, as OpenSSL chooses. NULL where s
// has neither.
static SSL_verify_cb chosen_callback(const SSL *s) {
    if (s->verify_callback != NULL) {
        return s->verify_callback;
    }
    return s->store != NULL ? s->store->verify_cb : NULL;
}

// One call of the callback, with a context that lives for that call.
// Returns the callback's answer and writes the context's verdict.
static int run_callback(SSL *s, SSL_verify_cb callback, int preverify_ok, X509 *current,
                        int *error) {
    X509_STORE_CTX ctx = {
        *error, current, s, s->store, {NULL, NULL}
    };
    (void)CRYPTO_new_ex_data(CRYPTO_EX_INDEX_X509_STORE_CTX, &ctx, &ctx.ex_data);
    int answer = callback(preverify_ok, &ctx);
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_X509_STORE_CTX, &ctx, &ctx.ex_data);
    *error = ctx.error;
    return answer;
}

void verify_report(SSL *s) {
    int error = (int)s->verify_result;
    SSL_verify_cb callback = chosen_callback(s);
    if (callback != NULL) {
        // The answer changes nothing: chapulin refused this peer.
        (void)run_callback(s, callback, 0, NULL, &error);
    }
}

int verify_accepts(SSL *s) {
    int error = X509_V_OK;
    SSL_verify_cb callback = chosen_callback(s);
    if (callback == NULL ||
        run_callback(s, callback, 1, SSL_get0_peer_certificate(s), &error) != 0) {
        return 1;
    }
    failure_alert(s, ALERT_CERTIFICATE_UNKNOWN);
    // The callback's own verdict, where it set one, as OpenSSL reports it.
    s->verify_result = error != X509_V_OK ? error : X509_V_ERR_UNSPECIFIED;
    (void)failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                         "the verify callback refused the peer that chapulin verified");
    return 0;
}
