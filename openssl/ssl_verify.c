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
};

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

void verify_report(SSL *s) {
    X509_STORE_CTX ctx = {(int)s->verify_result, NULL};
    if (s->verify_callback != NULL) {
        // The answer changes nothing: chapulin refused this peer.
        (void)s->verify_callback(0, &ctx);
    }
}

int verify_accepts(SSL *s) {
    X509_STORE_CTX ctx = {X509_V_OK, SSL_get0_peer_certificate(s)};
    if (s->verify_callback == NULL || s->verify_callback(1, &ctx) != 0) {
        return 1;
    }
    failure_alert(s, ALERT_CERTIFICATE_UNKNOWN);
    // The callback's own verdict, where it set one, as OpenSSL reports it.
    s->verify_result = ctx.error != X509_V_OK ? ctx.error : X509_V_ERR_UNSPECIFIED;
    (void)failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                         "the verify callback refused the peer that chapulin verified");
    return 0;
}
