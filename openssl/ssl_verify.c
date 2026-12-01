// A client's verify callback, and the X509_STORE_CTX it reads. Contracts
// in openssl/x509_vfy.h and ssl_calls.h.
//
// chapulin verifies the server's chain and name itself, in every
// handshake, and gives its caller no certificate. So the callback hears
// one verdict, chapulin's. It can refuse a server that chapulin
// verified. It cannot accept one that chapulin refused: that session is
// dead before the callback runs.
#include "ssl_calls.h"

#include "error_queue.h"

// The alert a client sends when its callback refuses the server: RFC
// 9846 §6.2's certificate_unknown, for a certificate that is not
// acceptable for a reason the other alerts do not name.
#define ALERT_CERTIFICATE_UNKNOWN 46

struct x509_store_ctx_st {
    int error;
};

int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx) {
    return ctx->error;
}

void X509_STORE_CTX_set_error(X509_STORE_CTX *ctx, int s) {
    ctx->error = s;
}

void verify_report(SSL *s) {
    X509_STORE_CTX ctx = {(int)s->verify_result};
    if (s->verify_callback != NULL) {
        // The answer changes nothing: chapulin refused this server.
        (void)s->verify_callback(0, &ctx);
    }
}

// Fails the connected session of s with a fatal alert, which goes out
// behind the client's Finished as far as the BIO takes it now.
static void fail_connected(SSL *s) {
    uint8_t alert[CH_ALERT_RECORD_LEN];
    size_t alert_len = 0;
    int failed = ch_fail_out(ch_tcp_tls(&s->session), ALERT_CERTIFICATE_UNKNOWN, alert,
                             sizeof alert, &alert_len);
    if (failed == CH_OK && transport_queue(s, alert, alert_len)) {
        (void)transport_flush(s);
    }
}

int verify_accepts(SSL *s) {
    X509_STORE_CTX ctx = {X509_V_OK};
    if (s->verify_callback == NULL || s->verify_callback(1, &ctx) != 0) {
        return 1;
    }
    fail_connected(s);
    // The callback's own verdict, where it set one, as OpenSSL reports it.
    s->verify_result = ctx.error != X509_V_OK ? ctx.error : X509_V_ERR_UNSPECIFIED;
    (void)failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                         "the verify callback refused the server that chapulin verified");
    return 0;
}
