// The info callback and the text of a connection's state. Contract in
// openssl/ssl_ctx.h, openssl/ssl.h and ssl_calls.h.
//
// chapulin reports a session's state and no step of its handshake
// (session_report.h), so the layer has four events to report and four
// texts to give.
#include "ssl_calls.h"

void SSL_CTX_set_info_callback(SSL_CTX *ctx, void (*cb)(const SSL *ssl, int type, int val)) {
    ctx->info_callback = cb;
}

void info_report(const SSL *s, int type, int val) {
    if (s->ctx->info_callback != NULL) {
        s->ctx->info_callback(s, type, val);
    }
}

const char *SSL_state_string_long(const SSL *s) {
    switch (s->phase) {
    case SSL_PHASE_NEW:
        return "before SSL initialization";
    case SSL_PHASE_CONNECTED:
        return "SSL negotiation finished successfully";
    case SSL_PHASE_FAILED:
        return "error";
    default:
        return "unknown state";
    }
}
