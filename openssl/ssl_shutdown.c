// SSL_shutdown and SSL_get_error. Contract in openssl/ssl.h.
#include "ssl_calls.h"

#include "cpu_statement.h"
#include "error_queue.h"

static int shutdown_error(SSL *s, int reason, const char *detail) {
    ERRQ_PUT_TEXT(ERR_LIB_SSL, reason, detail);
    s->last_error = SSL_ERROR_SSL;
    return -1;
}

// Seals this side's close_notify into the output, which is empty.
// chapulin then wipes the session's keys (ch_close_out). Returns 0 when
// chapulin sealed none, which a connected session never answers.
static int seal_close_notify(SSL *s) {
    size_t alert_len = 0;
    if (ch_close_out(ch_tcp_tls(&s->session), s->output, s->output_cap, &alert_len) != CH_OK) {
        return 0;
    }
    s->output_off = 0;
    s->output_len = alert_len;
    s->shutdown |= SSL_SENT_SHUTDOWN;
    info_report(s, SSL_CB_WRITE_ALERT, INFO_ALERT_WARNING(0));
    return 1;
}

// Sends what the output holds, and after it this side's close_notify
// when no call sealed one yet. The close_notify is sealed only once the
// output is empty: a record that still waits there may fill the output,
// and a close_notify with no buffer would never go out. Returns a
// TRANSPORT_ value.
static int send_close(SSL *s, int sent_before) {
    int moved = transport_flush(s);
    if (moved != TRANSPORT_DONE || sent_before) {
        return moved;
    }
    if (!seal_close_notify(s)) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR, "chapulin sealed no close_notify");
        s->last_error = SSL_ERROR_SSL;
        return TRANSPORT_FAILED;
    }
    return transport_flush(s);
}

static int shut_down(SSL *s) {
    if (s->phase != SSL_PHASE_CONNECTED) {
        return shutdown_error(s,
                              s->phase == SSL_PHASE_FAILED ? SSL_R_PROTOCOL_IS_SHUTDOWN
                                                           : SSL_R_SHUTDOWN_WHILE_IN_INIT,
                              "SSL_shutdown takes a session whose handshake is complete");
    }
    int sent_before = (s->shutdown & SSL_SENT_SHUTDOWN) != 0;
    int output_pending = s->output_len != 0;
    int moved = send_close(s, sent_before);
    if (moved != TRANSPORT_DONE) {
        return moved == TRANSPORT_AGAIN ? -1 : failure_transport(s, moved);
    }
    if (s->shutdown & SSL_RECEIVED_SHUTDOWN) {
        return 1;
    }
    if (!sent_before || output_pending) {
        // This call sent the close_notify, and the peer's has not arrived.
        s->last_error = SSL_ERROR_SYSCALL;
        return 0;
    }
    return shutdown_error(s, SSL_R_PROTOCOL_IS_SHUTDOWN,
                          "the layer reads nothing after its close_notify, the peer's included");
}

int SSL_shutdown(SSL *s) {
    uint64_t entered = cpu_timing_enter();
    int done = shut_down(s);
    cpu_timing_leave(entered);
    return done;
}

int SSL_get_shutdown(const SSL *ssl) {
    return ssl->shutdown;
}

int SSL_get_error(const SSL *s, int ret_code) {
    if (ret_code > 0) {
        return SSL_ERROR_NONE;
    }
    // Each call that returns 0 or less writes why. The answer does not
    // read the error queue, as OpenSSL 4 does not.
    return s->last_error != SSL_ERROR_NONE ? s->last_error : SSL_ERROR_SYSCALL;
}

int SSL_want(const SSL *s) {
    return s->want;
}
