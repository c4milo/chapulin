// SSL_write. Contract in openssl/ssl.h.
//
// The call copies each piece of the program's bytes into the SSL's
// output once, behind space for a record header, and chapulin seals the
// piece where it lies (ch_seal_in_place). No call here allocates.
#include "ssl_calls.h"

#include <limits.h>
#include <string.h>

#include "cpu_statement.h"
#include "error_queue.h"

// Seals the next piece of buf into the output. Returns 1, or -1 when
// chapulin failed the session.
static int seal_piece(SSL *s, const uint8_t *buf, size_t num) {
    ch_tls *t = ch_tcp_tls(&s->session);
    uint8_t *records = s->output + SSL_SIDE_CAP;
    size_t records_cap = SSL_OUTPUT_CAP - SSL_SIDE_CAP;
    size_t writable = ch_writable_len(t, records_cap);
    size_t left = num - s->write_sealed;
    size_t piece = left < writable ? left : writable;
    ch_seal_result sealed = {0, 0};
    memcpy(records + REC_HDR, buf + s->write_sealed, piece);
    int rc = ch_seal_in_place(t, records, records_cap, piece, s->output, SSL_SIDE_CAP, &sealed);
    // chapulin writes one record beside the data's: a KeyUpdate, which
    // goes out before them, or the alert of a failure. The layer moves it
    // up against the records, so one run of bytes goes to the BIO.
    s->output_off = SSL_SIDE_CAP - sealed.side_len;
    memmove(s->output + s->output_off, s->output, sealed.side_len);
    s->output_len = SSL_SIDE_CAP + (rc == CH_OK ? sealed.records_len : 0);
    if (rc != CH_OK || piece == 0) {
        // A piece of 0 bytes: the session can seal nothing, and failed.
        (void)transport_flush(s);
        return failure_record(s, rc != CH_OK ? rc : CH_ECAP);
    }
    s->write_sealed += piece;
    return 1;
}

// 1 when s can write, and -1 with s->last_error set when it cannot.
static int writable(SSL *s, size_t num) {
    if (s->phase != SSL_PHASE_CONNECTED && handshake_run(s) != 1) {
        return -1;
    }
    if (s->shutdown & SSL_SENT_SHUTDOWN) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_PROTOCOL_IS_SHUTDOWN, "this side sent its close_notify");
        s->last_error = SSL_ERROR_SSL;
        return -1;
    }
    if (num < s->write_sealed) {
        // The layer holds records of more bytes than this call names.
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_WRITE_RETRY,
                 "a write made again names the same bytes and the same length");
        s->last_error = SSL_ERROR_SSL;
        return -1;
    }
    return 1;
}

// Returns 1 with the count in *written, or -1.
static int write_bytes(SSL *s, const uint8_t *buf, size_t num, size_t *written) {
    *written = 0;
    if (writable(s, num) != 1) {
        return -1;
    }
    for (;;) {
        int moved = transport_flush(s);
        if (moved != TRANSPORT_DONE) {
            return moved == TRANSPORT_AGAIN ? -1 : failure_transport(s, moved);
        }
        int partial = (s->mode & SSL_MODE_ENABLE_PARTIAL_WRITE) != 0 && s->write_sealed != 0;
        if (s->write_sealed == num || partial) {
            *written = s->write_sealed;
            s->write_sealed = 0;
            return 1;
        }
        if (seal_piece(s, buf, num) != 1) {
            return -1;
        }
    }
}

static int write_scoped(SSL *s, const void *buf, size_t num, size_t *written) {
    uint64_t entered = cpu_timing_enter();
    int done = write_bytes(s, buf, num, written);
    cpu_timing_leave(entered);
    return done;
}

int SSL_write_ex(SSL *s, const void *buf, size_t num, size_t *written) {
    if (num == 0) {
        // OpenSSL sends an empty record. chapulin seals none, so the call
        // takes the 0 bytes and sends nothing.
        *written = 0;
        return 1;
    }
    return write_scoped(s, buf, num, written) == 1;
}

int SSL_write(SSL *ssl, const void *buf, int num) {
    size_t written = 0;
    if (num < 0) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_LENGTH, "a negative length");
        ssl->last_error = SSL_ERROR_SSL;
        return -1;
    }
    if (num == 0) {
        return 0;
    }
    return write_scoped(ssl, buf, (size_t)num, &written) == 1 ? (int)written : -1;
}
