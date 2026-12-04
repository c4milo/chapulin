// SSL_read and SSL_peek. Contract in openssl/ssl.h.
//
// chapulin opens each record where the layer read it into the SSL's
// input (ch_read_in_place), so the one copy of a read is the copy of the
// plaintext into the program's buffer.
#include "ssl_calls.h"

#include <limits.h>
#include <string.h>

#include "cpu_statement.h"
#include "error_queue.h"

// Hands out up to num bytes of the open record's plaintext. A peek
// leaves them, and a read takes them and, with the last one, the record.
static size_t take_plain(SSL *s, void *buf, size_t num, int peek) {
    size_t n = s->plain_len < num ? s->plain_len : num;
    memcpy(buf, s->input + s->plain_off, n);
    if (peek) {
        return n;
    }
    s->plain_off += n;
    s->plain_len -= n;
    if (s->plain_len == 0) {
        s->input_off = s->record_end;
        if (s->input_off == s->input_len) {
            s->input_off = 0;
            s->input_len = 0;
        }
    }
    return n;
}

// The session failed while it read. chapulin wrote the alert of its
// failure into reply, and the layer sends it as far as the BIO takes it.
static int read_failed(SSL *s, int rc, const uint8_t *reply, size_t reply_len) {
    if (transport_flush(s) == TRANSPORT_DONE && transport_queue(s, reply, reply_len)) {
        (void)transport_flush(s);
    }
    return failure_record(s, rc);
}

// The read BIO gave no more bytes. An end before the peer's
// close_notify fails the session (ch_close_in, RFC 9846 §6.1), and the
// layer sends the alert chapulin sealed as far as the BIO takes it.
static int input_stopped(SSL *s, int moved) {
    uint8_t alert[CH_ALERT_RECORD_LEN];
    size_t alert_len = 0;
    if (moved == TRANSPORT_AGAIN) {
        return -1;
    }
    if (moved == TRANSPORT_END &&
        ch_close_in(ch_tcp_tls(&s->session), alert, sizeof alert, &alert_len) == CH_EIO &&
        transport_flush(s) == TRANSPORT_DONE && transport_queue(s, alert, alert_len)) {
        (void)transport_flush(s);
    }
    ch_tcp_close(&s->session);
    return failure_transport(s, moved);
}

// The peer's close_notify arrived: its direction is closed, and this
// side may still write.
static int peer_closed(SSL *s) {
    info_report(s, SSL_CB_READ_ALERT, INFO_ALERT_WARNING(0));
    s->shutdown |= SSL_RECEIVED_SHUTDOWN;
    s->last_error = SSL_ERROR_ZERO_RETURN;
    s->want = SSL_NOTHING;
    return 0;
}

// Opens records until one carries application data. Returns 1 with the
// plaintext named in s, 0 for the peer's close_notify, and -1 otherwise.
static int open_next(SSL *s) {
    ch_tls *t = ch_tcp_tls(&s->session);
    for (;;) {
        uint8_t reply[CH_ALERT_RECORD_LEN];
        // A call that refuses on entry writes no result, so the result
        // starts at zero: no reply to send.
        ch_read_result opened = {0};
        int rc = ch_read_in_place(t, s->input + s->input_off, s->input_len - s->input_off, reply,
                                  sizeof reply, &opened);
        if (rc == CH_TCP_AGAIN) {
            int moved = transport_fill(s);
            if (moved != TRANSPORT_DONE) {
                return input_stopped(s, moved);
            }
            continue;
        }
        if (rc == CH_ECLOSED) {
            return peer_closed(s);
        }
        if (rc != CH_OK) {
            return read_failed(s, rc, reply, opened.reply_len);
        }
        // chapulin's call has returned, so the program's new-session
        // callback may now run.
        if (!session_announce(s)) {
            return -1;
        }
        if (opened.pt_len != 0) {
            s->plain_off = s->input_off + opened.pt_off;
            s->plain_len = opened.pt_len;
            s->record_end = s->input_off + opened.consumed;
            return 1;
        }
        // A ticket, a KeyUpdate or an empty record: chapulin took it.
        s->input_off += opened.consumed;
    }
}

// 1 when s can read, and 0 or -1 with s->last_error set when it cannot.
static int readable(SSL *s) {
    if (s->phase != SSL_PHASE_CONNECTED) {
        int done = handshake_run(s);
        if (done != 1) {
            return done < 0 ? done : -1;
        }
    }
    if (s->plain_len == 0 && (s->shutdown & SSL_RECEIVED_SHUTDOWN)) {
        s->last_error = SSL_ERROR_ZERO_RETURN;
        s->want = SSL_NOTHING;
        return 0;
    }
    if (s->plain_len == 0 && (s->shutdown & SSL_SENT_SHUTDOWN)) {
        // chapulin wiped the read key with this side's close_notify. What
        // the peer sent after it cannot be opened, so the read fails: it
        // does not report an end the peer may not have sent.
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_PROTOCOL_IS_SHUTDOWN,
                 "this side sent its close_notify: read to the peer's before SSL_shutdown");
        s->last_error = SSL_ERROR_SSL;
        return -1;
    }
    return 1;
}

// Returns 1 with the count in *readbytes, or 0 or -1 with none.
static int read_bytes(SSL *s, void *buf, size_t num, size_t *readbytes, int peek) {
    *readbytes = 0;
    if (num == 0) {
        return 1;
    }
    int ready = readable(s);
    if (ready == 1 && s->plain_len == 0) {
        ready = open_next(s);
    }
    if (ready != 1) {
        return ready;
    }
    *readbytes = take_plain(s, buf, num, peek);
    return 1;
}

static int read_scoped(SSL *s, void *buf, size_t num, size_t *readbytes, int peek) {
    uint64_t entered = cpu_timing_enter();
    int done = read_bytes(s, buf, num, readbytes, peek);
    cpu_timing_leave(entered);
    return done;
}

int SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes) {
    return read_scoped(ssl, buf, num, readbytes, 0) == 1;
}

int SSL_peek_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes) {
    return read_scoped(ssl, buf, num, readbytes, 1) == 1;
}

// The int forms: the count, or 0 or less.
static int read_int(SSL *s, void *buf, int num, int peek) {
    size_t readbytes = 0;
    if (num < 0) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_LENGTH, "a negative length");
        s->last_error = SSL_ERROR_SSL;
        return -1;
    }
    int done = read_scoped(s, buf, (size_t)num, &readbytes, peek);
    return done == 1 ? (int)readbytes : done;
}

int SSL_read(SSL *ssl, void *buf, int num) {
    return read_int(ssl, buf, num, 0);
}

int SSL_peek(SSL *ssl, void *buf, int num) {
    return read_int(ssl, buf, num, 1);
}

int SSL_pending(const SSL *s) {
    return s->plain_len > INT_MAX ? INT_MAX : (int)s->plain_len;
}

int SSL_has_pending(const SSL *s) {
    return s->plain_len != 0 || s->input_len != s->input_off;
}
