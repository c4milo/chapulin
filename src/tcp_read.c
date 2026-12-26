// ch_read_in_place: a connected TRANSPORT=tcp-nonblocking session opens each
// record where the caller holds it, and copies no record and no plaintext
// (tcp_nonblocking.h states the contract, docs/decisions.md 247 and 250
// the reasons). It is the only read this transport has once the handshake
// is done: cfg.buf serves the handshake alone, and the session gave it
// back when it connected (session.h, tlsi_give_back_buf).
//
// The rules are the ones tls.c's ch_read keeps on the blocking transport,
// record for record: the same length checks io.c makes, the same
// record_open, the same post-handshake handler and the same answers to an
// alert. Two things differ. The bytes are the caller's, so a record that
// fails is wiped where it lies. And a post-handshake message in parts
// waits in the session's own tx, not in cfg.buf: each call takes one
// record, and the session reads no byte of the caller's a second time
// (docs/decisions.md 250).
#include "tls_calls.h"

#ifdef CH_TRANSPORT_TCP_NONBLOCKING

#include "ch_assert.h"

#include <string.h>

#include "buf.h"
#include "ct.h"
#include "handshake_message.h"
#include "handshake_post.h"
#include "handshake_record.h"
#include "record.h"

// One call's record, at the front of the caller's p. opened counts the
// bytes of p that this call opened, which a failure wipes. alert is what
// the failure requires.
typedef struct {
    uint8_t *p;
    size_t n;
    size_t opened;
    uint8_t alert;
} read_call;

// The header of the record at the front of p and the length checks io.c's
// io_read_record makes, in its order. Returns CH_OK with the body length
// for a whole record of application_data, CH_TCP_AGAIN when p holds less
// than the whole record, and a refusal with its alert in c->alert
// otherwise.
static int record_at(const ch_tls_priv *t, read_call *c, size_t *body_len) {
    rbuf r;
    rb_init(&r, c->p, c->n);
    uint8_t outer = rb_u8(&r);
    rb_skip(&r, 2); // legacy_record_version, which RFC 9846 §5.1 has the reader ignore
    size_t body = rb_u16(&r);
    if (r.err) {
        return CH_TCP_AGAIN;
    }
    if (body > rec_body_max(outer)) {
        c->alert = ALERT_RECORD_OVERFLOW; // RFC 9846 §5.2 caps the length (rfc9846.txt:3595-3596)
        return CH_EPROTO;
    }
    if (body == 0) {
        return CH_EPROTO; // a protected record holds at least its tag (RFC 9846 §5.2)
    }
    if (REC_HDR + body > t->cfg.buf_len) {
        // Over the record_size_limit this side sized from cfg.buf_len (RFC
        // 8449 §4), the answer io.c gives on the blocking transport.
        c->alert = t->limit_sent ? ALERT_RECORD_OVERFLOW : ALERT_INTERNAL_ERROR;
        return CH_ECAP;
    }
    if (rb_left(&r) < body) {
        return CH_TCP_AGAIN;
    }
    if (outer != REC_APPDATA) {
        // After the handshake every record is protected (RFC 9846 §5.2).
        c->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    *body_len = body;
    return CH_OK;
}

// Opens the record in place: its plaintext lands REC_HDR bytes after the
// record's start, where the ciphertext was, which every AEAD path allows
// (aead.h, gcm.h). From here the record's bytes count as opened, so a
// failure wipes them whether or not the tag matched.
static int open_at(ch_tls_priv *t, read_call *c, size_t body, size_t *pt_len, uint8_t *inner) {
    c->opened = REC_HDR + body;
    if (rec_open(&t->rd, c->p, REC_HDR + body, c->p + REC_HDR, body, pt_len, inner) != 0) {
        c->alert = ALERT_BAD_RECORD_MAC; // RFC 9846 §5.2
        return CH_EAUTH;
    }
    CH_ASSERT(*pt_len < body);
    return CH_OK;
}

// Whether a message is in parts: some of its bytes wait in tx, or the
// rest of a ticket is still to be read past (session.h).
static int in_parts(const ch_tls_priv *t) {
    return t->held_fill != 0 || t->skip_left != 0;
}

// Reads past the bytes a ticket too long to hold still has to send, at the front
// of a record's pt_len handshake bytes. Returns how many it read past.
static size_t skip_ticket(ch_tls_priv *t, size_t pt_len) {
    size_t skip = t->skip_left < pt_len ? t->skip_left : pt_len;
    t->skip_left -= skip;
    return skip;
}

// Wipes the message in parts out of tx. It wipes the whole array, so no
// count of the message's bytes can leave one of them there, and tx is all
// zero while a connected session holds no message.
static void wipe_held(ch_tls_priv *t) {
    ct_wipe(t->tx, sizeof t->tx);
    t->held_fill = 0;
}

// The header of the message in parts, whole in tx: HSPOST_HEADER_LEN bytes
// that the handshake bytes at pt just finished. hspost_part says whether
// the session holds the message or reads past it. A ticket to read past
// leaves tx, and the bytes it still has to send start at pt + took.
static int take_header(ch_tls_priv *t, read_call *c, size_t pt_len, size_t *took) {
    size_t total = 0;
    int skip = 0;
    int rc = hspost_part(t, t->tx, CH_HELD_MAX, &total, &skip, &c->alert);
    if (rc != CH_OK || !skip) {
        return rc;
    }
    wipe_held(t);
    t->skip_left = total - HSPOST_HEADER_LEN;
    *took += skip_ticket(t, pt_len - *took);
    return CH_OK;
}

// Copies bytes from the front of a record's handshake bytes into tx, after
// the held_fill bytes there, until tx holds want bytes or pt ends. *took
// counts the bytes of pt taken so far. The loop runs copy times, at most
// the bytes tx holds.
static void fill_held(ch_tls_priv *t, const uint8_t *pt, size_t pt_len, size_t want, size_t *took) {
    CH_ASSERT(t->held_fill <= want && want <= CH_HELD_MAX && *took <= pt_len);
    size_t need = want - t->held_fill;
    size_t have = pt_len - *took;
    size_t copy = need < have ? need : have;
    for (size_t i = 0; i < copy; i++) {
        t->tx[t->held_fill + i] = pt[*took + i];
    }
    t->held_fill += copy;
    *took += copy;
}

// The length of the message in parts, its header included, from the
// header in tx.
static size_t held_total(const ch_tls_priv *t) {
    CH_ASSERT(t->held_fill >= HSPOST_HEADER_LEN);
    return HSPOST_HEADER_LEN + (((size_t)t->tx[1] << 16) | ((size_t)t->tx[2] << 8) | t->tx[3]);
}

// The message in parts takes the front of this record's handshake bytes:
// first what its header lacks, then what its body lacks. A message that is
// whole then goes to hspost_handle from tx, and leaves it wiped. It ends
// its record only when it took every byte of pt, which a KeyUpdate must
// (RFC 9846 §5.1, rfc9846.txt:3464-3470). *took says how many bytes of pt
// the message took. The bytes after them are whole messages of their own,
// or the start of the next one.
static int join_held(ch_tls_priv *t, read_call *c, const uint8_t *pt, size_t pt_len, size_t *took) {
    if (t->held_fill < HSPOST_HEADER_LEN) {
        fill_held(t, pt, pt_len, HSPOST_HEADER_LEN, took);
        if (t->held_fill < HSPOST_HEADER_LEN) {
            return CH_OK;
        }
        int rc = take_header(t, c, pt_len, took);
        if (rc != CH_OK || t->held_fill == 0) {
            return rc;
        }
    }
    // session.h's state between calls has held_fill below total. A header
    // that this call finished may name a message with no body, which is
    // whole with its header: held_fill is total then.
    size_t total = held_total(t);
    CH_ASSERT(t->held_fill <= total && total <= CH_HELD_MAX);
    fill_held(t, pt, pt_len, total, took);
    if (t->held_fill < total) {
        return CH_OK;
    }
    size_t used = 0;
    int rc = hspost_handle(t, t->tx, total, *took == pt_len, &used, &c->alert);
    wipe_held(t);
    CH_ASSERT(rc != CH_OK || used == total);
    return rc;
}

// The bytes a record's whole messages left, the start of a message in
// parts: fewer than a header's bytes, or a header and less than its
// message. The session holds them in tx, or reads past a ticket that tx
// cannot hold (hspost_part).
static int hold_rest(ch_tls_priv *t, read_call *c, const uint8_t *rest, size_t left) {
    if (left >= HSPOST_HEADER_LEN) {
        size_t total = 0;
        int skip = 0;
        int rc = hspost_part(t, rest, CH_HELD_MAX, &total, &skip, &c->alert);
        if (rc != CH_OK) {
            return rc;
        }
        CH_ASSERT(left < total); // hspost_handle took every whole message
        if (skip) {
            t->skip_left = total - left;
            return CH_OK;
        }
    }
    size_t took = 0;
    fill_held(t, rest, left, left, &took);
    return CH_OK;
}

// The handshake bytes of the record just opened, pt_len of them. A
// message in parts takes the front of them (skip_ticket, join_held). The
// whole messages after it are handled where they lie, and what they leave
// starts the next message in parts (hold_rest). So the session keeps every
// byte it will read again in tx, and the caller drops the record.
static int take_handshake(ch_tls_priv *t, read_call *c, const uint8_t *pt, size_t pt_len) {
    // The answer hspost_read starts with on the blocking transport.
    c->alert = ALERT_UNEXPECTED_MESSAGE;
    size_t took = skip_ticket(t, pt_len);
    if (t->held_fill != 0) {
        int rc = join_held(t, c, pt, pt_len, &took);
        if (rc != CH_OK) {
            return rc;
        }
    }
    if (in_parts(t)) {
        CH_ASSERT(took == pt_len);
        return CH_OK; // the record ended inside the message
    }
    size_t used = 0;
    int rc = hspost_handle(t, pt + took, pt_len - took, 1, &used, &c->alert);
    if (rc != CH_OK) {
        return rc;
    }
    took += used;
    return hold_rest(t, c, pt + took, pt_len - took);
}

// One alert record that no message in parts waits behind. The two
// closure alerts act here, as tls.c's read_alert has them act: close_notify
// closes the peer's direction and returns CH_ECLOSED, and user_canceled is
// read past, because RFC 9846 §6.1 has the reader go on until the
// close_notify after it. Every other record fails the session, through
// hsr_refuse_alert's answers.
static int take_alert(ch_tls_priv *t, read_call *c, size_t pt_len, ch_read_result *result) {
    const uint8_t *pt = c->p + REC_HDR;
    if (pt_len == 2 && pt[1] == ALERT_CLOSE_NOTIFY) {
        tlsi_close_read_side(t);
        result->consumed = c->opened;
        return CH_ECLOSED;
    }
    if (pt_len == 2 && pt[1] == ALERT_USER_CANCELED) {
        result->consumed = c->opened;
        return CH_OK;
    }
    c->alert = ALERT_UNEXPECTED_MESSAGE;
    return hsr_refuse_alert(t, pt, pt_len, &c->alert);
}

// A record that is not a handshake one. With a message in parts waiting,
// none is legal: RFC 9846 §5.1 lets no record of another type come
// between the parts of a handshake message (rfc9846.txt:3460-3462), and
// an alert record there is read for the peer's fatal alert alone.
// Otherwise a record of application data gives the caller its plaintext,
// and one byte or more of it ends a run of KeyUpdates (docs/decisions.md
// 138).
static int take_other(ch_tls_priv *t, read_call *c, size_t pt_len, uint8_t inner,
                      ch_read_result *result) {
    if (in_parts(t)) {
        c->alert = ALERT_UNEXPECTED_MESSAGE;
        if (inner == REC_ALERT) {
            return hsr_refuse_alert(t, c->p + REC_HDR, pt_len, &c->alert);
        }
        return CH_EPROTO;
    }
    if (inner == REC_ALERT) {
        return take_alert(t, c, pt_len, result);
    }
    if (inner != REC_APPDATA) {
        c->alert = ALERT_UNEXPECTED_MESSAGE; // no other inner type exists (RFC 9846 §5.4)
        return CH_EPROTO;
    }
    result->consumed = c->opened;
    if (pt_len > 0) {
        result->pt_off = REC_HDR;
        result->pt_len = pt_len;
        t->key_update_run = 0;
    }
    return CH_OK;
}

// Takes the record at the front of p. CH_TCP_AGAIN means p holds less
// than one whole record, and the call opened nothing.
static int read_record(ch_tls_priv *t, read_call *c, ch_read_result *result) {
    if (c->n == 0) {
        return CH_TCP_AGAIN; // no byte of a record, and p may be NULL
    }
    size_t body = 0;
    int rc = record_at(t, c, &body);
    if (rc != CH_OK) {
        return rc;
    }
    size_t pt_len = 0;
    uint8_t inner = 0;
    rc = open_at(t, c, body, &pt_len, &inner);
    if (rc != CH_OK) {
        return rc;
    }
    if (inner != REC_HANDSHAKE) {
        return take_other(t, c, pt_len, inner, result);
    }
    rc = take_handshake(t, c, c->p + REC_HDR, pt_len);
    if (rc != CH_OK) {
        return rc;
    }
    result->consumed = c->opened;
    return CH_OK;
}

// The failure funnel of this read, tlsi_fail_into with the alert written
// into the caller's reply. Every byte the call opened in p is wiped first,
// so no plaintext of a record that failed stays there, and tlsi_wipe wipes
// the bytes of a message in parts with the session. After the peer's fatal
// alert this side sends none (RFC 9846 §6.2, rfc9846.txt:3890-3893), and
// alert_sent records nothing.
static void fail_into(ch_tls_priv *t, const read_call *c, uint8_t *reply, ch_read_result *result) {
    if (c->opened > 0) {
        ct_wipe(c->p, c->opened);
    }
    size_t reply_len = 0;
    (void)tlsi_fail_into(t, c->alert, reply, &reply_len);
    result->consumed = 0;
    result->pt_off = 0;
    result->pt_len = 0;
    result->reply_len = reply_len;
}

int tls_read_in_place(ch_tls_priv *t, uint8_t *p, size_t n, uint8_t *reply, size_t reply_cap,
                      ch_read_result *result) {
    // Contract-point guard, as ch_read's: no input can set an undefined state.
    CH_ASSERT(t->state <= CH_ST_FAILED);
    CH_ASSERT(t->held_fill <= CH_HELD_MAX && (t->held_fill == 0 || t->skip_left == 0));
    if (result == NULL || reply == NULL || reply_cap < CH_ALERT_RECORD_LEN ||
        (p == NULL && n != 0)) {
        return CH_EINVAL;
    }
    if (t->state != CH_ST_CONNECTED && t->state != CH_ST_CLOSED) {
        return CH_EPROTO;
    }
    if (t->state == CH_ST_CONNECTED && t->self != t) {
        return CH_EINVAL; // a copy of a session opens no record (session.h)
    }
    memset(result, 0, sizeof *result);
    if (t->state == CH_ST_CLOSED || t->read_closed) {
        return CH_ECLOSED; // nothing after a close is read (RFC 9846 §6.1)
    }
    read_call c = {p, n, 0, ALERT_DECODE_ERROR};
    int rc = read_record(t, &c, result);
    if (rc == CH_OK || rc == CH_TCP_AGAIN || rc == CH_ECLOSED) {
        return rc;
    }
    fail_into(t, &c, reply, result);
    return rc;
}

// tcp_nonblocking.h states the contract. The caller's transport ended. A
// peer that ends its data sends a close_notify first (RFC 9846 §6.1,
// rfc9846.txt:3857-3858), and after an end with none the receiver cannot
// know that it has all the data the peer sent (rfc9846.txt:3853-3855). So
// the session fails, as the blocking transport's ch_read fails one whose
// recv ends: CH_EIO, with the decode_error io.c's reader starts with
// (tls.c, dispatch_one_record).
int tls_close_in(ch_tls_priv *t, uint8_t *out, size_t cap, size_t *out_len) {
    CH_ASSERT(t->state <= CH_ST_FAILED); // the guard ch_read_in_place states
    if (out == NULL || out_len == NULL || cap < CH_ALERT_RECORD_LEN) {
        return CH_EINVAL;
    }
    if (t->state == CH_ST_CONNECTED && t->self != t) {
        return CH_EINVAL; // a copy of a session seals nothing (session.h)
    }
    *out_len = 0;
    if (t->state != CH_ST_CONNECTED && t->state != CH_ST_CLOSED) {
        return CH_EPROTO;
    }
    if (t->state == CH_ST_CLOSED || t->read_closed) {
        return CH_OK; // the peer's close_notify came first, or this side closed
    }
    (void)tlsi_fail_into(t, ALERT_DECODE_ERROR, out, out_len);
    return CH_EIO;
}

#endif // CH_TRANSPORT_TCP_NONBLOCKING
