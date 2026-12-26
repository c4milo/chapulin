// The stubs of proof/tcp_read_harness.c, and what they record for its
// checks. The harness includes this after its buffers' sizes,
// CH_PROOF_INBUF and CH_PROOF_REPLY.
//
// What is real and what is a stub. tcp_read.c, session.c's tlsi_fail_into,
// tlsi_seal_alert, tlsi_wipe and tlsi_close_read_side, and buf.c's reader
// are real. rec_open and rec_seal are stubs of record.h's contract, which
// record.c's harness proves. The rec_open stub takes a record of any body
// of 1 byte or more, and returns any plaintext shorter than the body and
// any inner type. record.c needs a body of 17 bytes or more, so the
// stub's answers are a superset of its answers. It may write any bytes
// over the body whether or not it opens the record. hspost_handle is a
// stub of handshake_post.h's contract: handshake_post's harness proves
// handle_post_handshake, the function it calls, used <= n, a run of one
// message taken whole, and what a run leaves. hspost_part is a stub of
// its contract, which the hspost_part harness proves. hsr_refuse_alert is
// a stub of handshake_record.h's contract. ct_wipe writes its zeros with
// one memset, as in proof/tcp_nonblocking_harness.c; ct_wipe's harness
// proves the body. A connected session gave cfg.buf back (session.h,
// tlsi_give_back_buf), so cfg.buf is NULL here and cfg.buf_len is any
// value.
#ifndef CH_PROOF_TCP_READ_STUBS_H
#define CH_PROOF_TCP_READ_STUBS_H

int nondet_int(void);

static ch_tls_priv t;
static ch_read_result res;
static uint8_t in[CH_PROOF_INBUF];
static uint8_t out[CH_PROOF_REPLY];

// The caller's buffers, as the stubs see them.
static uint8_t *p_base;
static size_t p_len;
static uint8_t *reply_base;

// What the stubs record. opened_end is the end of the record rec_open
// saw, in bytes of p, 0 before it: the call's opened count. plain_len is
// that record's plaintext length, which starts at REC_HDR.
static size_t opened_end;
static size_t records_opened;
static size_t plain_len;
static size_t seal_count;
static uint8_t sealed_alert;

// The message in parts the call found: the bytes tx held, and one byte of
// them at an index of any value.
static size_t fill_before;
static size_t skip_before;
static size_t held_k;
static uint8_t held_byte;
// Set when hspost_handle took a message from tx, and the bytes of the
// record's plaintext that message took.
static int joined;
static size_t joined_took;
// What the run hspost_handle read in place left: its length, where it
// starts in p, and one byte of it at an index of any value.
static int run_seen;
static size_t left_len;
static size_t left_off;
static size_t left_k;
static uint8_t left_byte;
// hspost_part's last answer.
static int part_seen;
static int part_skip;
static size_t part_total;
// The index of the one byte of each secret that takes any value.
static size_t secret_k;

// tcp_read.c and session.c wipe a message in parts with the whole of tx,
// so the wipe is one memset of that array through its own name. A wipe of
// part of it, through a byte pointer at a length the solver does not
// know, would make each field of the session an expression over the
// updated object (docs/proofs.md). Every other wipe is one memset of a
// whole field or of the caller's bytes.
void ct_wipe(void *p, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(p, n), "wipe: the bytes are writable");
    if (p == (void *)t.tx) {
        __CPROVER_assert(n == sizeof t.tx, "wipe: the whole of tx");
        memset(t.tx, 0, sizeof t.tx);
        return;
    }
    if (n != 0) {
        memset(p, 0, n);
    }
}

// The length a handshake header names, its own bytes included.
static size_t total_of(const uint8_t *header) {
    return HSPOST_HEADER_LEN + (((size_t)header[1] << 16) | ((size_t)header[2] << 8) | header[3]);
}

// Record protection, proved in record.c's harness. tcp_read.c opens the
// record at the front of p in place, with pt == rec + REC_HDR.
int rec_open(rec_dir *d, const uint8_t *rec, size_t rec_len, uint8_t *pt, size_t pt_cap,
             size_t *pt_len, uint8_t *inner) {
    __CPROVER_assert(d == &t.rd, "open: under the read key");
    __CPROVER_assert(p_base != NULL && rec == p_base && records_opened == 0,
                     "open: one record, at the front of p");
    __CPROVER_assert(rec_len > REC_HDR && rec_len <= p_len,
                     "open: the whole record lies in p[0..n)");
    __CPROVER_assert(pt == rec + REC_HDR && pt_cap == rec_len - REC_HDR,
                     "open: in place, the plaintext over the body");
    __CPROVER_assert(pt_len != NULL && inner != NULL, "open: outputs valid");
    records_opened++;
    opened_end = rec_len;
    size_t written = nondet_size_t();
    __CPROVER_assume(written <= pt_cap);
    __CPROVER_havoc_slice(pt, written);
    d->seq = (uint64_t)nondet_i64();
    if (nondet_u8() & 1) {
        return -1;
    }
    size_t len = nondet_size_t();
    __CPROVER_assume(len < pt_cap);
    *pt_len = len;
    *inner = nondet_u8();
    plain_len = len;
    return 0;
}

// The alert seal of the failure funnel, proved in record.c's harness.
int rec_seal(rec_dir *d, uint8_t type, const uint8_t *pt, size_t n, uint8_t *dst, size_t cap,
             size_t *out_len) {
    __CPROVER_assert(d == &t.wr, "seal: under the write key");
    __CPROVER_assert(t.state == CH_ST_CONNECTED, "seal: before the wipe kills the session");
    __CPROVER_assert(t.alert_received == 0, "seal: never after the peer's fatal alert");
    __CPROVER_assert(type == REC_ALERT && n == 2 && __CPROVER_r_ok(pt, n) && pt[0] == 2,
                     "seal: one fatal alert");
    __CPROVER_assert(dst == reply_base && cap == CH_ALERT_RECORD_LEN && out_len != NULL,
                     "seal: one alert record into the caller's reply");
    __CPROVER_assert(__CPROVER_w_ok(dst, cap), "seal: the reply holds the record");
    seal_count++;
    sealed_alert = pt[1];
    __CPROVER_havoc_slice(dst, cap);
    if (nondet_u8() & 1) {
        *out_len = nondet_size_t();
        return -1; // the last sequence number (RFC 9846 §5.3)
    }
    *out_len = REC_OVERHEAD + n;
    return 0;
}

// What a KeyUpdate or a ticket changes of the session, and the stub's
// refusal: a KeyUpdate moves the read key and the run count, and a ticket
// reads the session and writes none of what tcp_read.c reads.
static int handle_effects(ch_tls_priv *s, uint8_t *alert) {
    s->key_update_run = nondet_u8();
    s->key_update_pending = nondet_u8();
    s->rd.seq = (uint64_t)nondet_i64();
    int rc = nondet_int();
    __CPROVER_assume(rc == CH_OK || rc == CH_EPROTO || rc == CH_KEY_UPDATE_LIMIT);
    if (rc != CH_OK && (nondet_u8() & 1)) {
        *alert = nondet_u8();
    }
    return rc;
}

// The message in parts, whole in tx: the bytes tx held, then the front of
// the record's plaintext.
static int handle_joined(ch_tls_priv *s, size_t n, int ends_record, size_t *used, uint8_t *alert) {
    __CPROVER_assert(!joined && !run_seen && fill_before > 0 && skip_before == 0,
                     "handle: one message from tx, before the bytes read in place");
    __CPROVER_assert(n >= HSPOST_HEADER_LEN && n >= fill_before && n <= CH_HELD_MAX &&
                         n == total_of(s->tx),
                     "handle: the whole message, which tx holds");
    __CPROVER_assert(s->held_fill == n, "handle: held_fill counts it, so a wipe covers it");
    joined = 1;
    joined_took = n - fill_before;
    __CPROVER_assert(joined_took <= plain_len, "handle: its last bytes came from this record");
#ifdef CH_PROOF_READ_CONTENT
    // The message's bytes, which proof/tcp_read_joined_harness.c checks.
    __CPROVER_assert(s->tx[held_k] == held_byte, "handle: the bytes tx held lead the message");
    size_t k = nondet_size_t();
    __CPROVER_assume(k < joined_took);
    __CPROVER_assert(s->tx[fill_before + k] == p_base[REC_HDR + k],
                     "handle: the front of the record's plaintext follows them");
#endif
    __CPROVER_assert((ends_record != 0) == (joined_took == plain_len),
                     "handle: the message ends its record only when it took all of it");
    int rc = handle_effects(s, alert);
    if (rc == CH_OK) {
        *used = n; // one whole message is taken whole (handshake_post's harness)
    }
    return rc;
}

// The handshake bytes after the message in parts, where they lie: a run
// that ends where the record's plaintext ends.
static int handle_run(ch_tls_priv *s, const uint8_t *pt, size_t n, int ends_record, size_t *used,
                      uint8_t *alert) {
    __CPROVER_assert(!run_seen && s->held_fill == 0 && s->skip_left == 0,
                     "handle: one run in place, with no message in parts left");
    __CPROVER_assert(__CPROVER_same_object(pt, p_base) && pt >= p_base + REC_HDR &&
                         pt + n == p_base + REC_HDR + plain_len && ends_record == 1,
                     "handle: a run that ends where the record's plaintext ends");
    if (joined) {
        __CPROVER_assert(pt == p_base + REC_HDR + joined_took,
                         "handle: the run starts after the bytes the message took");
    }
    run_seen = 1;
    int rc = handle_effects(s, alert);
    if (rc != CH_OK) {
        return rc;
    }
    // What handle_post_handshake leaves: less than one message, whose
    // header, when it is whole, names a length that could fit.
    size_t took = nondet_size_t();
    __CPROVER_assume(took <= n);
    size_t left = n - took;
    if (left >= HSPOST_HEADER_LEN) {
        size_t total = total_of(pt + took);
        __CPROVER_assume(total > left && total <= HSPOST_HEADER_LEN + 0x4000 &&
                         total <= s->cfg.buf_len);
    }
    *used = took;
    left_len = left;
    left_off = (size_t)(pt - p_base) + took;
    if (left > 0) {
        size_t k = nondet_size_t();
        __CPROVER_assume(k < left);
        left_k = k;
        left_byte = pt[took + k];
    }
    return CH_OK;
}

// handshake_post.h's contract for the tcp-nonblocking transport.
int hspost_handle(ch_tls_priv *s, const uint8_t *pt, size_t n, int ends_record, size_t *used,
                  uint8_t *alert) {
    __CPROVER_assert(s == &t && used != NULL && alert != NULL, "handle: the session, outputs");
    __CPROVER_assert(*alert == ALERT_UNEXPECTED_MESSAGE, "handle: the caller's default alert");
    if (pt == s->tx) {
        return handle_joined(s, n, ends_record, used, alert);
    }
    return handle_run(s, pt, n, ends_record, used, alert);
}

// handshake_post.h's contract, which the hspost_part harness proves: a
// header whose message could never fit is refused, one that tx holds is
// held, and a longer one is a ticket to read past or a refusal.
int hspost_part(const ch_tls_priv *s, const uint8_t *header, size_t hold_cap, size_t *total,
                int *skip, uint8_t *alert) {
    __CPROVER_assert(s == &t && total != NULL && skip != NULL && alert != NULL,
                     "part: the session, outputs");
    __CPROVER_assert(__CPROVER_r_ok(header, HSPOST_HEADER_LEN) && hold_cap == CH_HELD_MAX,
                     "part: a whole header, for a message tx may hold");
    // At most two a call: the header a message in parts lacked, and the
    // header of the bytes the run in place left. check_parts reads the
    // last answer.
    __CPROVER_assert(part_seen < 2, "part: at most two headers a call");
    part_seen++;
    size_t len = total_of(header);
    if (len > HSPOST_HEADER_LEN + 0x4000 || len > s->cfg.buf_len) {
        return CH_EPROTO;
    }
    *total = len;
    *skip = 0;
    part_total = len;
    part_skip = 0;
    if (len <= hold_cap) {
        return CH_OK;
    }
    if (nondet_u8() & 1) {
        if (nondet_u8() & 1) {
            *alert = ALERT_DECODE_ERROR;
        }
        return CH_EPROTO;
    }
    *skip = 1;
    part_skip = 1;
    return CH_OK;
}

// handshake_record.h's contract: a record that is not one 2-byte alert
// writes decode_error, an error alert is written to alert_received, and
// the answer is CH_EPROTO.
int hsr_refuse_alert(ch_tls_priv *s, const uint8_t *pt, size_t n, uint8_t *alert) {
    __CPROVER_assert(s == &t && alert != NULL, "refuse alert: the session, outputs");
    __CPROVER_assert(pt == p_base + REC_HDR && n == plain_len,
                     "refuse alert: the record's plaintext");
    if (n != 2) {
        *alert = ALERT_DECODE_ERROR;
        return CH_EPROTO;
    }
    if (pt[1] != ALERT_CLOSE_NOTIFY && pt[1] != ALERT_USER_CANCELED) {
        s->alert_received = pt[1];
    }
    return CH_EPROTO;
}

#endif
