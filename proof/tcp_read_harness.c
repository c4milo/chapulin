// Proves: tls_read_in_place (tcp_read.c), the body of ch_read_in_place, is
// memory safe and free of UB over unconstrained caller bytes p[0..n), an
// unconstrained session, a reply and a result that may each be NULL, and
// any message in parts a connected session holds between calls
// (session.h, held_fill and skip_left). p sits at the start or at the end
// of a fixed array, either way on one path each: an access below p[0]
// leaves the array in the first placement, and one at p[n] or past it in
// the second, so every bounds check, the ones CBMC's memcpy and memset
// make included, holds each access to p[0..n). reply sits at the start or
// the end of its array the same way. The code reads no address, so its
// path is the same in both placements. A heap object of n bytes states
// the same bound, and one record took the formula past 6 GB that way. And
// that the call keeps what tcp_nonblocking.h states:
// - CH_EINVAL, and CH_EPROTO on a session that is not connected, change
//   neither p, the session nor result. A connected session at another
//   address than the one its init call wrote (session.h, self) gets
//   CH_EINVAL, so a copy of a session opens nothing (INV-78);
// - CH_TCP_AGAIN opens no record, consumes nothing, and changes neither p
//   nor the session, the bytes of a message in parts among it;
// - CH_OK takes one record: it consumes exactly that record's bytes, at
//   most n, and names its plaintext or none. A record that gives the
//   caller plaintext leaves no message in parts;
// - CH_ECLOSED consumes the close_notify record and closes the read side,
//   or consumes nothing on a session that is closed already;
// - a message in parts reaches hspost_handle from the session's tx as one
//   whole message, of the length its header names and at most
//   CH_HELD_MAX, with held_fill counting it and ends_record set only when
//   its last bytes took the whole plaintext, which the KeyUpdate rule of
//   RFC 9846 §5.1 reads. The handshake bytes after it reach hspost_handle
//   where they lie, as a run that starts after the bytes the message took
//   and ends where the plaintext ends. The bytes that run leaves start
//   the next message in parts: tx holds them, byte for byte, or skip_left
//   counts what a ticket too long for tx still has to send (hspost_part);
// - a message that left tx whole, or as a ticket to read past, left the
//   bytes it held there wiped, and a message that stays in parts keeps
//   them;
// - the message that reaches hspost_handle from tx holds the bytes tx
//   held and then the front of the record's plaintext, byte for byte,
//   under -DCH_PROOF_READ_CONTENT alone, which
//   proof/tcp_read_joined_harness.c sets in the slow tier. The two fast
//   formulas leave those two checks out, and
//   bin/tcp_nonblocking_loop_test holds them on every run: it joins
//   tickets from parts, and requires each field of each ticket
//   (test/tcp_nonblocking_read_tests.h, count_ticket);
// - every other code leaves the session dead and holding no secret and no
//   message in parts, with the bytes tx held wiped, p[0..opened) zero,
//   consumed 0, and one alert sealed into reply before the wipe, none
//   after the peer's fatal alert (INV-13, INV-17);
// - bytes past the record the call opened stay as they were, on every
//   path;
// - the state a connected session holds between calls (session.h) holds
//   after a call that found it: held_fill within tx, at most one of
//   held_fill and skip_left above 0, and a held header that names a
//   message longer than held_fill and no longer than tx.
//
// What is real and what is a stub: proof/tcp_read_stubs.h, which holds
// the stubs and says what each one's contract rests on.
//
// Bounds. n is at most CH_PROOF_INBUF, 20 bytes: one record of a 5-byte
// header and a body of up to 15, whose plaintext is up to 14 bytes. That
// holds every shape of one call: the bytes a header in parts lacks, the
// bytes a message lacks, a whole message after it in the stub's answer,
// and a rest of 4 bytes or more whose header hspost_part reads. tx is the
// build's whole array, and held_fill takes every value it holds, so a
// message joins at each offset of tx. The header's length field takes
// every value from 0 to 65535, so the record_overflow arm runs too.
// fill_held.1 copies at most the plaintext's 14 bytes into tx, after
// fill_held.0, its CH_ASSERT's one pass, and any_session.0 stores a
// header's 4 bytes. The global bound of 2 covers the CH_ASSERT macros'
// one-pass loops, and unwinding assertions prove each bound.
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "handshake_post.h"
#include "handshake_record.h"
#include "record.h"
#include "session.h"
#include "tls_calls.h"

#ifndef CH_PROOF_INBUF
#define CH_PROOF_INBUF 20
#endif
// The largest reply_cap the harness gives: space for one alert record and
// some bytes past it.
#define CH_PROOF_REPLY (CH_ALERT_RECORD_LEN + 8)

#include "tcp_read_stubs.h"

// The state a connected session holds between calls (session.h).
static int held_state_ok(const ch_tls_priv *s) {
    if (s->held_fill > CH_HELD_MAX || (s->held_fill != 0 && s->skip_left != 0)) {
        return 0;
    }
    if (s->held_fill < HSPOST_HEADER_LEN) {
        return 1;
    }
    return s->held_fill < total_of(s->tx) && total_of(s->tx) <= CH_HELD_MAX;
}

static void check_refused(int rc, uint8_t state, const ch_read_result *result,
                          const ch_read_result *before) {
    __CPROVER_assert(rc == CH_EINVAL || rc == CH_EPROTO || rc == CH_ECLOSED,
                     "a call that reads nothing refuses it or reports the close");
    __CPROVER_assert(t.state == state && t.held_fill == fill_before && t.skip_left == skip_before &&
                         records_opened == 0 && seal_count == 0,
                     "and changes nothing of the session");
    if (result == NULL) {
        return;
    }
    if (rc == CH_ECLOSED) {
        __CPROVER_assert(res.consumed == 0 && res.pt_off == 0 && res.pt_len == 0 &&
                             res.reply_len == 0,
                         "CH_ECLOSED on a closed session consumes nothing");
    } else {
        __CPROVER_assert(res.consumed == before->consumed && res.pt_off == before->pt_off &&
                             res.pt_len == before->pt_len && res.reply_len == before->reply_len,
                         "a refusal on entry leaves result as it was");
    }
}

static void check_failed(int rc, uint8_t limit_sent) {
    __CPROVER_assert(t.state == CH_ST_FAILED && t.keys == 0 && t.held_fill == 0 && t.skip_left == 0,
                     "a failure leaves the session dead, holding no message in parts");
    __CPROVER_assert(t.rd_secret[secret_k] == 0 && t.wr_secret[secret_k] == 0 &&
                         t.res_master[secret_k] == 0,
                     "and holding no secret (INV-17)");
    if (fill_before > 0) {
        __CPROVER_assert(t.tx[held_k] == 0, "the bytes tx held are wiped");
    }
    __CPROVER_assert(res.consumed == 0 && res.pt_off == 0 && res.pt_len == 0,
                     "a failure consumes nothing and names no plaintext");
    __CPROVER_assert(res.reply_len == 0 || res.reply_len == CH_ALERT_RECORD_LEN,
                     "the reply holds one alert record or nothing");
    if (t.alert_received != 0) {
        __CPROVER_assert(seal_count == 0 && res.reply_len == 0,
                         "no alert after the peer's fatal alert (RFC 9846 §6.2)");
    } else {
        __CPROVER_assert(seal_count == 1 && t.alert_sent == sealed_alert,
                         "one alert sealed, and alert_sent names it");
    }
    if (opened_end > 0) {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < opened_end);
        __CPROVER_assert(p_base[i] == 0, "every byte the call opened is wiped");
    }
    if (seal_count != 0 && rc == CH_EAUTH) {
        __CPROVER_assert(sealed_alert == ALERT_BAD_RECORD_MAC,
                         "a record that does not open gets bad_record_mac");
    }
    if (seal_count != 0 && rc == CH_ECAP) {
        __CPROVER_assert(sealed_alert ==
                             (limit_sent ? ALERT_RECORD_OVERFLOW : ALERT_INTERNAL_ERROR),
                         "a record over cfg.buf_len gets the answer io.c gives");
    }
}

// What a record of handshake bytes left of the message in parts.
static void check_parts(void) {
    if (fill_before > 0 && !joined && t.held_fill >= fill_before) {
        __CPROVER_assert(t.tx[held_k] == held_byte,
                         "a message that stays in parts keeps its bytes");
    }
    if (fill_before > 0 && t.held_fill == 0) {
        __CPROVER_assert(t.tx[held_k] == 0, "a message that left tx left its bytes wiped");
    }
    if (!run_seen) {
        return;
    }
    // The bytes the run left start the next message in parts.
    int skips = left_len >= HSPOST_HEADER_LEN && part_skip;
    if (skips) {
        __CPROVER_assert(t.held_fill == 0 && t.skip_left == part_total - left_len,
                         "a ticket tx cannot hold: skip_left counts what it still has to send");
    } else {
        __CPROVER_assert(t.held_fill == left_len && t.skip_left == 0,
                         "tx holds the bytes the run left");
        if (left_len > 0) {
            __CPROVER_assert(t.tx[left_k] == left_byte, "byte for byte");
        }
    }
}

static void check_read(int rc, size_t n, int held_ok) {
    __CPROVER_assert(t.state == CH_ST_CONNECTED && seal_count == 0 && res.reply_len == 0,
                     "a read that does not fail leaves the session connected, with no alert");
    if (rc == CH_TCP_AGAIN) {
        __CPROVER_assert(records_opened == 0 && res.consumed == 0 && res.pt_off == 0 &&
                             res.pt_len == 0,
                         "CH_TCP_AGAIN opens nothing and consumes nothing");
        __CPROVER_assert(t.held_fill == fill_before && t.skip_left == skip_before &&
                             (fill_before == 0 || t.tx[held_k] == held_byte),
                         "and leaves the message in parts as it was");
        return;
    }
    __CPROVER_assert(records_opened == 1 && res.consumed == opened_end && res.consumed <= n,
                     "the call takes one record, and consumes exactly its bytes");
    if (held_ok) {
        __CPROVER_assert(held_state_ok(&t), "the held state stays one a connected session holds");
    }
    if (rc == CH_ECLOSED) {
        __CPROVER_assert(t.read_closed == 1 && res.pt_len == 0,
                         "close_notify is consumed and closes the read side");
        __CPROVER_assert(t.rd_secret[secret_k] == 0 && t.res_master[secret_k] == 0,
                         "with the read secrets wiped (INV-17)");
        return;
    }
    if (res.pt_len == 0) {
        __CPROVER_assert(res.pt_off == 0, "no plaintext names offset 0");
    } else {
        __CPROVER_assert(res.pt_off == REC_HDR && res.pt_len == plain_len &&
                             t.key_update_run == 0 && fill_before == 0 && skip_before == 0,
                         "the plaintext is the record's, between messages, and ends a run");
    }
    check_parts();
}

// The session, with any value in each field tcp_read.c and session.c read
// and in the bytes of tx a path or a check reads: the header of a message
// in parts, and one byte of it at an index of any value. Each is stored
// through the field's own type, so a store into tx at an index the solver
// does not know updates tx alone (docs/proofs.md). The secrets take any
// value at one index, which the wipe checks read. cfg.buf is NULL, as a
// connected session's is.
static void any_session(void) {
    t.state = nondet_u8();
    t.read_closed = nondet_u8();
    t.limit_sent = nondet_u8();
    t.alert_received = nondet_u8();
    t.alert_sent = nondet_u8();
    t.keys = nondet_u8();
    t.key_update_run = nondet_u8();
    t.key_update_pending = nondet_u8();
    t.cfg.buf_len = nondet_size_t();
    // The session's own address, or another one (session.h, self).
    t.self = (nondet_u8() & 1) ? (const void *)&t : (const void *)&res;
#if defined(CH_PROOF_CLOSE_IN)
    // Either a message in tx or the rest of a ticket to read past.
    t.held_fill = nondet_size_t();
    t.skip_left = t.held_fill == 0 ? nondet_size_t() : 0;
#elif defined(CH_PROOF_READ_HELD)
    t.held_fill = nondet_size_t();
    __CPROVER_assume(t.held_fill > 0);
#else
    t.skip_left = nondet_size_t();
#endif
    secret_k = nondet_size_t();
    __CPROVER_assume(secret_k < sizeof t.rd_secret);
    t.rd_secret[secret_k] = nondet_u8();
    t.wr_secret[secret_k] = nondet_u8();
    t.res_master[secret_k] = nondet_u8();
    // The contract-point guard, then one byte of the message in parts and
    // its header.
    __CPROVER_assume(t.held_fill <= CH_HELD_MAX && (t.held_fill == 0 || t.skip_left == 0));
    fill_before = t.held_fill;
    skip_before = t.skip_left;
    if (fill_before > 0) {
        held_k = nondet_size_t();
        __CPROVER_assume(held_k < fill_before);
        t.tx[held_k] = nondet_u8();
    }
    for (size_t i = 0; i < HSPOST_HEADER_LEN; i++) {
        t.tx[i] = nondet_u8();
    }
    held_byte = t.tx[held_k];
}

#ifdef CH_PROOF_CLOSE_IN
// tls_close_in, the body of ch_close_in, over the session main made
// (proof/tcp_close_in_harness.c).
static void check_close_in(uint8_t state) {
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= CH_PROOF_REPLY);
    uint8_t *to = NULL;
    if (nondet_u8() & 1) {
        to = out + ((nondet_u8() & 1) ? 0 : sizeof out - cap);
    }
    // A length no answer writes.
    size_t out_len = CH_ALERT_RECORD_LEN + 1;
    size_t *len = (nondet_u8() & 1) ? NULL : &out_len;
    reply_base = to;
    uint8_t read_closed = t.read_closed;
    int own = t.self == (const void *)&t;
    int given = to != NULL && len != NULL && cap >= CH_ALERT_RECORD_LEN;

    int rc = tls_close_in(&t, to, cap, len);

    __CPROVER_assert(rc == CH_OK || rc == CH_EIO || rc == CH_EINVAL || rc == CH_EPROTO,
                     "close in: a code its header lists");
    if (rc == CH_EINVAL) {
        __CPROVER_assert(!given || (state == CH_ST_CONNECTED && !own),
                         "close in: CH_EINVAL for the refusals on entry alone");
        __CPROVER_assert(out_len == CH_ALERT_RECORD_LEN + 1,
                         "close in: CH_EINVAL writes no length");
    }
    if (rc == CH_EPROTO) {
        __CPROVER_assert(given && state != CH_ST_CONNECTED && state != CH_ST_CLOSED && out_len == 0,
                         "close in: CH_EPROTO off a session that is connected or closed");
    }
    if (rc == CH_OK) {
        __CPROVER_assert(
            given && out_len == 0 &&
                (state == CH_ST_CLOSED || (state == CH_ST_CONNECTED && read_closed)),
            "close in: CH_OK after the peer's close_notify or this side's close alone");
    }
    if (rc != CH_EIO) {
        __CPROVER_assert(t.state == state && t.held_fill == fill_before &&
                             t.skip_left == skip_before && seal_count == 0,
                         "close in: every answer but CH_EIO changes nothing");
        return;
    }
    __CPROVER_assert(given && own && state == CH_ST_CONNECTED && read_closed == 0,
                     "close in: CH_EIO for an end with no close_notify alone");
    __CPROVER_assert(t.state == CH_ST_FAILED && t.keys == 0 && t.held_fill == 0 && t.skip_left == 0,
                     "close in: the failure leaves the session dead, with no message in parts");
    __CPROVER_assert(t.rd_secret[secret_k] == 0 && t.wr_secret[secret_k] == 0 &&
                         t.res_master[secret_k] == 0,
                     "close in: and holding no secret (INV-17)");
    if (fill_before > 0) {
        __CPROVER_assert(t.tx[held_k] == 0, "close in: the bytes tx held are wiped");
    }
    __CPROVER_assert(out_len == 0 || out_len == CH_ALERT_RECORD_LEN,
                     "close in: one alert record or nothing");
    if (t.alert_received != 0) {
        __CPROVER_assert(seal_count == 0 && out_len == 0,
                         "close in: no alert after the peer's fatal alert (RFC 9846 §6.2)");
    } else {
        __CPROVER_assert(seal_count == 1 && sealed_alert == ALERT_DECODE_ERROR &&
                             t.alert_sent == ALERT_DECODE_ERROR,
                         "close in: decode_error sealed, and alert_sent names it");
    }
}
#endif

int main(void) {
    any_session();
    uint8_t state = t.state;
    __CPROVER_assume(state <= CH_ST_FAILED);
    // The rest of the state session.h states.
    int held_ok = held_state_ok(&t);
    __CPROVER_assume(held_ok);
#ifdef CH_PROOF_CLOSE_IN
    check_close_in(state);
    return 0;
#endif
    uint8_t limit_sent = t.limit_sent;

    size_t n = nondet_size_t();
    __CPROVER_assume(n <= CH_PROOF_INBUF);
    __CPROVER_havoc_object(in);
    uint8_t *p = (nondet_u8() & 1) ? NULL : in + ((nondet_u8() & 1) ? 0 : sizeof in - n);
    size_t reply_cap = nondet_size_t();
    __CPROVER_assume(reply_cap <= CH_PROOF_REPLY);
    uint8_t *reply = NULL;
    if (nondet_u8() & 1) {
        reply = out + ((nondet_u8() & 1) ? 0 : sizeof out - reply_cap);
    }
    ch_read_result *result = (nondet_u8() & 1) ? NULL : &res;
    __CPROVER_havoc_object(&res);
    ch_read_result before = res;
    p_base = p;
    p_len = n;
    reply_base = reply;

    int at_own_address = t.self == (const void *)&t;
    int given = result != NULL && reply != NULL && reply_cap >= CH_ALERT_RECORD_LEN &&
                !(p == NULL && n != 0);
    int reads = given && state == CH_ST_CONNECTED && t.read_closed == 0 && at_own_address;
    int have_j = p != NULL && n > 0;
    size_t j = nondet_size_t();
    uint8_t orig = 0;
    if (have_j) {
        __CPROVER_assume(j < n);
        orig = p[j];
    }

    int rc = tls_read_in_place(&t, p, n, reply, reply_cap, result);

    __CPROVER_assert(rc == CH_OK || rc == CH_TCP_AGAIN || rc == CH_ECLOSED || rc == CH_EINVAL ||
                         rc == CH_EPROTO || rc == CH_EAUTH || rc == CH_ECAP ||
                         rc == CH_KEY_UPDATE_LIMIT,
                     "the call answers a code its header lists");
    __CPROVER_assert(opened_end <= n, "the call opens nothing past n");
    if (have_j && j >= opened_end) {
        __CPROVER_assert(p[j] == orig, "bytes past the record the call opened stay as they were");
    }
    if (given && state == CH_ST_CONNECTED && !at_own_address) {
        __CPROVER_assert(rc == CH_EINVAL, "a connected session at another address refuses");
    }
    if (!reads) {
        check_refused(rc, state, result, &before);
        return 0;
    }
    if (rc == CH_OK || rc == CH_TCP_AGAIN || rc == CH_ECLOSED) {
        check_read(rc, n, held_ok);
    } else {
        check_failed(rc, limit_sent);
    }
    return 0;
}
