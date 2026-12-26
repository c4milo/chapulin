// The refusal on entry, the inbound record framing and the session-death
// path both tcp-nonblocking drivers share. tcp_nonblocking_frame.h states
// the contract; this file is quic_fail.c's counterpart on the transport
// that keeps its records, and
// it holds no protocol rule beyond what one record is allowed to be and
// which key protects the alert a failure requires. It also holds
// ch_tcp_record_len and ch_tcp_whole_len, the public calls that tell a
// caller of either role how long one inbound record is and where it ends
// (tcp_nonblocking.h).
#include "tcp_nonblocking_frame.h"
#include "tcp_nonblocking_session.h"

#ifdef CH_TRANSPORT_TCP_NONBLOCKING

#include <string.h>

#include "buf.h"
#include "ct.h"
#include "handshake_message.h"
#include "handshake_record.h"
#include "record.h"

// The largest value RFC 9846 §5.2 lets a record's length field hold,
// 2^14 + 256 (rfc9846.txt:3595-3596).
#define RECORD_BODY_MAX (0x4000 + 256)

// tcp_nonblocking.h states the contract. The reader refuses a header p
// does not yet hold whole, and a length field holds at most 0xffff, so
// the sum cannot wrap.
size_t ch_tcp_record_len(const uint8_t *p, size_t n) {
    rbuf r;
    rb_init(&r, p, n);
    rb_skip(&r, 3); // the content type and legacy_record_version
    size_t body_len = rb_u16(&r);
    if (r.err) {
        return 0;
    }
    if (body_len > RECORD_BODY_MAX) {
        return REC_HDR;
    }
    return REC_HDR + body_len;
}

// tcp_nonblocking.h states the contract: the record is whole once p holds
// as many bytes as ch_tcp_record_len names. An answer of 0 is 0 here too.
size_t ch_tcp_whole_len(const uint8_t *p, size_t n) {
    size_t record_len = ch_tcp_record_len(p, n);
    return record_len <= n ? record_len : 0;
}

int tcp_nonblocking_refuse_init(ch_tcp_priv *r) {
    uint32_t epoch = r->t.epoch;
    uint32_t epoch_seen = r->t.epoch_seen;
    uint8_t epoch_status = r->t.epoch_status;
    memset(r, 0, sizeof *r);
    r->t.epoch = epoch;
    r->t.epoch_seen = epoch_seen;
    r->t.epoch_status = epoch_status;
    r->t.state = CH_ST_FAILED;
    return CH_EINVAL;
}

void tcp_nonblocking_wipe(ch_tcp_priv *r) {
    ct_wipe(&r->hs, sizeof r->hs);
    ct_wipe(&r->t.rd, sizeof r->t.rd);
    ct_wipe(&r->t.wr, sizeof r->t.wr);
    ct_wipe(r->t.rd_secret, sizeof r->t.rd_secret);
    ct_wipe(r->t.wr_secret, sizeof r->t.wr_secret);
    ct_wipe(r->t.res_master, sizeof r->t.res_master);
#ifdef CH_EXPORTER
    ct_wipe(r->t.exp_master, sizeof r->t.exp_master);
#endif
    ct_wipe(r->t.tx, sizeof r->t.tx);
    r->tx_len = 0;
    r->tx_off = 0;
    r->t.pt_off = 0;
    r->t.pt_len = 0;
    r->t.held_fill = 0;
    r->t.skip_left = 0;
    r->t.keys = 0;
    // A failure or a close gives the handshake buffer back, wiped, when the
    // session still holds it (docs/decisions.md 247).
    tlsi_give_back_buf(&r->t);
}

// One fatal alert record, written to rec: sealed under r->t.wr when
// r->t.keys is set, the rule tlsi_send_alert follows, and in the clear
// otherwise. A client sets keys right after the ServerHello and a server
// right after it has sent its own. tlsi_send_alert also sends nothing
// from a session whose keys are wiped, which it tells by the state. This
// call never runs on such a session: it runs only while the state is
// CH_ST_START or CH_ST_CONNECTED, and a connected session holds its keys.
// Returns the record's length, or 0 when the seal refused, which it does
// only at the last sequence number (RFC 9846 §5.3).
static size_t alert_record(ch_tcp_priv *r, uint8_t description, uint8_t rec[CH_ALERT_RECORD_LEN]) {
    // Level 2 is fatal (RFC 9846 §6), the level tlsi_fail sends.
    const uint8_t body[2] = {2, description};
    if (r->t.keys) {
        size_t sealed_len = 0;
        if (rec_seal(&r->t.wr, REC_ALERT, body, sizeof body, rec, CH_ALERT_RECORD_LEN,
                     &sealed_len) != 0) {
            return 0;
        }
        return sealed_len;
    }
    const uint8_t clear[REC_HDR + 2] = {REC_ALERT, 0x03, 0x03, 0, 2, 2, description};
    memcpy(rec, clear, sizeof clear);
    return sizeof clear;
}

// After the peer's fatal alert this side sends none (RFC 9846 §6.2,
// rfc9846.txt:3890-3893), so no record is written and alert_sent records
// nothing, as tlsi_fail does on the record layer. The seal runs before
// the wipe because it needs the write key, and the wipe then clears that
// key with every other secret.
size_t tcp_nonblocking_fail(ch_tcp_priv *r, uint8_t rec[CH_ALERT_RECORD_LEN]) {
    uint8_t alert = r->t.alert_received == 0 ? r->hs.alert : 0;
    size_t rec_len = alert != 0 ? alert_record(r, alert, rec) : 0;
    r->t.alert_sent = alert;
    tcp_nonblocking_wipe(r);
    r->t.state = CH_ST_FAILED;
    return rec_len;
}

int tcp_nonblocking_session_dead(const ch_tcp_priv *r) {
    return r->t.state == CH_ST_CLOSED || r->t.state == CH_ST_FAILED;
}

// One change_cipher_spec record in the clear, body pt[0..pt_len).
static int take_ccs(ch_tcp_priv *r, const uint8_t *pt, size_t pt_len) {
    if (!hsr_ccs_tolerable(&r->hs, pt, pt_len)) {
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    return CH_OK;
}

int tcp_nonblocking_take_record(ch_tcp_priv *r, uint8_t *rec, size_t body_len, uint8_t outer) {
    const uint8_t *pt = rec + REC_HDR;
    size_t pt_len = body_len;
    if (outer == REC_CCS) {
        // The compatibility-mode record of RFC 9846 Appendix E.4. It is
        // never protected, whatever keys are installed, so this test sits
        // ahead of the decryption rather than after it: a peer that sends
        // one in the middle of the handshake is the common case, and
        // decrypting it would fail the connection. hsr_ccs_tolerable
        // holds it to the rules hsr_fetch_record holds it to.
        return take_ccs(r, pt, pt_len);
    }
    // An alert in the clear, read ahead of the decryption for the same
    // reason: a peer that failed before it installed its own write key,
    // a client that could not use the ServerHello among them, sends one
    // that way (hsr_fetch_record reads it the same way). close_notify and
    // user_canceled are answered as any other record this mode cannot use.
    if (outer == REC_ALERT) {
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return hsr_refuse_alert(&r->t, pt, pt_len, &r->hs.alert);
    }
    if (r->hs.encrypted) {
        uint8_t inner = 0;
        size_t opened = 0;
        if (rec_open(&r->t.rd, rec, REC_HDR + body_len, rec, body_len, &opened, &inner) != 0) {
            r->hs.alert = ALERT_BAD_RECORD_MAC;
            return CH_EPROTO;
        }
        // RFC 9846 section 5 keeps the dummy change_cipher_spec legal
        // until the handshake ends; every other non-handshake type here
        // is a message this mode has no state for, and a protected alert
        // is read as the one in the clear above is.
        if (inner != REC_HANDSHAKE) {
            r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
            return inner == REC_ALERT ? hsr_refuse_alert(&r->t, rec, opened, &r->hs.alert)
                                      : CH_EPROTO;
        }
        pt = rec;
        pt_len = opened;
    } else if (outer != REC_HANDSHAKE) {
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    if (hsr_feed(&r->hs, pt, pt_len) != pt_len) {
        // The buffer could not hold this message, which is a peer record
        // larger than the record_size_limit this endpoint advertised.
        r->hs.alert = ALERT_RECORD_OVERFLOW;
        return CH_ECAP;
    }
    if (hsr_no_data_limit_passed(&r->hs, pt_len)) {
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    return CH_OK;
}

#endif // CH_TRANSPORT_TCP_NONBLOCKING
