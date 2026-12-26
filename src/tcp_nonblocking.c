// chapulin's client driver under TRANSPORT=tcp-nonblocking, and the two calls
// either role exports. Contract in tcp_nonblocking.h. It is the file beside
// tls.c and quic.c, and it holds no protocol rule of its own:
// tcp_nonblocking_advance runs the handshake and record.[ch] protects what
// leaves.
//
// ch_tcp_state and ch_tcp_close read no side, so a ROLE=server
// object compiles them from here and srv_tcp_nonblocking.c adds its own
// two entry points beside them. The client driver above them is what that
// build has no use for, the way tls.c guards ch_connect.
#include "tcp_nonblocking.h"
#include "tcp_nonblocking_session.h"

#ifdef CH_TRANSPORT_TCP_NONBLOCKING

#include "ch_assert.h"

#include <string.h>

#include "ct.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_post.h"
#include "record.h"
#include "tcp_nonblocking_frame.h"
#include "tcp_nonblocking_step.h"
#ifdef CH_TRUST_WEBPKI
#include "cpu.h"
#include "webpki_ticket.h"
#endif

#if !defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH)

int tcp_init(ch_tcp_priv *r, const ch_cfg *cfg) {
    // Neither pointer is checked, as ch_connect does not check its own:
    // tcp_nonblocking.h makes "r and cfg are not NULL" a caller requirement.
    memset(r, 0, sizeof *r);
    r->t.cfg = *cfg;
    r->t.self = &r->t; // the one address this session answers at (session.h)
    // A presented ticket becomes the session copy's PSK, which every rule
    // below and the handshake read (handshake_post.h). No call sends
    // through send or reads through recv, so one that is set is refused
    // (tcp_nonblocking.h, INV-28).
    if (!hspost_present_ticket(&r->t.cfg) || !tlsi_config_ok(&r->t.cfg) || cfg->send != NULL ||
        cfg->recv != NULL) {
        return tcp_nonblocking_refuse_init(r);
    }
#ifdef CH_CPU_RUNTIME
    tlsi_record_cpu(&r->t);
#endif
    // A CA build loads its revocation epoch before the first message,
    // exactly as ch_connect does; every other build answers CH_OK. The
    // refusal keeps the epoch fields the check wrote, which say why.
    if (tlsi_epoch_init(&r->t, &r->t.cfg, r->t.cfg.psk != NULL) != CH_OK) {
        return tcp_nonblocking_refuse_init(r);
    }
#ifdef CH_TRUST_WEBPKI
    r->t.now_seconds = cfg_clock_read(cfg); // the instant the chain walk judges at
    if (!webpki_clock_ok(cfg, r->t.now_seconds)) {
        return tcp_nonblocking_refuse_init(r);
    }
    // The hash every ticket this session receives is bound to, as
    // ch_connect writes it: only for a session that takes tickets
    // (webpki_ticket.h).
    r->t.takes_tickets = (uint8_t)webpki_takes_tickets(cfg);
    if (r->t.takes_tickets) {
        webpki_ticket_config_hash(CH_CFG_CPU(r->t.cfg), cfg, r->t.ticket_config_hash);
    }
#endif
    r->hs.t = &r->t;
    r->hs.alert = ALERT_DECODE_ERROR;
    // This client's own record_size_limit, sized to the caller's buffer,
    // the same arithmetic ch_handshake does. The ClientHello carries it,
    // ahead of every record this side reads (io.h).
    size_t space = r->t.cfg.buf_len - REC_HDR - AEAD_TAG;
    r->hs.record_size_limit = space > 0x4001 ? 0x4001 : (uint16_t)space;
    r->t.limit_sent = 1;
    r->t.peer_limit = CH_TX_PT;
#if defined(CH_TRUST_WEBPKI) || defined(CH_ROLE_SERVER)
    // Only the builds cfg.h gives the ALPN fields have a selection to
    // seed; a raw or ca client offers no protocol at all.
    r->t.alpn_selected = CH_ALPN_NONE;
#endif
    hsf_begin(&r->hs);
    size_t n = hsf_build_client_hello(&r->hs, r->t.tx + REC_HDR, sizeof r->t.tx - REC_HDR);
    if (n == 0) {
        // Unreachable, for the reason handshake.c's ch_handshake gives: no
        // configuration tlsi_config_ok accepts makes a hello that r->t.tx
        // cannot hold. It refuses anyway, before a byte is staged, and the
        // zeroed session holds no key share. No test reaches this branch.
        return tcp_nonblocking_refuse_init(r);
    }
    tcp_nonblocking_stage_plain(r, n);
    r->step = TCP_NONBLOCKING_STEP_AWAIT_SERVER_HELLO;
    r->t.state = CH_ST_START;
    return CH_OK;
}

// A failure, with the alert record tcp_nonblocking_fail wrote staged in
// t.tx, where this driver stages every record it writes. ch_tcp_out
// hands it over on the failed session and then answers CH_EINVAL
// (tcp_nonblocking.h). Returns rc, so a caller can tail-call it.
static int fail(ch_tcp_priv *r, int rc) {
    uint8_t rec[CH_ALERT_RECORD_LEN] = {0};
    size_t rec_len = tcp_nonblocking_fail(r, rec);
    memcpy(r->t.tx, rec, rec_len);
    r->tx_len = rec_len;
    r->tx_off = 0;
    return rc;
}

// Runs every whole handshake message the fed plaintext now holds. It is
// quic.c's drive loop without the level checks, and it terminates for the
// same reason: a copy that leaves bytes over means the buffer is full,
// and a full buffer always holds hsr_peek_message's 4-byte header.
static int drive(ch_tcp_priv *r) {
    for (;;) {
        size_t raw_len = 0;
        int rc = hsr_peek_message(&r->hs, &raw_len, &r->hs.alert);
        if (rc == HSR_INCOMPLETE) {
            return CH_OK;
        }
        if (rc != CH_OK) {
            return fail(r, rc);
        }
        rc = tcp_nonblocking_advance(r);
        if (rc != CH_OK) {
            return fail(r, rc);
        }
        // A step that staged a record has said everything it can until
        // the caller collects it and the peer answers.
        if (r->tx_len != 0) {
            return CH_OK;
        }
    }
}

// The answers tcp_in gives before it reads a byte, or CH_OK when it may
// read. A staged record the caller has not collected means this endpoint
// has to send the peer bytes, so nothing the peer sent can be an answer yet.
static int refusal_on_entry(ch_tcp_priv *r) {
    if (tcp_nonblocking_session_dead(r)) {
        return CH_EPROTO;
    }
    if (r->tx_len != 0) {
        return CH_EINVAL;
    }
    if (r->t.state == CH_ST_CONNECTED) {
        // The session gave cfg.buf back when it connected, and every record
        // after the handshake is ch_read_in_place's (tcp_nonblocking.h).
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return fail(r, CH_EPROTO);
    }
    return CH_OK;
}

int tcp_in(ch_tcp_priv *r, uint8_t *p, size_t n, size_t *consumed) {
    CH_ASSERT(r->t.state <= CH_ST_FAILED);
    r->hs.t = &r->t;
    *consumed = 0;
    int refused = refusal_on_entry(r);
    if (refused != CH_OK) {
        return refused;
    }
    size_t off = 0;
    for (;;) {
        if (n - off < REC_HDR) {
            return CH_OK;
        }
        uint8_t *rec = p + off;
        size_t body_len = ((size_t)rec[3] << 8) | rec[4];
        if (body_len > rec_body_max(rec[0])) {
            // RFC 9846 sections 5.1 and 5.4 cap a record (record.h);
            // anything larger names no record this endpoint will read.
            r->hs.alert = ALERT_RECORD_OVERFLOW;
            return fail(r, CH_EPROTO);
        }
        if (n - off < REC_HDR + body_len) {
            return CH_OK;
        }
        int rc = tcp_nonblocking_take_record(r, rec, body_len, rec[0]);
        if (rc != CH_OK) {
            return fail(r, rc);
        }
        off += REC_HDR + body_len;
        *consumed = off;
        rc = drive(r);
        if (rc != CH_OK) {
            return rc;
        }
        if (r->tx_len != 0) {
            return CH_OK;
        }
    }
}

int tcp_out(ch_tcp_priv *r, uint8_t *out, size_t cap, size_t *out_len) {
    // A failed session holds the alert record its failure staged until the
    // last byte of it is handed over, and nothing after that. A closed one
    // holds none: ch_tcp_close empties the staging array.
    if (tcp_nonblocking_session_dead(r) && r->tx_len == 0) {
        return CH_EINVAL;
    }
    if (cap == 0) {
        return CH_ECAP;
    }
    size_t left = r->tx_len - r->tx_off;
    if (left == 0) {
        *out_len = 0;
        return CH_OK;
    }
    size_t take = left < cap ? left : cap;
    memcpy(out, r->t.tx + r->tx_off, take);
    r->tx_off += take;
    *out_len = take;
    if (r->tx_off == r->tx_len) {
        r->tx_len = 0;
        r->tx_off = 0;
        if (r->step == TCP_NONBLOCKING_STEP_COMPLETE && r->t.state == CH_ST_START) {
            // These bytes were the client Finished: this endpoint has now
            // sent its own and verified the peer's, which is what the
            // handshake being done means. The handshake buffer goes back
            // to the caller, wiped (docs/decisions.md 247).
            r->t.state = CH_ST_CONNECTED;
            tlsi_give_back_buf(&r->t);
        }
    }
    return CH_OK;
}

#endif // CH_ROLE_SERVER

void tcp_close(ch_tcp_priv *r) {
    tcp_nonblocking_wipe(r);
    r->t.state = CH_ST_CLOSED;
}

#endif // CH_TRANSPORT_TCP_NONBLOCKING
