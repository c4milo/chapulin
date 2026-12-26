// The tcp-nonblocking server driver: srv_flight.[ch]'s handlers run over TLS
// records, driven by a caller that owns the socket. srv_tcp_nonblocking.h
// states the contract; this file is srv_quic.c's mirror on the transport
// that keeps its records, and srv_handshake.c's on a caller that will not
// block.
//
// It holds no protocol rule of its own. The handlers decide what a
// message says, srv_out.c decides how its bytes leave, and this file
// decides only which handler runs next. It installs no keys either:
// every rec_dir_init a server makes already sits inside the handler that
// derived the secret it takes (srv_flight.c:308, 425 and 464), because
// the blocking driver needs them there too.
//
// One step per message the server waits for, and three is all there are:
// the ClientHello, the second ClientHello after a HelloRetryRequest, and
// the client Finished. Every send sits inside the step that read the
// message it answers, because a server pushes its flight rather than
// staging it for a caller to collect, so no send needs a step of its own
// and no flight suspends half-written.
#include "srv_tcp_nonblocking.h"
#include "tcp_nonblocking_session.h"

#if defined(CH_ROLE_SERVER) && defined(CH_TRANSPORT_TCP_NONBLOCKING)

#include "ch_assert.h"

#include <string.h>

#include "ct.h"
#include "handshake_record.h"
#include "record.h"
#include "srv_client_auth.h"
#include "srv_flight.h"
#include "srv_out.h"
#include "srv_resume.h"
#include "tcp_nonblocking_frame.h"

// Everything the server has to send once a hello is accepted, whether it was the
// first or the one that answered a HelloRetryRequest. Every record of it
// leaves through cfg.srv.on_record_out before this call returns. The
// read key changes after the ServerHello, so the hello must end its
// record before anything goes out (hsr_check_record_end).
static int server_flight(ch_tcp_priv *r, const client_hello *ch, const selection *sel) {
    handshake_state *h = &r->hs;
    int rc = hsr_check_record_end(h);
    if (rc != CH_OK) {
        return rc;
    }
    rc = srv_send_server_hello(h, ch, sel);
    if (rc != CH_OK) {
        return rc;
    }
    rc = srv_send_compat_ccs(h, ch);
    if (rc != CH_OK) {
        return rc;
    }
    srv_store_selection(h, ch, sel);
    rc = srv_derive_handshake_secrets(h, ch, sel);
    if (rc != CH_OK) {
        return rc;
    }
    rc = srv_send_encrypted_extensions(h, sel);
    if (rc != CH_OK) {
        return rc;
    }
    // A resumed handshake sends neither message: the ticket's PSK
    // authenticates this server.
    if (!sel->psk_selected) {
#ifdef CH_SRV_CLIENT_AUTH
        rc = srv_send_certificate_request(h, sel);
        if (rc != CH_OK) {
            return rc;
        }
#endif
        rc = srv_send_certificate(h, sel);
        if (rc != CH_OK) {
            return rc;
        }
        rc = srv_send_certificate_verify(h, sel);
        if (rc != CH_OK) {
            return rc;
        }
    }
    rc = srv_send_finished(h);
    if (rc != CH_OK) {
        return rc;
    }
    r->step = SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_FINISHED;
#ifdef CH_SRV_CLIENT_AUTH
    // A handshake that asked for a certificate reads the client's
    // Certificate before its Finished (srv_client_auth.h).
    if (srv_client_auth_asks(h, sel)) {
        r->step = SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_CERTIFICATE;
    }
#endif
    return CH_OK;
}

// The first ClientHello. A selection that asks for a retry sends one and
// waits; anything else answers with the flight.
//
// This is srv_send_hello_retry_request's one call site, so a second
// HelloRetryRequest is unreachable by call position rather than by a
// counter, exactly as srv_handshake.c arranges it.
static int step_client_hello(ch_tcp_priv *r) {
    handshake_state *h = &r->hs;
    client_hello ch;
    selection sel;
    memset(&ch, 0, sizeof ch);
    memset(&sel, 0, sizeof sel);

    int rc = srv_read_client_hello(h, &ch);
    if (rc != CH_OK) {
        return rc;
    }
    h->ccs_refused = 0; // RFC 9846 §5 drops a change_cipher_spec record from here on
    rc = srv_select(h, &ch, &sel);
    if (rc != CH_OK) {
        return rc;
    }
    if (sel.need_retry) {
        rc = srv_send_hello_retry_request(h, &ch, &sel);
        if (rc != CH_OK) {
            return rc;
        }
        // The dummy change_cipher_spec sits after the HelloRetryRequest
        // when there was one and after the ServerHello when there was
        // not, which is why server_flight sends its own rather than this
        // arm falling into it. srv_flight.h states why that beats one
        // call site and a flag.
        rc = srv_send_compat_ccs(h, &ch);
        if (rc != CH_OK) {
            return rc;
        }
        r->step = SRV_TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO;
        return CH_OK;
    }
    return server_flight(r, &ch, &sel);
}

// The second ClientHello. srv_check_retry_hello writes sel from the
// cookie and never sets need_retry, which is what keeps a second retry
// unreachable.
static int step_retry_hello(ch_tcp_priv *r) {
    handshake_state *h = &r->hs;
    client_hello ch;
    selection sel;
    memset(&ch, 0, sizeof ch);
    memset(&sel, 0, sizeof sel);

    int rc = srv_read_client_hello(h, &ch);
    if (rc != CH_OK) {
        return rc;
    }
    rc = srv_check_retry_hello(h, &ch, &sel);
    if (rc != CH_OK) {
        return rc;
    }
    return server_flight(r, &ch, &sel);
}

#ifdef CH_SRV_CLIENT_AUTH
// The client's Certificate, in a handshake that asked for one. A
// Certificate that carries a certificate is followed by a
// CertificateVerify, and one with an empty list by the Finished.
static int step_client_certificate(ch_tcp_priv *r) {
    int presented = 0;
    int rc = srv_read_client_certificate(&r->hs, &presented);
    if (rc != CH_OK) {
        return rc;
    }
    r->step = presented ? SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY
                        : SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_FINISHED;
    return CH_OK;
}

// The client's CertificateVerify, which proves it holds the key of the
// certificate the step above verified.
static int step_client_certificate_verify(ch_tcp_priv *r) {
    int rc = srv_read_client_certificate_verify(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    r->step = SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_FINISHED;
    return CH_OK;
}
#endif

// The client Finished, which is the last message of the handshake.
// srv_complete installs the application read key and raises the session
// to CH_ST_CONNECTED; the write key went in with srv_send_finished, one
// round trip earlier, because RFC 9846 section 4.5.3 lets a server write
// application data before it has read the client's Finished.
static int step_client_finished(ch_tcp_priv *r) {
    int rc = srv_read_client_finished(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    // The Finished must end its record, because the read key changes after
    // it (hsr_check_record_end). srv_complete empties cfg.buf, so the
    // check runs first.
    rc = hsr_check_record_end(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    srv_complete(&r->hs);
    r->step = SRV_TCP_NONBLOCKING_STEP_COMPLETE;
    // The ticket leaves through on_record_out after the client Finished
    // verified (RFC 9846 §4.7.1), and before the wipe, because it needs
    // hs.master and the transcript. A ticket that fails returns before
    // the wipe, so fail() reads the alert it chose from hs.alert and
    // then wipes hs with every other secret, as for any other failure.
    rc = srv_send_new_session_ticket(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    // INV-17: the handshake secrets die at CONNECTED. The wipe clears
    // hs.t with the rest, so this step writes the back pointer again.
    ct_wipe(&r->hs, sizeof r->hs);
    r->hs.t = &r->t;
    return CH_OK;
}

// Nothing is legal here. The caller moves to ch_read the moment
// ch_tcp_state answers CH_ST_CONNECTED, and ch_read handles every
// post-handshake message this build accepts. Bytes fed to this driver
// after the handshake are a caller that did not move on.
static int step_complete(ch_tcp_priv *r) {
    r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
    return CH_EPROTO;
}

// Runs the one step r->step names, over the one whole handshake message
// hsr_peek_message has found. It is the only switch in the mode: it
// dispatches and does nothing else, so every path into a handler runs
// through a step number a step wrote.
static int advance(ch_tcp_priv *r) {
    switch (r->step) {
    case SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_HELLO:
        return step_client_hello(r);
    case SRV_TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO:
        return step_retry_hello(r);
#ifdef CH_SRV_CLIENT_AUTH
    case SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_CERTIFICATE:
        return step_client_certificate(r);
    case SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY:
        return step_client_certificate_verify(r);
#endif
    case SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_FINISHED:
        return step_client_finished(r);
    case SRV_TCP_NONBLOCKING_STEP_COMPLETE:
        return step_complete(r);
    default:
        // A step value no step wrote, which a one-byte corruption of
        // r->step produces. It kills the session instead of running a
        // handler or calling ch_assert_fail, because the step number is
        // data a fault can change and CH_ASSERT is for programmer error.
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
}

// A failure, with the alert record tcp_nonblocking_fail wrote pushed
// through cfg.srv.on_record_out, the way every record this driver writes
// leaves (srv_out_alert). The push is best effort, as tlsi_fail's send
// is: a sink that refused a record of the flight may refuse this one
// too, and the call returns rc either way.
static int fail(ch_tcp_priv *r, int rc) {
    uint8_t rec[CH_ALERT_RECORD_LEN] = {0};
    size_t rec_len = tcp_nonblocking_fail(r, rec);
    if (rec_len != 0) {
        srv_out_alert(&r->t, rec, rec_len);
    }
    return rc;
}

// Runs every whole handshake message the fed plaintext now holds. It is
// tcp_nonblocking.c's drive loop without the staging test, because a
// server pushes its flight instead of leaving it for the caller to
// collect.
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
        rc = advance(r);
        if (rc != CH_OK) {
            return fail(r, rc);
        }
    }
}

int srv_tcp_init(ch_tcp_priv *r, const ch_cfg *cfg) {
    // Neither pointer is checked, as ch_srv_accept does not check its
    // own: srv_tcp_nonblocking.h makes "r and cfg are not NULL" a
    // caller requirement.
    memset(r, 0, sizeof *r);
    r->t.cfg = *cfg;
    r->t.self = &r->t; // the one address this session answers at (session.h)
    // srv_config_ok's transport_ok requires on_record_out, and srv_out.c's
    // emit calls it without a NULL test on the strength of that: a server
    // whose flight reaches nobody completes no handshake.
    if (!srv_config_ok(cfg)) {
        return tcp_nonblocking_refuse_init(r);
    }
    r->t.now_seconds = cfg_clock_read(cfg); // the instant every ticket rule reads
#ifdef CH_SRV_CLIENT_AUTH
    if (!srv_client_auth_clock_ok(cfg, r->t.now_seconds)) {
        return tcp_nonblocking_refuse_init(r);
    }
#endif
#ifdef CH_CPU_RUNTIME
    tlsi_record_cpu(&r->t);
#endif
    r->hs.t = &r->t;
    r->t.server = 1; // what ch_read refuses a NewSessionTicket on (handshake_post.c)
    // The description a failure carries when no handler chose a more
    // specific one, seeded the way srv_handshake seeds it.
    r->hs.alert = ALERT_DECODE_ERROR;
    // This server's own record_size_limit, sized to the caller's buffer,
    // which srv_send_encrypted_extensions puts in the
    // EncryptedExtensions when the hello offered the extension.
    // srv_store_selection lowers t->peer_limit to the client's own limit
    // once the hello has been read, and drops this value to 0 when the
    // hello offered none.
    size_t space = r->t.cfg.buf_len - REC_HDR - AEAD_TAG;
    r->hs.record_size_limit = space > 0x4001 ? 0x4001 : (uint16_t)space;
    r->t.peer_limit = CH_TX_PT;
    // 0 is the first protocol in ch_cfg.alpn_protocols, so the
    // no-selection value has to be written before the parser reports one.
    r->t.alpn_selected = CH_ALPN_NONE;
    // The key share this connection answers with, drawn before the first
    // byte arrives the way ch_srv_quic_init draws it.
    srv_begin(&r->hs);
    // RFC 9846 §5: a change_cipher_spec record before the first ClientHello
    // is an unexpected record type. step_client_hello lifts the refusal.
    r->hs.ccs_refused = 1;
    r->step = SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_HELLO;
    r->t.state = CH_ST_START;
    return CH_OK;
}

int srv_tcp_in(ch_tcp_priv *r, uint8_t *p, size_t n, size_t *consumed) {
    CH_ASSERT(r->t.state <= CH_ST_FAILED);
    r->hs.t = &r->t;
    *consumed = 0;
    if (tcp_nonblocking_session_dead(r)) {
        return CH_EPROTO;
    }
    if (r->t.state == CH_ST_CONNECTED) {
        // The session gave cfg.buf back when it connected, and every record
        // after the handshake is ch_read_in_place's (srv_tcp_nonblocking.h).
        r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return fail(r, CH_EPROTO);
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
        // The record that completed the handshake is the last one this
        // call takes: what follows it is the peer's application data or
        // alerts, and belongs to ch_read_in_place (srv_tcp_nonblocking.h).
        // The handshake buffer goes back to the caller here, wiped, after
        // the drive loop's last read of it (docs/decisions.md 247).
        if (r->step == SRV_TCP_NONBLOCKING_STEP_COMPLETE) {
            tlsi_give_back_buf(&r->t);
            return CH_OK;
        }
    }
}

#endif // CH_ROLE_SERVER && CH_TRANSPORT_TCP_NONBLOCKING
