// The QUIC server driver: srv_flight.[ch]'s handlers run over CRYPTO
// frames. srv_quic.h states the contract; this file is the mirror of
// quic.c and quic_step.c on the other side of the connection, and of
// srv_handshake.c on the other transport.
//
// It holds no protocol rule of its own. The handlers decide what a
// message says, srv_out.c decides how its bytes leave, and this file
// decides only which handler runs next and which keys exist when it does.
//
// One step per message the server waits for, and three is all there are:
// the ClientHello, the second ClientHello after a HelloRetryRequest, and
// the client Finished. Every send sits inside the step that read the
// message it answers, because a server pushes its flight rather than
// staging it for a caller to collect, so no send needs a step of its own
// and no flight suspends half-written.
#include "srv_quic.h"

#if defined(CH_ROLE_SERVER) && defined(CH_TRANSPORT_QUIC_NONBLOCKING)

#include <string.h>

#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "quic_fail.h"
#include "quic_keys.h"
#include "quic_retry.h"
#include "quic_version.h"
#include "srv_client_auth.h"
#include "srv_flight.h"
#include "srv_resume.h"

// Reports one direction of one level as usable and records it. The bit
// and the callback move together, so the caller's view and
// q->levels_ready cannot disagree.
static void announce(ch_quic_priv *q, uint8_t level, uint8_t direction) {
    q->levels_ready |= CH_QUIC_LEVEL_BIT(level, direction);
    q->t.cfg.on_level_ready(q->t.cfg.io, level, direction);
}

// The Handshake level's four keys, from the two handshake traffic secrets
// srv_derive_handshake_secrets wrote, under the negotiated version's
// labels. A server reads under the client's secret and writes under its
// own, the mirror of quic_step.c's install_handshake_keys, and both
// directions exist at once because one derivation wrote both.
static void install_handshake_keys(ch_quic_priv *q) {
    uint32_t cpu = CH_CFG_CPU(q->t.cfg);
    uint32_t version = q->t.quic_negotiated_version;
    QUIC_KEYS_INIT_SUITE(cpu, &q->handshake_rx, version, q->hs.c_hs, q->t.suite);
    QUIC_HP_KEY_INIT_SUITE(cpu, &q->handshake_hp_rx, version, q->hs.c_hs, q->t.suite);
    QUIC_KEYS_INIT_SUITE(cpu, &q->handshake_tx, version, q->hs.s_hs, q->t.suite);
    QUIC_HP_KEY_INIT_SUITE(cpu, &q->handshake_hp_tx, version, q->hs.s_hs, q->t.suite);
    announce(q, CH_LEVEL_HANDSHAKE, CH_KEY_READ);
    announce(q, CH_LEVEL_HANDSHAKE, CH_KEY_WRITE);
}

// The 1-RTT keys. Both sets are written here, because srv_send_finished's
// ks_master wrote both secrets, but only the write direction is announced:
// RFC 9846 section 4.5.3 has the server's Finished authorize its own
// application data while the client's is still outstanding, so a server
// may write 1-RTT before it may read one. The read direction is announced
// when that Finished verifies, if the session still holds these sets.
//
// t.rd_secret afterwards names app_rx[CH_QUIC_KEY_NEXT], not the current
// set, which is the invariant quic_session.h states and ch_quic_key_update
// depends on.
static void install_application_keys(ch_quic_priv *q) {
    uint32_t cpu = CH_CFG_CPU(q->t.cfg);
    uint32_t version = q->t.quic_negotiated_version;
    QUIC_KEYS_INIT_SUITE(cpu, &q->app_tx, version, q->t.wr_secret, q->t.suite);
    QUIC_HP_KEY_INIT_SUITE(cpu, &q->app_hp_tx, version, q->t.wr_secret, q->t.suite);
    QUIC_RECEIVE_KEYS_INIT_SUITE(cpu, &q->app_rx[CH_QUIC_KEY_CURRENT], version, q->t.rd_secret,
                                 q->t.suite);
    QUIC_HP_KEY_INIT_SUITE(cpu, &q->app_hp_rx, version, q->t.rd_secret, q->t.suite);
    // The next set starts as the current one, so the update derives it
    // under the suite that set records.
    q->app_rx[CH_QUIC_KEY_NEXT] = q->app_rx[CH_QUIC_KEY_CURRENT];
    quic_receive_keys_update(cpu, q->t.rd_secret, &q->app_rx[CH_QUIC_KEY_NEXT], version);
    q->app_rx_installed =
        QUIC_KEY_SET_BIT(CH_QUIC_KEY_CURRENT) | QUIC_KEY_SET_BIT(CH_QUIC_KEY_NEXT);
    announce(q, CH_LEVEL_APPLICATION, CH_KEY_WRITE);
}

// RFC 9001 section 8.2 requires the quic_transport_parameters extension in
// every ClientHello and makes its absence an error of type 0x016d, which
// is a fatal missing_extension alert (rfc9001.txt:1929-1936). The body is
// handed to the caller unread; it points into cfg.buf, so the callback
// sees it before the next message overwrites that buffer.
//
// It runs for the first ClientHello alone. The frozen digest covers this
// extension, so srv_check_retry_hello refuses a second hello whose body
// differs from the first's (docs/decisions.md 59), and the caller has
// those bytes already.
static int take_transport_params(ch_quic_priv *q, const client_hello *ch) {
    if (ch->transport_params == NULL) {
        q->hs.alert = ALERT_MISSING_EXTENSION;
        return CH_EPROTO;
    }
    if (q->t.cfg.on_transport_params != NULL) {
        q->t.cfg.on_transport_params(q->t.cfg.io, ch->transport_params, ch->transport_params_len);
    }
    return CH_OK;
}

// Asks cfg.srv.choose_version for the negotiated version, right after the
// client's transport parameters reached the caller and before srv_select,
// because the server sends every CRYPTO frame in the negotiated version
// (rfc9369.txt:236-238), the HelloRetryRequest and the ServerHello
// included, and selects a ticket of that version alone (srv_resume.h).
// step_client_hello is the one call site, so a second
// ClientHello never asks again. A NULL callback keeps the original version.
// An answer quic_version_derived refuses is the caller's failure, not the
// peer's: CH_EIO, the code a refused on_crypto_out returns (srv_out.c),
// with internal_error, before any byte goes out.
static int choose_version(ch_quic_priv *q) {
    if (q->t.cfg.srv.choose_version == NULL) {
        return CH_OK;
    }
    uint32_t version = q->t.cfg.srv.choose_version(q->t.cfg.io);
    if (!quic_version_derived(version)) {
        q->hs.alert = ALERT_INTERNAL_ERROR;
        return CH_EIO;
    }
    q->t.quic_negotiated_version = version;
    return CH_OK;
}

// Everything the server has to send once a hello is accepted, whether it was the
// first or the one that answered a HelloRetryRequest. The ServerHello
// goes out at the Initial level and the rest at the Handshake level,
// which is why h->level is written twice.
static int server_flight(ch_quic_priv *q, const client_hello *ch, const selection *sel) {
    handshake_state *h = &q->hs;
    h->level = CH_LEVEL_INITIAL;
    int rc = srv_send_server_hello(h, ch, sel);
    if (rc != CH_OK) {
        return rc;
    }
    srv_store_selection(h, ch, sel);
    rc = srv_derive_handshake_secrets(h, ch, sel);
    if (rc != CH_OK) {
        return rc;
    }
    install_handshake_keys(q);
    h->level = CH_LEVEL_HANDSHAKE;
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
    install_application_keys(q);
    q->rx_level = CH_LEVEL_HANDSHAKE;
    q->step = SQ_STEP_AWAIT_CLIENT_FINISHED;
#ifdef CH_SRV_CLIENT_AUTH
    // A handshake that asked for a certificate reads the client's
    // Certificate before its Finished (srv_client_auth.h).
    if (srv_client_auth_asks(h, sel)) {
        q->step = SQ_STEP_AWAIT_CLIENT_CERTIFICATE;
    }
#endif
    return CH_OK;
}

// The first ClientHello. Its transport parameters go to the caller and the
// caller chooses the negotiated version before anything is selected or
// sent. A selection that asks for a retry then sends one and waits;
// anything else answers with the flight.
//
// This is srv_send_hello_retry_request's one call site, so a second
// HelloRetryRequest is unreachable by call position rather than by a
// counter, exactly as srv_handshake.c arranges it.
static int step_client_hello(ch_quic_priv *q) {
    handshake_state *h = &q->hs;
    client_hello ch;
    selection sel;
    memset(&ch, 0, sizeof ch);
    memset(&sel, 0, sizeof sel);

    int rc = srv_read_client_hello(h, &ch);
    if (rc != CH_OK) {
        return rc;
    }
    rc = take_transport_params(q, &ch);
    if (rc != CH_OK) {
        return rc;
    }
    rc = choose_version(q);
    if (rc != CH_OK) {
        return rc;
    }
    rc = srv_select(h, &ch, &sel);
    if (rc != CH_OK) {
        return rc;
    }
    // RFC 9001 §8.1: a QUIC endpoint closes with no_application_protocol
    // when no application protocol is negotiated, so a hello that sends no
    // ALPN extension fails here, and so does one for which the caller's
    // choose_alpn chose none. srv_select fails one whose list shares no
    // name with the caller's (RFC 7301 §3.2).
    if (ch.alpn_selected == CH_ALPN_NONE) {
        h->alert = ALERT_NO_APPLICATION_PROTOCOL;
        return CH_EPROTO;
    }
    if (sel.need_retry) {
        h->level = CH_LEVEL_INITIAL;
        rc = srv_send_hello_retry_request(h, &ch, &sel);
        if (rc != CH_OK) {
            return rc;
        }
        q->step = SQ_STEP_AWAIT_RETRY_HELLO;
        return CH_OK;
    }
    return server_flight(q, &ch, &sel);
}

// The second ClientHello. srv_check_retry_hello writes sel from the
// cookie and never sets need_retry, which is what keeps a second retry
// unreachable. The first hello handed over the transport parameters and
// fixed the negotiated version, so this step does neither.
static int step_retry_hello(ch_quic_priv *q) {
    handshake_state *h = &q->hs;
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
    return server_flight(q, &ch, &sel);
}

#ifdef CH_SRV_CLIENT_AUTH
// The client's Certificate, in a handshake that asked for one. A
// Certificate that carries a certificate is followed by a
// CertificateVerify, and one with an empty list by the Finished.
static int step_client_certificate(ch_quic_priv *q) {
    int presented = 0;
    int rc = srv_read_client_certificate(&q->hs, &presented);
    if (rc != CH_OK) {
        return rc;
    }
    q->step = presented ? SQ_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY : SQ_STEP_AWAIT_CLIENT_FINISHED;
    return CH_OK;
}

// The client's CertificateVerify, which proves it holds the key of the
// certificate the step above verified.
static int step_client_certificate_verify(ch_quic_priv *q) {
    int rc = srv_read_client_certificate_verify(&q->hs);
    if (rc != CH_OK) {
        return rc;
    }
    q->step = SQ_STEP_AWAIT_CLIENT_FINISHED;
    return CH_OK;
}
#endif

// Whether the session holds the current 1-RTT receive set that its flight
// installed. ch_quic_discard of the Application level clears the bit with
// the bits of the other two sets.
static int application_read_keys_held(const ch_quic_priv *q) {
    return (q->app_rx_installed & QUIC_KEY_SET_BIT(CH_QUIC_KEY_CURRENT)) != 0;
}

// The client Finished, which is the last message of the handshake. The
// read direction of the application level becomes usable here and not
// before, because this is what authenticates the client's half.
static int step_client_finished(ch_quic_priv *q) {
    int rc = srv_read_client_finished(&q->hs);
    if (rc != CH_OK) {
        return rc;
    }
    // Bytes after the Finished in cfg.buf are data at the level this
    // step leaves. srv_complete empties cfg.buf, so drive's check would
    // never see them, and they are refused here instead: before the
    // application read key is announced and before the ticket goes out.
    if (q->t.pt_off != q->t.pt_len) {
        return quic_refuse_unread(q);
    }
    srv_complete(&q->hs);
    // The flight derived the 1-RTT keys, and this step derives none. A
    // caller that discarded the level since then wiped them to zero bytes,
    // so the level stays without a read key (INV-81).
    if (application_read_keys_held(q)) {
        announce(q, CH_LEVEL_APPLICATION, CH_KEY_READ);
    }
    q->rx_level = CH_LEVEL_APPLICATION;
    q->step = SQ_STEP_COMPLETE;
    // The ticket goes out in 1-RTT CRYPTO frames (RFC 9001 section 4.5),
    // after the client Finished verified and before the wipe, because it
    // needs hs.master and the transcript.
    q->hs.level = CH_LEVEL_APPLICATION;
    rc = srv_send_new_session_ticket(&q->hs);
    // A ticket that fails returns before the wipe, so quic_fail reads the
    // alert it chose from hs.alert and then wipes hs with the rest.
    if (rc != CH_OK) {
        return rc;
    }
    // INV-17: the handshake secrets die at CONNECTED, one round trip
    // earlier than the tcp-blocking driver wipes its frame, because this one owns
    // the state the other keeps on a stack frame that is about to return.
    ct_wipe(&q->hs, sizeof q->hs);
    q->hs.t = &q->t;
    return CH_OK;
}

// Runs the one step q->step names, over the one whole handshake message
// that already sits in cfg.buf. The only switch in the mode: it dispatches
// and does nothing else, so every path into a handler runs through a step
// number a step wrote.
static int advance(ch_quic_priv *q) {
    switch (q->step) {
    case SQ_STEP_AWAIT_CLIENT_HELLO:
        return step_client_hello(q);
    case SQ_STEP_AWAIT_RETRY_HELLO:
        return step_retry_hello(q);
#ifdef CH_SRV_CLIENT_AUTH
    case SQ_STEP_AWAIT_CLIENT_CERTIFICATE:
        return step_client_certificate(q);
    case SQ_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY:
        return step_client_certificate_verify(q);
#endif
    case SQ_STEP_AWAIT_CLIENT_FINISHED:
        return step_client_finished(q);
    default:
        // SQ_STEP_COMPLETE. RFC 9001 section 4.1.3 makes CRYPTO data
        // after the handshake a connection error unless it is a message
        // this stack handles, and a server here handles none.
        q->hs.alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
}

static int session_dead(const ch_quic_priv *q) {
    return q->t.state == CH_ST_CLOSED || q->t.state == CH_ST_FAILED;
}

// The input loop, the shape quic.c's drive has. It copies what fits, asks
// whether a whole message is present, runs one step if it is, and returns
// when it is not.
//
// It terminates for the reason quic.c states: the copy compacts first, so
// input bytes left over mean a full buffer, a full buffer holds at least
// CH_MIN_RXBUF bytes, and hsr_peek_message therefore always reads its
// 4-byte header rather than answering HSR_INCOMPLETE. Each iteration then
// either returns or runs a step, and a step consumes a whole message.
static int drive(ch_quic_priv *q, const uint8_t *p, size_t n) {
    size_t off = 0;
    for (;;) {
        off += hsr_feed(&q->hs, p + off, n - off);
        size_t raw_len = 0;
        int rc = hsr_peek_message(&q->hs, &raw_len, &q->hs.alert);
        if (rc == HSR_INCOMPLETE) {
            return CH_OK;
        }
        if (rc != CH_OK) {
            return quic_fail(q, rc);
        }
        uint8_t was = q->rx_level;
        rc = advance(q);
        if (rc != CH_OK) {
            return quic_fail(q, rc);
        }
        // A step that moved rx_level consumed the whole delivery. A byte
        // left over is data at a level this server has left, which RFC
        // 9001 section 4.1.3 makes a connection error of type
        // PROTOCOL_VIOLATION (rfc9001.txt:488-493), or 0x010a when it
        // opens a KeyUpdate.
        if (q->rx_level != was && (q->t.pt_off != q->t.pt_len || off != n)) {
            return quic_fail(q, quic_refuse_unread(q));
        }
    }
}

int srv_quic_init(ch_quic_priv *q, const ch_cfg *cfg) {
    memset(q, 0, sizeof *q);
    q->t.cfg = *cfg;
    // The version rule is quic_version.h's, which ch_quic_init applies
    // too: a session keyed under a version this build does not derive
    // could open no Initial packet the client sends.
    if (!srv_config_ok(cfg) || !quic_version_derived(cfg->quic_original_version)) {
        // Nothing went out and no secret was drawn, so a zeroed q with a
        // dead state is the whole answer.
        return quic_refuse_init(q);
    }
    q->t.now_seconds = cfg_clock_read(cfg); // the instant every ticket rule reads
#ifdef CH_SRV_CLIENT_AUTH
    if (!srv_client_auth_clock_ok(cfg, q->t.now_seconds)) {
        return quic_refuse_init(q);
    }
#endif
    q->hs.t = &q->t;
    // The description a failure carries when no handler chose a more
    // specific one, seeded the way srv_handshake.c seeds it.
    q->hs.alert = ALERT_DECODE_ERROR;
    q->endpoint = CH_QUIC_ENDPOINT_SERVER;
    // The version the client's first Initial packet carried, until
    // cfg.srv.choose_version answers at the first ClientHello.
    q->t.quic_negotiated_version = cfg->quic_original_version;
    // 0 is the first protocol in ch_cfg.alpn_protocols, so the
    // no-selection value has to be written before the parser can report
    // one.
    q->t.alpn_selected = CH_ALPN_NONE;
    // Draws this connection's key share. A client build does the same in
    // ch_quic_init; a server has no hello to build with it yet.
    srv_begin(&q->hs);
    q->step = SQ_STEP_AWAIT_CLIENT_HELLO;
    q->rx_level = CH_LEVEL_INITIAL;
    q->t.state = CH_ST_START;
    return CH_OK;
}

int srv_quic_crypto_in(ch_quic_priv *q, uint8_t level, const uint8_t *p, size_t n) {
    CH_ASSERT(q->t.state <= CH_ST_FAILED);
    q->hs.t = &q->t;
    if (session_dead(q)) {
        return CH_EPROTO;
    }
    if (level > CH_LEVEL_APPLICATION) {
        return CH_EINVAL;
    }
    if (level > q->rx_level) {
        // Bytes for a level whose keys are not installed are QUIC's to
        // hold (rfc9001.txt:488-490), so an empty buffer is no error and
        // the caller may deliver them again. Bytes sitting unread at the
        // lower level make it one (rfc9001.txt:491-493).
        return q->t.pt_off == q->t.pt_len ? CH_EINVAL : quic_fail_level(q);
    }
    if (level < q->rx_level) {
        return quic_fail_level(q);
    }
    return drive(q, p, n);
}

int ch_srv_quic_retry_tag(uint32_t version, const uint8_t *pseudo, size_t n, uint8_t *tag) {
    return quic_retry_tag(version, pseudo, n, tag);
}

#endif // CH_ROLE_SERVER && CH_TRANSPORT_QUIC_NONBLOCKING
