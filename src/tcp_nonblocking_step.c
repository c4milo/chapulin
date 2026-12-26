// The tcp-nonblocking step table. tcp_nonblocking_step.h states
// the contract; this file is quic_step.c's mirror on the transport
// that keeps its records.
//
// It holds no protocol rule of its own. handshake_flight.[ch] holds the
// handlers both transports compile, handshake_auth.[ch] the server
// authentication flight, and this file calls them in order.
#include "tcp_nonblocking_step.h"
#include "tcp_nonblocking_session.h"

#ifdef CH_TRANSPORT_TCP_NONBLOCKING

#include <string.h>

#include "ct.h"
#include "handshake_auth.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "record.h"
#include "tcp_nonblocking.h"

// tcp_nonblocking_step.h states the contract. RFC 9846 section 5.1 fixes
// legacy_record_version at 0x0303 here.
void tcp_nonblocking_stage_plain(ch_tcp_priv *r, size_t n) {
    ch_tls_priv *t = &r->t;
    t->tx[0] = REC_HANDSHAKE;
    t->tx[1] = 0x03;
    t->tx[2] = 0x03;
    t->tx[3] = (uint8_t)(n >> 8);
    t->tx[4] = (uint8_t)n;
    r->tx_len = REC_HDR + n;
    r->tx_off = 0;
}

// Stages the client's last flight as one protected record: the client
// Finished, with the empty Certificate a CertificateRequest asked for
// before it. It is the only flight this mode seals, and it seals under
// the handshake write key, before step_finished switches to the
// application key.
static int stage_sealed(ch_tcp_priv *r, const uint8_t *pt, size_t n) {
    ch_tls_priv *t = &r->t;
    size_t out_len = 0;
    if (rec_seal(&t->wr, REC_HANDSHAKE, pt, n, t->tx, sizeof t->tx, &out_len) != 0) {
        r->hs.alert = ALERT_INTERNAL_ERROR;
        return CH_ECAP;
    }
    r->tx_len = out_len;
    r->tx_off = 0;
    return CH_OK;
}

#ifdef CH_CLIENT_PRESENTS
// One record of a presenting flight (handshake_flight.h). Each record
// before the last goes to the caller's on_record_out at once, since
// ch_tls.tx holds one record. The last one, which ends the client
// Finished, is staged for ch_tcp_out as stage_sealed stages a flight, so
// the call that hands its last byte over raises the session to
// CH_ST_CONNECTED, as for every client (docs/decisions.md 257).
static int take_flight_record(void *ctx, size_t sealed_len, int last) {
    ch_tcp_priv *r = ctx;
    if (last) {
        r->tx_len = sealed_len;
        r->tx_off = 0;
        return CH_OK;
    }
    // hca_config_ok requires on_record_out beside a provisioned slot, and
    // only a provisioned slot presents (srv_cfg_types.h).
    const ch_cfg *cfg = &r->t.cfg;
    if (cfg->on_record_out(cfg->io, r->t.tx, sealed_len) != 0) {
        r->hs.alert = ALERT_INTERNAL_ERROR;
        return CH_EIO;
    }
    return CH_OK;
}
#endif

// Stages the client's last flight: the Certificate and CertificateVerify
// of the slot a request selects and the Finished, or the Finished alone
// after an empty Certificate where a request selects no slot.
static int stage_last_flight(ch_tcp_priv *r) {
#ifdef CH_CLIENT_PRESENTS
    uint16_t sigalg = hsf_presented_scheme(&r->hs);
    if (sigalg != 0) {
        return hsf_present_records(&r->hs, sigalg, take_flight_record, r);
    }
#endif
    uint8_t flight[HSF_LAST_FLIGHT_MAX];
    size_t flight_len = hsf_complete(&r->hs, flight);
    int rc = stage_sealed(r, flight, flight_len);
    ct_wipe(flight, sizeof flight);
    return rc;
}

// The ServerHello step, which TCP_NONBLOCKING_STEP_AWAIT_SERVER_HELLO and
// TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO share. A HelloRetryRequest at the
// retry step is the second one, which RFC 9846 section 4.2.4 forbids; the
// blocking driver refuses it by call position and this one by the stored
// step.
//
// The derivation runs in this same call because info.server_ct points
// into cfg.buf under CH_KEX_HYBRID and the decapsulation reads those bytes, so
// nothing may read a further message in between.
static int step_server_hello(ch_tcp_priv *r) {
    ch_tls_priv *t = &r->t;
    server_hello_info info;
    int rc = hsf_read_server_hello(&r->hs, &info);
    if (rc != CH_OK) {
        return rc;
    }
    if (info.hrr) {
        if (r->step == TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO) {
            r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
            return CH_EPROTO;
        }
        // t.tx is free here because ch_tcp_in refuses input while a
        // staged record is uncollected.
        size_t n = hsf_build_client_hello(&r->hs, t->tx + REC_HDR, sizeof t->tx - REC_HDR);
        if (n == 0) {
            // Unreachable, for the reason handshake.c's send_retry_hello
            // gives, and failed the same way. No test reaches it.
            return CH_ECAP;
        }
        tcp_nonblocking_stage_plain(r, n);
        r->step = TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO;
        return CH_OK;
    }
    rc = hsf_accept_server_hello(&r->hs, &info);
    if (rc != CH_OK) {
        return rc;
    }
    // The read key changes after the ServerHello, so the ServerHello must
    // end its record (hsr_check_record_end).
    rc = hsr_check_record_end(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    rc = hsf_derive_handshake_secrets(&r->hs, &info);
    if (rc != CH_OK) {
        return rc;
    }
    // The server secret protects what this endpoint reads and the client
    // secret what it writes, the same assignment handshake.c makes.
    REC_DIR_INIT_SUITE(&t->rd, r->hs.s_hs, r->hs.suite);
    REC_DIR_INIT_SUITE(&t->wr, r->hs.c_hs, r->hs.suite);
    r->hs.encrypted = 1;
    t->keys = 1; // alerts encrypt from here on
    r->step = TCP_NONBLOCKING_STEP_AWAIT_ENCRYPTED_EXTENSIONS;
    return CH_OK;
}

static int step_encrypted_extensions(ch_tcp_priv *r) {
    int rc = hsf_read_encrypted_extensions(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    // The one fork in the table: a server that selected the PSK sends no
    // certificate, and every other server sends one, a TRUST=webpki server
    // that declined the offered ticket included.
    r->step = r->t.psk_selected ? TCP_NONBLOCKING_STEP_AWAIT_FINISHED
                                : TCP_NONBLOCKING_STEP_AWAIT_CERTIFICATE;
    return CH_OK;
}

// The server's Certificate, or the CertificateRequest a server may send
// before it (RFC 9846 §4.4.2). A call that took the request leaves the
// step here, so the next call reads the Certificate.
static int step_certificate(ch_tcp_priv *r) {
    uint8_t requested = r->hs.certificate_requested;
    int rc = hsa_server_auth(&r->hs);
    if (rc != CH_OK || r->hs.certificate_requested != requested) {
        return rc;
    }
    r->step = TCP_NONBLOCKING_STEP_AWAIT_CERTIFICATE_VERIFY;
    return CH_OK;
}

static int step_certificate_verify(ch_tcp_priv *r) {
    int rc = hsa_read_certificate_verify(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    r->step = TCP_NONBLOCKING_STEP_AWAIT_FINISHED;
    return CH_OK;
}

// The server Finished, then everything the handshake has to send after it: the
// client Finished sealed under the handshake write key, both directions
// switched to the application keys, and r->hs wiped. The wipe is INV-17's
// rule that handshake secrets die at CONNECTED. It clears hs.t with the
// rest, so this step writes the back pointer again.
//
// It does not raise r->t.state. ch_tcp_out does that in the call that
// hands the last Finished byte over, because until then this endpoint
// has not sent it.
static int step_finished(ch_tcp_priv *r) {
    ch_tls_priv *t = &r->t;
    int rc = hsf_read_finished(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
    // And after the server Finished, before the epoch commit and the
    // client Finished, as handshake.c orders it.
    rc = hsr_check_record_end(&r->hs);
    if (rc != CH_OK) {
        return rc;
    }
#ifdef CH_TRUST_CA
    hsa_epoch_commit(&r->hs);
#endif
    rc = stage_last_flight(r);
    if (rc != CH_OK) {
        return rc;
    }
    // Only now, with the Finished already sealed under the handshake
    // key, do both directions move to the application schedule.
    REC_DIR_INIT_SUITE(&t->rd, t->rd_secret, r->hs.suite);
    REC_DIR_INIT_SUITE(&t->wr, t->wr_secret, r->hs.suite);
    t->pt_off = 0;
    t->pt_len = 0;
    ct_wipe(&r->hs, sizeof r->hs);
    r->hs.t = t;
    r->step = TCP_NONBLOCKING_STEP_COMPLETE;
    return CH_OK;
}

// Nothing is legal here. The caller moves to ch_read the moment
// ch_tcp_state answers CH_ST_CONNECTED, and ch_read handles every
// post-handshake message this tree accepts, a NewSessionTicket among
// them (handshake_post.h). Bytes fed to this driver after the handshake
// are a caller that did not move on.
static int step_complete(ch_tcp_priv *r) {
    r->hs.alert = ALERT_UNEXPECTED_MESSAGE;
    return CH_EPROTO;
}

int tcp_nonblocking_advance(ch_tcp_priv *r) {
    switch (r->step) {
    case TCP_NONBLOCKING_STEP_AWAIT_SERVER_HELLO:
    case TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO:
        return step_server_hello(r);
    case TCP_NONBLOCKING_STEP_AWAIT_ENCRYPTED_EXTENSIONS:
        return step_encrypted_extensions(r);
    case TCP_NONBLOCKING_STEP_AWAIT_CERTIFICATE:
        return step_certificate(r);
    case TCP_NONBLOCKING_STEP_AWAIT_CERTIFICATE_VERIFY:
        return step_certificate_verify(r);
    case TCP_NONBLOCKING_STEP_AWAIT_FINISHED:
        return step_finished(r);
    case TCP_NONBLOCKING_STEP_COMPLETE:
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

#endif // CH_TRANSPORT_TCP_NONBLOCKING
