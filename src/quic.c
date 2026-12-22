// chapulin's public API under TRANSPORT=quic-nonblocking: the driver, the failure path and the
// packet calls. Contract in quic.h. It is the file beside tls.c, and it holds no protocol rule of
// its own: hsq_advance runs the handshake and quic_initial.c, quic_packet.c and quic_retry.c
// protect the packets.
#include "quic.h"

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING

#include "ch_assert.h"

#include <string.h>

#include "cpu.h"
#include "ct.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_record.h"
#include "quic_config.h"
#include "quic_fail.h"
#include "quic_initial.h"
#include "quic_packet.h"
#include "quic_retry.h"
#include "quic_session.h"
#include "quic_step.h"
#include "quic_version.h"
#ifdef CH_TRUST_WEBPKI
#include "webpki_ticket.h"
#endif

// Which endpoint session q is. quic.c holds no other role: every other call in it takes key sets
// and bytes and reads no side, which is why a ROLE=server build compiles this file unchanged. The
// two Initial calls are the exception, because RFC 9001 section 5.2 gives each endpoint its own
// Initial secret and a server that named the client's would seal under "client in" and open under
// "server in", inverted both ways.
//
// A one-role build is one side, so the build names it. A ROLE=both object holds both drivers and
// names no side, so each session carries the one its init call gave it (ch_quic.endpoint). That
// build first took the server's side for every session, because it defines CH_ROLE_SERVER, and a
// client session sealed and opened under the server's labels.
#ifdef CH_ROLE_BOTH
#define CH_QUIC_SELF(q) ((q)->endpoint)
#elif defined(CH_ROLE_SERVER)
#define CH_QUIC_SELF(q) CH_QUIC_ENDPOINT_SERVER
#else
#define CH_QUIC_SELF(q) CH_QUIC_ENDPOINT_CLIENT
#endif

// The hello is built whole into t.tx, so that array must hold the largest one this build can emit.
// session.h repeats CH_HELLO_MAX's QUIC values as the literal CH_TX_HELLO because
// handshake_message.h sits above it, so a drift fails the build here. A PROFILE=cnsa2 server builds
// no ClientHello, and its CH_TX_HELLO holds its ServerHello alone.
#if !defined(__cplusplus) && !(defined(CH_PROFILE_CNSA2) && defined(CH_ROLE_SERVER))
_Static_assert(CH_HELLO_MAX <= CH_TX_HELLO, "the largest ClientHello must fit TX staging");
#endif

static int session_dead(const ch_quic_priv *q) {
    return q->t.state == CH_ST_CLOSED || q->t.state == CH_ST_FAILED;
}

// Everything from here to ch_quic_crypto_out is the client's driver, and a ROLE=server build
// compiles none of it: srv_quic.c holds the server's, under its own names. The guard is on the
// definitions and not only on the declarations, because a compiled ch_quic_init would reference the
// ClientHello builder a server object does not carry, and the object would build with a dangling
// import the way tls.c's ch_connect once did.
#if !defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH)
int quic_init(ch_quic_priv *q, const ch_cfg *cfg) {
    // Neither pointer is checked, as ch_connect does not check its own:
    // quic.h makes "q and cfg are not NULL" a caller requirement, and a
    // NULL here is a caller that never read the header rather than an
    // invariant this file can restore.
    memset(q, 0, sizeof *q);
    q->t.cfg = *cfg;
    if (quic_config_ok(&q->t) != CH_OK) {
        // Nothing went out and no secret was drawn. The refused session
        // keeps the epoch fields the check wrote, which say why.
        return quic_refuse_init(q);
    }
    q->hs.t = &q->t;
    q->hs.alert = ALERT_DECODE_ERROR;
    q->endpoint = CH_QUIC_ENDPOINT_CLIENT;
    // quic_config_ok admitted this version, so every key the session
    // derives is one this build holds the salt and labels for.
    q->t.quic_negotiated_version = cfg->quic_original_version;
#ifdef CH_TRUST_WEBPKI
    // A session that takes tickets hashes its configuration now, so the
    // hash does not read the caller's bytes later (webpki_ticket.h).
    q->t.takes_tickets = (uint8_t)webpki_takes_tickets(cfg);
    if (q->t.takes_tickets) {
        webpki_ticket_config_hash(CH_CFG_CPU(q->t.cfg), cfg, q->t.ticket_config_hash);
    }
#endif
    // 0 is the first protocol in cfg.alpn_protocols, so the no-selection
    // value has to be written before the parser can report one.
    q->t.alpn_selected = CH_ALPN_NONE;
    hsf_begin(&q->hs);
    // Unreachable, for the reason handshake.c's ch_handshake gives: no
    // configuration quic_config_ok accepts makes a hello that q->t.tx
    // cannot hold. It refuses anyway, and the zeroed session holds no key.
    size_t n = hsf_build_client_hello(&q->hs, q->t.tx, sizeof q->t.tx);
    if (n == 0) {
        return quic_refuse_init(q);
    }
    q->tx_len = n;
    q->tx_level = CH_LEVEL_INITIAL;
    q->rx_level = CH_LEVEL_INITIAL;
    q->step = HSQ_STEP_AWAIT_SERVER_HELLO;
    q->t.state = CH_ST_START;
    return CH_OK;
}

#endif // CH_ROLE_SERVER
// Shared: both roles derive Initial keys from the same connection ID, and
// quic_initial.c takes the endpoint from the caller's role rather than
// deciding one (INV-26 names the three public keys it may see).
int quic_initial_keys(ch_quic_priv *q, const uint8_t *dcid, size_t dcid_len) {
    if (session_dead(q) || dcid_len > CH_QUIC_DCID_MAX) {
        return CH_EINVAL;
    }
    // No key is derived or stored here: ch_quic_seal and ch_quic_open
    // hand these bytes to quic_initial.c, which derives the one
    // direction's key it needs on its own stack (INV-26).
    if (dcid_len > 0) {
        memcpy(q->initial_dcid, dcid, dcid_len);
    }
    q->initial_dcid_len = (uint8_t)dcid_len;
    q->levels_ready |= CH_QUIC_LEVEL_BIT(CH_LEVEL_INITIAL, CH_KEY_READ);
    q->levels_ready |= CH_QUIC_LEVEL_BIT(CH_LEVEL_INITIAL, CH_KEY_WRITE);
    return CH_OK;
}

#if !defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH)
// The input loop. It copies what fits, asks whether a whole message is present, runs one step if it
// is, and returns when it is not.
//
// It terminates because the copy compacts first, so a copy that leaves input bytes over means the
// buffer is full, and a full buffer holds at least cfg.buf_len bytes, which every term of
// CH_QUIC_MIN_RXBUF puts at 490 or more. So hsr_peek_message always reads its 4-byte header there
// and never answers HSR_INCOMPLETE, which makes that answer imply every input byte was taken. Each
// iteration then either returns or runs a step, and a step consumes at least four buffer bytes.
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
        rc = hsq_advance(q);
        if (rc != CH_OK) {
            return quic_fail(q, rc);
        }
        // A step that moved rx_level or staged a message must have
        // consumed the whole delivery. A byte left over is data at a
        // level this client has left, which RFC 9001 §4.1.3 makes a
        // connection error of type PROTOCOL_VIOLATION
        // (rfc9001.txt:488-493), or 0x010a when it opens a KeyUpdate.
        // The same check covers the HelloRetryRequest, whose answer
        // cannot arrive before the retry hello goes out.
        if ((q->rx_level != was || q->tx_len != 0) && (q->t.pt_off != q->t.pt_len || off != n)) {
            return quic_fail(q, quic_refuse_unread(q));
        }
    }
}

int quic_crypto_in(ch_quic_priv *q, uint8_t level, const uint8_t *p, size_t n) {
    CH_ASSERT(q->t.state <= CH_ST_FAILED);
    q->hs.t = &q->t;
    if (session_dead(q)) {
        return CH_EPROTO;
    }
    if (level > CH_LEVEL_APPLICATION || q->tx_len != 0) {
        return CH_EINVAL;
    }
    if (level > q->rx_level) {
        // Bytes for a level whose keys are not installed are QUIC's to
        // hold (rfc9001.txt:488-490), so an empty buffer is no error
        // and the caller may deliver them again. Bytes sitting unread
        // at the lower level make it one (rfc9001.txt:491-493).
        return q->t.pt_off == q->t.pt_len ? CH_EINVAL : quic_fail_level(q);
    }
    if (level < q->rx_level) {
        return quic_fail_level(q);
    }
    return drive(q, p, n);
}

int quic_crypto_out(ch_quic_priv *q, uint8_t level, uint8_t *out, size_t cap, size_t *out_len) {
    if (session_dead(q) || level > CH_LEVEL_APPLICATION) {
        return CH_EINVAL;
    }
    if (q->tx_len == 0 || level != q->tx_level) {
        *out_len = 0;
        return CH_OK;
    }
    if (cap < q->tx_len) {
        // The caller's buffer, not the peer's, so the session lives and
        // the same call runs again with a larger one.
        return CH_ECAP;
    }
    memcpy(out, q->t.tx, q->tx_len);
    *out_len = q->tx_len;
    q->tx_len = 0;
    if (q->step == HSQ_STEP_COMPLETE && q->t.state == CH_ST_START) {
        // These bytes are the client Finished, the moment RFC 9001
        // §4.1.1 names: this stack has sent its Finished and verified
        // the peer's.
        q->t.state = CH_ST_CONNECTED;
    }
    return CH_OK;
}

// Whether this client session can still switch versions: it is live, waits for the first
// ServerHello, has not switched, and has taken no CRYPTO byte from the server at any level. The
// server sends every CRYPTO frame in the negotiated version, so the first one fixes it
// (rfc9369.txt:236-244).
//
// t.pt_len says whether a byte arrived. ch_quic_crypto_in feeds every byte it takes into cfg.buf
// through hsr_feed, which raises t.pt_len; bytes at a later level are refused whole while
// q->rx_level is CH_LEVEL_INITIAL; and the one step that consumes a byte here, the ServerHello
// step, moves q->step on or fails the session. So t.pt_len is 0 here exactly when no server byte
// arrived.
static int switch_open(const ch_quic_priv *q) {
    return q->endpoint == CH_QUIC_ENDPOINT_CLIENT && q->t.state == CH_ST_START &&
           q->step == HSQ_STEP_AWAIT_SERVER_HELLO && q->t.pt_len == 0 &&
           q->t.quic_negotiated_version == q->t.cfg.quic_original_version;
}

int quic_switch_version(ch_quic_priv *q, uint32_t version) {
    if (!switch_open(q) || !quic_version_derived(version) ||
        version == q->t.quic_negotiated_version) {
        return CH_EINVAL;
    }
    q->t.quic_negotiated_version = version;
    return CH_OK;
}
#endif // CH_ROLE_SERVER

// Whether a packet at level may carry version: the negotiated version at
// every level, and at the Initial level the original version too, which
// RFC 9369 §4.1 admits there and drops at the other two
// (rfc9369.txt:246-259). Both are public values read off the wire.
static int version_ok(const ch_quic_priv *q, uint8_t level, uint32_t version) {
    if (version == q->t.quic_negotiated_version) {
        return 1;
    }
    return level == CH_LEVEL_INITIAL && version == q->t.cfg.quic_original_version;
}

// Whether a seal at level may take pn: at least q->next_pn[level] and below 2^62
// (rfc9000.txt:3819-3830), from operand bits alone, as RFC 9001 §9.5 asks.
static int pn_unused(const ch_quic_priv *q, uint8_t level, uint64_t pn) {
    uint64_t n = q->next_pn[level];
    uint64_t refused = (((~pn & n) | ((~pn | n) & (pn - n))) >> 63) | (pn >> 62);
    CT_DECLASSIFY(&refused, sizeof refused);
    return refused == 0;
}

// One packet under the keys level holds, after seal_at_level's checks.
static int seal_with_keys(ch_quic_priv *q, uint8_t level, uint32_t version, uint64_t pn,
                          size_t pn_len, const uint8_t *hdr, size_t hdr_len, const uint8_t *pt,
                          size_t pt_len, uint8_t *out, size_t cap, size_t *out_len) {
    if (level == CH_LEVEL_HANDSHAKE) {
        return quic_packet_seal(CH_CFG_CPU(q->t.cfg), &q->handshake_tx, &q->handshake_hp_tx, level,
                                0, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap, out_len);
    }
    if (level == CH_LEVEL_APPLICATION) {
        return quic_packet_seal(CH_CFG_CPU(q->t.cfg), &q->app_tx, &q->app_hp_tx, level,
                                q->key_phase, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap,
                                out_len);
    }
    // The Initial keys pay RFC 9001 §6.6's confidentiality limit here, and
    // an AES-GCM suite's keys pay it in quic_packet_seal
    // (rfc9001.txt:1812-1813). The refusal is CH_EINVAL, because
    // CH_QUIC_DISCARD and CH_QUIC_AEAD_LIMIT are ch_quic_open's alone.
    if (quic_confidentiality_limit_reached(q->initial_sealed)) {
        return CH_EINVAL;
    }
    // Both Initial calls name this endpoint, never the peer:
    // quic_initial.c derives this endpoint's secret for the seal and the
    // other one's for the open (quic_initial.h, rfc9001.txt:1057-1061).
    // CH_QUIC_SELF is this session's role, because these two calls are
    // the one place in this file that does read a side.
    int rc = QUIC_INITIAL_SEAL(q->t.cfg.cpu, CH_QUIC_SELF(q), version, q->initial_dcid,
                               q->initial_dcid_len, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap,
                               out_len);
    if (rc == CH_OK) {
        q->initial_sealed++;
    }
    return rc;
}

// One packet at a level whose write bit is set, under a packet number its
// space has not sealed. Both seal entries call it (docs/decisions.md 316).
static int seal_at_level(ch_quic_priv *q, uint8_t level, uint32_t version, uint64_t pn,
                         size_t pn_len, const uint8_t *hdr, size_t hdr_len, const uint8_t *pt,
                         size_t pt_len, uint8_t *out, size_t cap, size_t *out_len) {
    if (level > CH_LEVEL_APPLICATION || !version_ok(q, level, version) ||
        (q->levels_ready & CH_QUIC_LEVEL_BIT(level, CH_KEY_WRITE)) == 0 ||
        !pn_unused(q, level, pn)) {
        return CH_EINVAL;
    }
    int rc =
        seal_with_keys(q, level, version, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap, out_len);
    if (rc == CH_OK) {
        q->next_pn[level] = pn + 1;
    }
    return rc;
}

int quic_seal(ch_quic_priv *q, uint8_t level, uint32_t version, uint64_t pn, size_t pn_len,
              const uint8_t *hdr, size_t hdr_len, const uint8_t *pt, size_t pt_len, uint8_t *out,
              size_t cap, size_t *out_len) {
    if (session_dead(q)) {
        return CH_EINVAL;
    }
    return seal_at_level(q, level, version, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap,
                         out_len);
}

// The Initial level's GCM tag and the other two levels' ChaCha20-Poly1305
// tag are one length, so the close bound below counts one for all three.
#ifndef __cplusplus
_Static_assert(GCM_TAG == AEAD_TAG, "every level's packet carries a 16-byte tag");
#endif

// A failed session's one packet per level. quic_fail kept the write keys
// of each level whose write bit it left set, and this call wipes them
// right after it seals, so the bit it clears is what refuses a second
// call at that level (docs/decisions.md 57). A refusal and a short
// buffer seal nothing, so both leave the keys for the call that does.
int quic_seal_close(ch_quic_priv *q, uint8_t level, uint32_t version, uint64_t pn, size_t pn_len,
                    const uint8_t *hdr, size_t hdr_len, const uint8_t *pt, size_t pt_len,
                    uint8_t *out, size_t cap, size_t *out_len) {
    // Written so no sum of caller lengths can wrap past the bound.
    if (q->t.state != CH_ST_FAILED || hdr_len > CH_QUIC_CLOSE_MAX ||
        pt_len > CH_QUIC_CLOSE_MAX - hdr_len || CH_QUIC_CLOSE_MAX - hdr_len - pt_len < AEAD_TAG) {
        return CH_EINVAL;
    }
    int rc =
        seal_at_level(q, level, version, pn, pn_len, hdr, hdr_len, pt, pt_len, out, cap, out_len);
    if (rc == CH_OK) {
        quic_wipe_write_keys(q, level);
    }
    return rc;
}

// One packet, at the level q->levels_ready says is usable. It reports
// the §5.4.2 length discard itself rather than reading it back out of
// the module's CH_QUIC_DISCARD, because that packet is never passed to
// the AEAD and §6.6 counts only packets that fail authentication
// (rfc9001.txt:1823-1827).
static int open_at_level(ch_quic_priv *q, uint8_t level, uint32_t version, uint8_t *pkt,
                         size_t pkt_len, size_t pn_off, uint64_t largest_pn,
                         uint64_t current_phase_lowest_pn, uint8_t *key_set, uint64_t *pn,
                         size_t *pt_len) {
    if (level == CH_LEVEL_APPLICATION) {
        return quic_packet_open_application(
            CH_CFG_CPU(q->t.cfg), q->app_rx, q->app_rx_installed, &q->app_hp_rx, q->key_phase, pkt,
            pkt_len, pn_off, largest_pn, current_phase_lowest_pn, key_set, pn, pt_len);
    }
    *key_set = CH_QUIC_KEY_CURRENT;
    if (level == CH_LEVEL_HANDSHAKE) {
        return quic_packet_open_handshake(CH_CFG_CPU(q->t.cfg), &q->handshake_rx,
                                          &q->handshake_hp_rx, pkt, pkt_len, pn_off, largest_pn, pn,
                                          pt_len);
    }
    return QUIC_INITIAL_OPEN(q->t.cfg.cpu, CH_QUIC_SELF(q), version, q->initial_dcid,
                             q->initial_dcid_len, pkt, pkt_len, pn_off, largest_pn, pn, pt_len);
}

int quic_open(ch_quic_priv *q, uint8_t level, uint32_t version, uint8_t *pkt, size_t pkt_len,
              size_t pn_off, uint64_t largest_pn, uint64_t current_phase_lowest_pn,
              uint8_t *key_set, uint64_t *pn, size_t *pt_len) {
    if (session_dead(q) || level > CH_LEVEL_APPLICATION || !version_ok(q, level, version) ||
        (q->levels_ready & CH_QUIC_LEVEL_BIT(level, CH_KEY_READ)) == 0) {
        return CH_EINVAL;
    }
    if (level == CH_LEVEL_APPLICATION && q->t.state != CH_ST_CONNECTED) {
        // RFC 9001 §5.7 forbids a client from processing a 1-RTT packet
        // before the handshake completes, even holding the keys
        // (rfc9001.txt:1484-1486). The caller buffers it.
        return CH_EINVAL;
    }
    // Written so neither side can wrap. quic.h requires pn_off at most
    // pkt_len, and a caller that breaks that would make pn_off + 20
    // small again and hand a short packet to the AEAD at an offset past
    // its end.
    if (pn_off > pkt_len || pkt_len - pn_off < QUIC_PN_MAX_LEN + QUIC_HP_SAMPLE_LEN) {
        // Too short to hold a complete sample (§5.4.2,
        // rfc9001.txt:1280-1281). No field of q changes at all.
        return CH_QUIC_DISCARD;
    }
    int rc = open_at_level(q, level, version, pkt, pkt_len, pn_off, largest_pn,
                           current_phase_lowest_pn, key_set, pn, pt_len);
    if (rc != CH_QUIC_DISCARD) {
        return rc;
    }
    // The tag did not match, which is the authentication failure §6.6
    // counts. §5.5 says it does not necessarily indicate a protocol
    // error or an attack (rfc9001.txt:1373-1376).
    q->open_failures++;
    if (quic_integrity_limit_exceeded(q->open_failures)) {
        q->hs.alert = ALERT_BAD_RECORD_MAC;
        return quic_fail(q, CH_QUIC_AEAD_LIMIT);
    }
    return CH_QUIC_DISCARD;
}

uint8_t quic_session_retry_ok(const ch_quic_priv *q, uint32_t version, const uint8_t *pseudo,
                              size_t n, const uint8_t tag[CH_QUIC_RETRY_TAG_LEN]) {
    // A client ignores a Retry in any version but the original
    // (rfc9369.txt:221-222). The key and the nonce are the ones the
    // version prints, so no other session field enters the computation.
    if (version != q->t.cfg.quic_original_version) {
        return 0;
    }
    return quic_retry_ok(version, pseudo, n, tag);
}

// Whether the Application level holds its keys in both directions. A
// connected session holds them until ch_quic_discard wipes them.
static int application_keys_held(const ch_quic_priv *q) {
    const uint8_t both = (uint8_t)(CH_QUIC_LEVEL_BIT(CH_LEVEL_APPLICATION, CH_KEY_READ) |
                                   CH_QUIC_LEVEL_BIT(CH_LEVEL_APPLICATION, CH_KEY_WRITE));
    return (q->levels_ready & both) == both;
}

int quic_key_update(ch_quic_priv *q) {
    // A discard of the Application level wiped every 1-RTT set and left
    // the state connected. An update would then derive keys from wiped
    // secrets, so the call refuses it.
    if (q->t.state != CH_ST_CONNECTED || !application_keys_held(q)) {
        return CH_EINVAL;
    }
    uint32_t version = q->t.quic_negotiated_version;
    quic_keys_update(CH_CFG_CPU(q->t.cfg), q->t.wr_secret, &q->app_tx, version);
    q->key_phase ^= 1;
    // The moves copy key sets and derive nothing; the one derivation below leaves t.rd_secret
    // naming the new next set again, which is the invariant quic_session.h states.
    q->app_rx[CH_QUIC_KEY_PREVIOUS] = q->app_rx[CH_QUIC_KEY_CURRENT];
    q->app_rx_installed |= QUIC_KEY_SET_BIT(CH_QUIC_KEY_PREVIOUS);
    q->app_rx[CH_QUIC_KEY_CURRENT] = q->app_rx[CH_QUIC_KEY_NEXT];
    quic_receive_keys_update(CH_CFG_CPU(q->t.cfg), q->t.rd_secret, &q->app_rx[CH_QUIC_KEY_NEXT],
                             version);
    return CH_OK;
}

void quic_drop_previous_keys(ch_quic_priv *q) {
    ct_wipe(&q->app_rx[CH_QUIC_KEY_PREVIOUS], sizeof q->app_rx[CH_QUIC_KEY_PREVIOUS]);
    q->app_rx_installed &= (uint8_t)~QUIC_KEY_SET_BIT(CH_QUIC_KEY_PREVIOUS);
}

int quic_discard(ch_quic_priv *q, uint8_t level) {
    if (level > CH_LEVEL_APPLICATION) {
        return CH_EINVAL;
    }
    if (level == CH_LEVEL_INITIAL) {
        // The level holds no key, only the connection ID the packet
        // calls derive one from; zeroing it leaves nothing to derive.
        ct_wipe(q->initial_dcid, sizeof q->initial_dcid);
        q->initial_dcid_len = 0;
    } else if (level == CH_LEVEL_HANDSHAKE) {
        ct_wipe(&q->handshake_rx, sizeof q->handshake_rx);
        ct_wipe(&q->handshake_tx, sizeof q->handshake_tx);
        ct_wipe(&q->handshake_hp_rx, sizeof q->handshake_hp_rx);
        ct_wipe(&q->handshake_hp_tx, sizeof q->handshake_hp_tx);
    } else {
        ct_wipe(&q->app_tx, sizeof q->app_tx);
        ct_wipe(q->app_rx, sizeof q->app_rx);
        q->app_rx_installed = 0;
        ct_wipe(&q->app_hp_rx, sizeof q->app_hp_rx);
        ct_wipe(&q->app_hp_tx, sizeof q->app_hp_tx);
    }
    q->levels_ready &= (uint8_t)~CH_QUIC_LEVEL_BIT(level, CH_KEY_READ);
    q->levels_ready &= (uint8_t)~CH_QUIC_LEVEL_BIT(level, CH_KEY_WRITE);
    return CH_OK;
}

uint64_t quic_error_code(const ch_quic_priv *q) {
    if (q->t.state != CH_ST_FAILED) {
        return 0; // QUIC's NO_ERROR: a live or closed session says nothing
    }
    if (q->error_code != 0) {
        return q->error_code;
    }
    // RFC 9001 §4.8 carries a TLS alert as 0x0100 plus its description.
    return 0x0100 + (uint64_t)q->alert;
}

void quic_close(ch_quic_priv *q) {
    quic_wipe(q);
    q->t.state = CH_ST_CLOSED;
}

#endif // CH_TRANSPORT_QUIC_NONBLOCKING
