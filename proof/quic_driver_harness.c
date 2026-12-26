// Proves: quic.c's public entries and its input loop are memory-safe
// and UB-free over any saved state and any caller argument, and that
// each one keeps the contract quic.h states. The QUIC arm of
// handshake_record.c and all of quic_config.c are real here, so one
// formula covers the reader the loop drives and the rules ch_quic_init
// applies.
//
// Layered proof: hsq_advance is a stub asserting the contract
// quic_step.h states and havocing every field a step may write, so the
// driver's proof rests on no handler; quic_step proves the table over
// the same contract, and the two read as a pair. hsf_begin,
// hsf_build_client_hello and the packet calls are the contract stubs
// proof/quic_driver_stubs.h states. SHA-256 is harness.h's stub, called
// only through hsr_transcript_hash, which the driver never calls.
//
// What is havocked. Every scalar the driver branches on, both offsets,
// the staging array, the three traffic secrets, the stored Destination
// Connection ID and every byte of the receive buffer are unconstrained.
// The packet protection keys are havocked where a wipe is checked: all of
// them before drive_crypto_in, the write keys before drive_close. quic.c
// branches on no key byte, so the other drivers take the keys as the last
// one left them. quic.c holds no aes_public_key at all, which is what
// INV-26 asks of every file outside the four that may write one.
//
// A failure keeps the write keys of each level whose write bit is set,
// for the one CONNECTION_CLOSE ch_quic_seal_close seals there
// (docs/decisions.md 57); assert_dead and drive_close state the rules.
//
// ch_quic_init takes a configuration with no ticket or with a ticket of
// any PSK length, identity length, lifetime and QUIC version, at any age.
// The trust check of docs/decisions.md 142 is a contract stub that
// answers 1 or 0. So the ticket rules quic_config.c applies run here, and
// an accepted ticket is offered alone, with both pin slots dropped.
//
// The QUIC version rules of docs/decisions.md 79 run over any saved
// versions and any version a caller passes: ch_quic_init refuses an
// original version quic_version_derived does not admit and starts the
// negotiated version at the one it admits; a packet call refuses a
// version its level does not admit and changes nothing; ch_quic_retry_ok
// answers 0 in any version but the original; and ch_quic_switch_version
// succeeds only under all six of its conditions, writes the version it
// was given, and refuses every call after its one success.
//
// Bounds. CH_PROOF_RXBUF is 12, the value handshake_record's own
// harness uses, so every state this harness drives is inside the window
// that proof discharges. CH_MIN_RXBUF is 490 or more in every QUIC
// build, so ch_quic_init refuses a 12-byte buffer. It stores the buffer
// and reads none of it, so it takes init_buf, of CH_MIN_RXBUF bytes,
// which nothing reads or writes. CH_TX_STAGE keeps the build's own 1141,
// because quic.c's static assertion holds it against CH_HELLO_MAX, and
// CH_PROOF_TX bounds the staged length at 32 instead: the drain is a
// memcpy of tx_len bytes and one length compare, so a larger tx_len
// repeats those two operations and runs no further path. drive.0 is
// 5: each iteration past the first runs a step, a step consumes at
// least four buffer bytes, and twelve bytes hold at most three of them.
// ct_wipe.0 is 441, one past sizeof(handshake_state), the largest
// object quic_wipe clears; fill_nondet.0 is 257, one past the pinned
// key; zero_bytes.0 is 133, one past sizeof app_rx, the largest key
// field this harness checks.
//
// What this harness does not carry: what a step does. That is
// quic_step's, and the flight handlers under it stay with
// handshake_psk and handshake_pin.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "quic.h"
#include "quic_packet.h"

#ifndef CH_PROOF_RXBUF
#define CH_PROOF_RXBUF 12
#endif

// The staged message length this harness considers, above.
#ifndef CH_PROOF_TX
#define CH_PROOF_TX 32
#endif

uint64_t nondet_u64(void);
int nondet_int(void);

// The step table's contract, as quic_step.h states it. It consumes the
// one whole message hsr_peek_message found, which is at least four
// bytes, and it may raise the step, move rx_level, stage a message and
// install keys. It never raises t.state and never touches the packet
// counters.
//
// Its error codes are the three quic.h lists for ch_quic_crypto_in and
// not the four quic_step.h lists: the driver runs a step only after
// hsr_peek_message answered CH_OK, and the CH_EINVAL a step can return
// is hsr_next_msg's answer to no whole message.
int hsq_advance(ch_quic_priv *q) {
    __CPROVER_assert(q != NULL, "advance: session valid");
    __CPROVER_assert(q->hs.t == &q->t, "advance: back pointer written");
    __CPROVER_assert(q->t.state == CH_ST_START || q->t.state == CH_ST_CONNECTED,
                     "advance: session live");
    __CPROVER_assert(q->t.pt_off + 4 <= q->t.pt_len, "advance: a whole message is unread");
    size_t taken = nondet_size_t();
    __CPROVER_assume(taken >= 4 && taken <= q->t.pt_len - q->t.pt_off);
    q->t.pt_off += taken;
    q->step = nondet_u8();
    q->rx_level = nondet_u8();
    q->levels_ready = nondet_u8();
    int rc = nondet_int();
    if (rc != CH_OK) {
        __CPROVER_assume(rc == CH_EPROTO || rc == CH_EAUTH || rc == CH_ECAP);
        q->hs.alert = nondet_u8();
        return rc;
    }
    size_t staged = nondet_size_t();
    __CPROVER_assume(staged <= CH_PROOF_TX);
    q->tx_len = staged;
    q->tx_level = nondet_u8();
    return CH_OK;
}

#include "quic_driver_stubs.h"

// quic_fail.c holds the wipe and the two failure entries that used to sit
// in quic.c. They are the same code in the same formula, so this harness
// still proves what it did: one translation unit, both files.
#include "quic.c"
#include "quic_entry.c"
#include "quic_fail.c"

static uint8_t buf[CH_PROOF_RXBUF];
static uint8_t init_buf[CH_MIN_RXBUF];
static ch_quic_priv q;
static ch_cfg cfg;
static ch_alpn_protocol alpn;
static uint8_t alpn_name[2];
static uint8_t params[2];
static uint8_t pin[256];
// One byte past RFC 9000 §17.2's cap, so the refusal is inside the formula.
static uint8_t dcid[CH_QUIC_DCID_MAX + 1];

// cfg.on_level_ready is read for NULL by ch_quic_init and called by a
// step, which is stubbed here, so this body never runs.
static void level_ready(void *io, uint8_t level, uint8_t direction) {
    (void)io;
    (void)level;
    (void)direction;
}

// Every byte of one key set, and of a header protection key when h is
// not NULL, through each field's own byte arrays at sizeof lengths.
static void havoc_set(quic_keys *k, quic_hp_key *h) {
    fill_nondet(k->key, sizeof k->key);
    fill_nondet(k->iv, sizeof k->iv);
    if (h != NULL) {
        fill_nondet(h->key, sizeof h->key);
    }
}

// The same for one 1-RTT receive set, which holds the key and the IV
// alone (quic_keys.h).
static void havoc_receive_set(quic_receive_keys *r, quic_hp_key *h) {
    fill_nondet(r->key, sizeof r->key);
    fill_nondet(r->iv, sizeof r->iv);
    if (h != NULL) {
        fill_nondet(h->key, sizeof h->key);
    }
}

static void havoc_write_keys(void) {
    havoc_set(&q.handshake_tx, &q.handshake_hp_tx);
    havoc_set(&q.app_tx, &q.app_hp_tx);
}

static void havoc_keys(void) {
    havoc_write_keys();
    havoc_set(&q.handshake_rx, &q.handshake_hp_rx);
    havoc_receive_set(&q.app_rx[CH_QUIC_KEY_PREVIOUS], NULL);
    havoc_receive_set(&q.app_rx[CH_QUIC_KEY_CURRENT], &q.app_hp_rx);
    havoc_receive_set(&q.app_rx[CH_QUIC_KEY_NEXT], NULL);
}

// Any saved state a call can meet, with the two invariants every entry
// establishes and this harness asserts again on exit: the unread window
// sits inside the receive buffer, and key_phase is one bit, which
// ch_quic_init writes as 0 and ch_quic_key_update flips.
static void havoc_session(void) {
    q.step = nondet_u8();
    q.rx_level = nondet_u8();
    q.tx_level = nondet_u8();
    q.alert = nondet_u8();
    q.endpoint = nondet_u8();
    q.key_phase = nondet_u8() & 1;
    q.levels_ready = nondet_u8();
    q.app_rx_installed = nondet_u8() & (QUIC_KEY_SET_BIT(CH_QUIC_KEY_SETS) - 1);
    q.error_code = nondet_u64();
    q.open_failures = nondet_u64();
    q.initial_sealed = nondet_u64();
    fill_nondet(q.initial_dcid, sizeof q.initial_dcid);
    uint8_t stored_dcid_len = nondet_u8();
    __CPROVER_assume(stored_dcid_len <= CH_QUIC_DCID_MAX);
    q.initial_dcid_len = stored_dcid_len;
    size_t staged = nondet_size_t();
    __CPROVER_assume(staged <= CH_PROOF_TX);
    q.tx_len = staged;
    fill_nondet(q.t.tx, CH_PROOF_TX);
    fill_nondet(q.t.rd_secret, sizeof q.t.rd_secret);
    fill_nondet(q.t.wr_secret, sizeof q.t.wr_secret);
    fill_nondet(q.t.res_master, sizeof q.t.res_master);
    fill_nondet(buf, sizeof buf);
    q.hs.alert = nondet_u8();
    q.hs.t = &q.t;
    q.t.cfg = cfg;
    q.t.cfg.quic_original_version = nondet_u32();
    q.t.quic_negotiated_version = nondet_u32();
    uint8_t state = nondet_u8();
    __CPROVER_assume(state <= CH_ST_FAILED);
    q.t.state = state;
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(off <= len && len <= sizeof buf);
    q.t.pt_off = off;
    q.t.pt_len = len;
}

static void assert_window(void) {
    __CPROVER_assert(q.t.pt_off <= q.t.pt_len && q.t.pt_len <= q.t.cfg.buf_len,
                     "window inside the buffer");
    __CPROVER_assert(q.tx_len <= CH_PROOF_TX, "staged message inside the staging array");
    __CPROVER_assert(q.key_phase <= 1, "the key phase stays one bit");
    __CPROVER_assert(q.app_rx_installed < QUIC_KEY_SET_BIT(CH_QUIC_KEY_SETS),
                     "app_rx_installed names no slot past the three");
}

// Whether n bytes are all zero, as one answer, so each check below is
// one property rather than one per byte.
static int zero_bytes(const void *p, size_t n) {
    const uint8_t *b = p;
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= b[i];
    }
    return acc == 0;
}

#define WRITE_BITS                                                                                 \
    (CH_QUIC_LEVEL_BIT(CH_LEVEL_INITIAL, CH_KEY_WRITE) |                                           \
     CH_QUIC_LEVEL_BIT(CH_LEVEL_HANDSHAKE, CH_KEY_WRITE) |                                         \
     CH_QUIC_LEVEL_BIT(CH_LEVEL_APPLICATION, CH_KEY_WRITE))

// The write keys one level holds are zero: the stored connection ID at
// Initial, the send set and its header protection key at the other two.
static int write_keys_zero(uint8_t level) {
    if (level == CH_LEVEL_INITIAL) {
        return q.initial_dcid_len == 0 && zero_bytes(q.initial_dcid, sizeof q.initial_dcid);
    }
    if (level == CH_LEVEL_HANDSHAKE) {
        return zero_bytes(&q.handshake_tx, sizeof q.handshake_tx) &&
               zero_bytes(&q.handshake_hp_tx, sizeof q.handshake_hp_tx);
    }
    return zero_bytes(&q.app_tx, sizeof q.app_tx) && zero_bytes(&q.app_hp_tx, sizeof q.app_hp_tx);
}

// quic.h: every error but CH_EINVAL from ch_quic_crypto_in leaves the
// session dead, with nothing staged and nothing unread, and INV-17: with
// no read key, no traffic secret, and no write key but those of a level
// whose write bit is still set, which ch_quic_seal_close uses once.
static void assert_dead(void) {
    __CPROVER_assert(q.t.state == CH_ST_FAILED, "failure marks the session dead");
    __CPROVER_assert(q.tx_len == 0, "failure stages nothing");
    __CPROVER_assert(q.t.pt_off == 0 && q.t.pt_len == 0, "failure leaves nothing unread");
    __CPROVER_assert((q.levels_ready & (uint8_t)~WRITE_BITS) == 0, "failure opens no packet");
    for (size_t i = 0; i < SHA256_LEN; i++) {
        __CPROVER_assert(q.t.rd_secret[i] == 0 && q.t.wr_secret[i] == 0 && q.t.res_master[i] == 0,
                         "failure wipes the traffic secrets");
    }
    __CPROVER_assert(zero_bytes(&q.handshake_rx, sizeof q.handshake_rx) &&
                         zero_bytes(&q.handshake_hp_rx, sizeof q.handshake_hp_rx) &&
                         zero_bytes(q.app_rx, sizeof q.app_rx) &&
                         zero_bytes(&q.app_hp_rx, sizeof q.app_hp_rx),
                     "failure wipes every read key");
    __CPROVER_assert(q.app_rx_installed == 0, "failure leaves no 1-RTT receive set installed");
    for (uint8_t level = CH_LEVEL_INITIAL; level <= CH_LEVEL_APPLICATION; level++) {
        __CPROVER_assert((q.levels_ready & CH_QUIC_LEVEL_BIT(level, CH_KEY_WRITE)) != 0 ||
                             write_keys_zero(level),
                         "failure keeps no write key at a level without its write bit");
    }
}

static void drive_crypto_in(void) {
    uint8_t in[CH_PROOF_RXBUF];
    fill_nondet(in, sizeof in);
    uint8_t level = nondet_u8();
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof in);
    uint8_t was_level = q.rx_level;
    size_t was_tx = q.tx_len;
    uint8_t was_state = q.t.state;
    size_t was_off = q.t.pt_off;
    size_t was_len = q.t.pt_len;
    int live = was_state != CH_ST_CLOSED && was_state != CH_ST_FAILED;
    int rc = ch_quic_crypto_in(quic_public(&q), level, in, n);
    assert_window();
    if (rc == CH_EINVAL) {
        __CPROVER_assert(live, "CH_EINVAL means the session was live");
        __CPROVER_assert(q.rx_level == was_level && q.tx_len == was_tx && q.t.state == was_state &&
                             q.t.pt_off == was_off && q.t.pt_len == was_len,
                         "CH_EINVAL changes nothing");
        __CPROVER_assert(level > CH_LEVEL_APPLICATION || was_tx != 0 ||
                             (level > was_level && was_off == was_len),
                         "CH_EINVAL names one of the three refusals quic.h lists");
    }
    if (rc != CH_OK && rc != CH_EINVAL && live) {
        assert_dead();
        __CPROVER_assert(ch_quic_error_code(quic_public(&q)) != 0,
                         "a failed session reports a code");
    }
    if (live && was_tx == 0 && level <= CH_LEVEL_APPLICATION &&
        (level < was_level || (level > was_level && was_off != was_len))) {
        __CPROVER_assert(rc == CH_EPROTO, "a level out of order is a protocol error");
        __CPROVER_assert(ch_quic_error_code(quic_public(&q)) == QUIC_PROTOCOL_VIOLATION,
                         "RFC 9001 4.1.3: that error is PROTOCOL_VIOLATION");
    }
}

static void drive_crypto_out(void) {
    uint8_t out[CH_PROOF_TX];
    size_t out_len = nondet_size_t();
    uint8_t level = nondet_u8();
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof out);
    size_t was_tx = q.tx_len;
    uint8_t was_state = q.t.state;
    int rc = ch_quic_crypto_out(quic_public(&q), level, out, cap, &out_len);
    if (rc == CH_ECAP) {
        __CPROVER_assert(q.tx_len == was_tx && q.t.state == was_state,
                         "a short buffer consumes nothing");
        __CPROVER_assert(cap < was_tx, "CH_ECAP means the buffer was short");
    }
    if (rc == CH_OK) {
        __CPROVER_assert(out_len <= cap, "the message fits the caller's buffer");
        __CPROVER_assert(q.tx_len == 0 || level != q.tx_level,
                         "a drained level has to send nothing");
    }
    assert_window();
}

// The packet calls, over the state and the helpers above.
#include "quic_driver_packets.h"

// ch_quic_switch_version over any saved state and any version. It
// succeeds only when every condition quic.h lists holds, writes the
// version it was given and nothing else, and refuses a second switch.
static void drive_switch(void) {
    uint32_t version = nondet_u32();
    uint32_t was_version = q.t.quic_negotiated_version;
    uint8_t was_state = q.t.state;
    uint8_t was_step = q.step;
    uint8_t was_ready = q.levels_ready;
    size_t was_len = q.t.pt_len;
    int rc = ch_quic_switch_version(quic_public(&q), version);
    __CPROVER_assert(q.t.state == was_state && q.step == was_step && q.levels_ready == was_ready &&
                         q.t.pt_len == was_len,
                     "a switch changes no field but the negotiated version");
    if (rc != CH_OK) {
        __CPROVER_assert(rc == CH_EINVAL && q.t.quic_negotiated_version == was_version,
                         "a refused switch changes nothing");
        return;
    }
    __CPROVER_assert(q.endpoint == CH_QUIC_ENDPOINT_CLIENT && was_state == CH_ST_START &&
                         was_step == HSQ_STEP_AWAIT_SERVER_HELLO && was_len == 0,
                     "a live client that has taken no server CRYPTO byte switches");
    __CPROVER_assert(was_version == q.t.cfg.quic_original_version && version != was_version &&
                         quic_version_derived(version),
                     "once, to a different version this build derives");
    __CPROVER_assert(q.t.quic_negotiated_version == version, "the switch writes the version");
    __CPROVER_assert(ch_quic_switch_version(quic_public(&q), nondet_u32()) == CH_EINVAL,
                     "a second switch is refused");
}

// The ticket ch_quic_init can be handed, and the rules an accepted one
// meets.
#include "quic_driver_ticket.h"

// The configuration ch_quic_init judges. Three fields vary, one per
// rule quic.h adds to the trust mode's: the callback, the encoded
// transport parameters and the receive buffer floor.
static void build_cfg(void) {
    memset(&cfg, 0, sizeof cfg);
    fill_nondet(alpn_name, sizeof alpn_name);
    fill_nondet(params, sizeof params);
    fill_nondet(pin, sizeof pin);
    pin[sizeof pin - 1] |= 1; // an RSA modulus is odd
    alpn.name = alpn_name;
    alpn.name_len = sizeof alpn_name;
    cfg.buf = buf;
    cfg.buf_len = sizeof buf;
    cfg.alpn_protocols = &alpn;
    cfg.alpn_count = 1;
    cfg.transport_params = params;
    cfg.transport_params_len = sizeof params;
    cfg.on_level_ready = level_ready;
    cfg.server_pubkey = pin;
    cfg.server_pubkey_len = sizeof pin;
}

int main(void) {
    build_cfg();
    cfg.on_level_ready = (nondet_u8() & 1) ? NULL : level_ready;
    cfg.transport_params_len = (nondet_u8() & 1) ? 0 : sizeof params;
    // The receive buffer floor at its edge: one byte short of
    // CH_MIN_RXBUF, which ch_quic_init refuses, or CH_MIN_RXBUF.
    cfg.buf = init_buf;
    cfg.buf_len = (nondet_u8() & 1) ? CH_MIN_RXBUF - 1 : CH_MIN_RXBUF;
    cfg.quic_original_version = nondet_u32();
    havoc_ticket();
    cfg.ticket = (nondet_u8() & 1) ? &saved : NULL;
    cfg.ticket_age_ms = nondet_u64();
    int rc = ch_quic_init(quic_public(&q), &cfg);
    if (rc != CH_OK) {
        __CPROVER_assert(rc == CH_EINVAL, "ch_quic_init has one refusal code");
        __CPROVER_assert(q.t.state == CH_ST_FAILED, "a refused config leaves a dead session");
        __CPROVER_assert(q.tx_len == 0, "a refused config stages nothing");
    } else {
        __CPROVER_assert(cfg.buf_len >= CH_MIN_RXBUF,
                         "an accepted config's buffer holds the floor");
        __CPROVER_assert(quic_version_derived(cfg.quic_original_version),
                         "an accepted config names a version this build derives");
        __CPROVER_assert(q.t.quic_negotiated_version == cfg.quic_original_version,
                         "the negotiated version starts at the original one");
        __CPROVER_assert(q.t.state == CH_ST_START, "an accepted config starts the handshake");
        __CPROVER_assert(q.step == HSQ_STEP_AWAIT_SERVER_HELLO, "the first step waits on the SH");
        __CPROVER_assert(q.tx_level == CH_LEVEL_INITIAL && q.rx_level == CH_LEVEL_INITIAL,
                         "both levels start at Initial");
        if (cfg.ticket != NULL) {
            assert_ticket_accepted();
        }
#if defined(CH_CLIENT_PRESENTS) && !defined(CH_TRUST_WEBPKI)
        __CPROVER_assert(slots_answer == 1, "an accepted config passed the client slots' rule");
#endif
    }

    // The entries over arbitrary saved state, each operand havocked
    // freshly before the call.
    build_cfg();
    havoc_session();
    fill_nondet(dcid, sizeof dcid);
    size_t dcid_len = nondet_size_t();
    __CPROVER_assume(dcid_len <= sizeof dcid);
    uint8_t was_ready = q.levels_ready;
    uint8_t was_dcid_len = q.initial_dcid_len;
    int live = q.t.state != CH_ST_CLOSED && q.t.state != CH_ST_FAILED;
    rc = ch_quic_initial_keys(quic_public(&q), dcid, dcid_len);
    if (rc == CH_OK) {
        __CPROVER_assert(live && dcid_len <= CH_QUIC_DCID_MAX,
                         "the connection ID fits and the session was live");
        __CPROVER_assert(q.initial_dcid_len == dcid_len, "the stored length is the caller's");
        __CPROVER_assert((q.levels_ready & CH_QUIC_LEVEL_BIT(CH_LEVEL_INITIAL, CH_KEY_READ)) != 0 &&
                             (q.levels_ready & CH_QUIC_LEVEL_BIT(CH_LEVEL_INITIAL, CH_KEY_WRITE)) !=
                                 0,
                         "both Initial bits are set");
    } else {
        __CPROVER_assert(rc == CH_EINVAL, "ch_quic_initial_keys has one refusal code");
        __CPROVER_assert(q.levels_ready == was_ready && q.initial_dcid_len == was_dcid_len,
                         "a refusal writes neither field and clears no bit");
    }
    assert_window();

    havoc_session();
    havoc_keys();
    drive_crypto_in();

    havoc_session();
    drive_crypto_out();

    havoc_session();
    drive_packets();
    assert_window();

    havoc_session();
    havoc_write_keys();
    drive_close();
    assert_window();

    havoc_session();
    drive_switch();

    ch_quic_close(quic_public(&q));
    __CPROVER_assert(q.t.state == CH_ST_CLOSED, "close ends the session");
    __CPROVER_assert(q.levels_ready == 0, "close protects no packet");
    __CPROVER_assert(ch_quic_error_code(quic_public(&q)) == 0, "a closed session reports NO_ERROR");
    return 0;
}
