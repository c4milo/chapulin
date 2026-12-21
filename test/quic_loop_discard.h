// A discard of the Application level at each point of a server's session, in
// each build of test/quic_loop_test.c (INV-81). ch_quic_discard wipes every
// 1-RTT key set to zero bytes, and the AEAD and header protection take zero
// bytes as keys. So anyone who knows the server's connection ID can seal a
// 1-RTT packet under them, and the server must never open one.
//
//   - A discard between the server's flight and the client's Finished. The
//     Finished completes the handshake, and derives no key. Both
//     Application bits stay clear, and cfg.on_level_ready reports no read
//     direction.
//   - The same session with its read bit set by hand, so that the slot bits
//     of app_rx_installed alone decide. A packet that selects any of the
//     three wiped sets is a discard. The packet that selects a set opens
//     under each value of the three bits that holds that set's bit, and
//     under no other value, so the discard is the bits' work.
//   - A discard after the handshake.
//   - A discard before the flight, which wipes nothing. The flight then
//     derives the keys, and both ends hold the same ones.
//
// Included by that file, whose helpers it reads.
#ifndef CH_TEST_QUIC_LOOP_DISCARD_H
#define CH_TEST_QUIC_LOOP_DISCARD_H

#include "cpu.h"
#include "quic_packet.h"

#define DISCARD_READ_BIT CH_QUIC_LEVEL_BIT(CH_LEVEL_APPLICATION, CH_KEY_READ)
#define DISCARD_WRITE_BIT CH_QUIC_LEVEL_BIT(CH_LEVEL_APPLICATION, CH_KEY_WRITE)

// The largest packet number the server took and the lowest one of its
// current phase, as the caller states them to ch_quic_open. A packet whose
// Key Phase bit differs selects the previous set below the second number
// and the next set from it on (rfc9001.txt:1735-1743).
#define DISCARD_LARGEST_PN 9
#define DISCARD_LOWEST_PN 10

// A 1-RTT packet under a zero key, a zero IV and a zero header protection
// key, which selects one receive set of to. Its body holds 16 bytes. The
// sets have suite 0 after a wipe, which is ChaCha20-Poly1305 to the packet
// calls.
typedef struct {
    uint8_t bytes[64];
    size_t len;
} zero_packet;

static void seal_under_zero_keys(const ch_quic_priv *to, uint8_t key_set, zero_packet *p) {
    static const uint8_t pt[16] = {'f', 'o', 'r', 'g', 'e', 'd'};
    quic_keys zero;
    quic_hp_key zero_hp;
    memset(&zero, 0, sizeof zero);
    memset(&zero_hp, 0, sizeof zero_hp);
    uint8_t pn = key_set == CH_QUIC_KEY_PREVIOUS ? DISCARD_LOWEST_PN - 1 : DISCARD_LOWEST_PN;
    uint8_t phase = key_set == CH_QUIC_KEY_CURRENT ? to->key_phase : (uint8_t)(to->key_phase ^ 1U);
    uint8_t hdr[3] = {0x41, 0x00, pn};
    CHECK(quic_packet_seal(CH_CFG_CPU(to->t.cfg), &zero, &zero_hp, CH_LEVEL_APPLICATION, phase, pn,
                           2, hdr, sizeof hdr, pt, sizeof pt, p->bytes, sizeof p->bytes,
                           &p->len) == CH_OK);
}

// What ch_quic_open answers for p, with no output written unless it opens.
static int open_zero_packet(ch_quic_priv *to, const zero_packet *p) {
    zero_packet copy = *p;
    uint8_t key_set = 0xff;
    uint64_t pn = 0;
    size_t pt_len = 0;
    int rc = ch_quic_open(quic_public(to), CH_LEVEL_APPLICATION,
                          ch_quic_negotiated_version(quic_public(to)), copy.bytes, copy.len, 1,
                          DISCARD_LARGEST_PN, DISCARD_LOWEST_PN, &key_set, &pn, &pt_len);
    CHECK(rc == CH_OK || (key_set == 0xff && pn == 0 && pt_len == 0));
    return rc;
}

// A server that discarded the Application level refuses each 1-RTT call
// and keeps its state.
static void check_application_refused(ch_quic_priv *q) {
    static const uint8_t hdr[3] = {0x41, 0x00, 0x20};
    static const uint8_t pt[16] = {'r', 'e', 'p', 'l', 'y'};
    uint8_t pkt[64];
    size_t pkt_len = 0;
    uint8_t phase = q->key_phase;
    CHECK(ch_quic_state(quic_public(q)) == CH_ST_CONNECTED);
    CHECK((ch_quic_levels_ready(quic_public(q)) & (DISCARD_READ_BIT | DISCARD_WRITE_BIT)) == 0);
    CHECK(ch_quic_key_update(quic_public(q)) == CH_EINVAL && q->key_phase == phase);
    CHECK(ch_quic_seal(quic_public(q), CH_LEVEL_APPLICATION,
                       ch_quic_negotiated_version(quic_public(q)), 0x20, 2, hdr, sizeof hdr, pt,
                       sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    uint64_t failures_before = q->open_failures;
    for (uint8_t set = 0; set < CH_QUIC_KEY_SETS; set++) {
        zero_packet p;
        seal_under_zero_keys(q, set, &p);
        CHECK(open_zero_packet(q, &p) == CH_EINVAL);
    }
    CHECK(q->open_failures == failures_before);
}

// The packet call under every value of the three slot bits: p, which selects
// set, opens where set's bit is there and is a discard where it is not.
static void check_bits_decide(const ch_quic_priv *q, uint8_t set, const zero_packet *p) {
    for (uint8_t installed = 0; installed < QUIC_KEY_SET_BIT(CH_QUIC_KEY_SETS); installed++) {
        zero_packet copy = *p;
        uint8_t key_set = 0xff;
        uint64_t pn = 0;
        size_t pt_len = 0;
        int held = (installed & QUIC_KEY_SET_BIT(set)) != 0;
        int rc = quic_packet_open_application(
            CH_CFG_CPU(q->t.cfg), q->app_rx, installed, &q->app_hp_rx, q->key_phase, copy.bytes,
            copy.len, 1, DISCARD_LARGEST_PN, DISCARD_LOWEST_PN, &key_set, &pn, &pt_len);
        CHECK(rc == (held ? CH_OK : CH_QUIC_DISCARD));
        CHECK(key_set == (held ? set : 0xff) && pt_len == (held ? 16U : 0U));
        CHECK(!held || memcmp(copy.bytes + 3, "forged", 6) == 0);
    }
}

// The three packets again, past the read bit that check_application_refused
// found clear. Each one is an authentication failure to ch_quic_open.
static void check_wiped_sets_never_open(ch_quic_priv *q) {
    CHECK(q->app_rx_installed == 0);
    q->levels_ready |= DISCARD_READ_BIT;
    for (uint8_t set = 0; set < CH_QUIC_KEY_SETS; set++) {
        zero_packet p;
        seal_under_zero_keys(q, set, &p);
        uint64_t failures_before = q->open_failures;
        CHECK(open_zero_packet(q, &p) == CH_QUIC_DISCARD);
        CHECK(q->open_failures == failures_before + 1);
        check_bits_decide(q, set, &p);
    }
    q->levels_ready &= (uint8_t)~DISCARD_READ_BIT;
}

// How many times the server reported each direction of the Application
// level.
static unsigned application_reads;
static unsigned application_writes;

static void count_application_ready(void *io, uint8_t level, uint8_t direction) {
    (void)io;
    if (level == CH_LEVEL_APPLICATION) {
        application_reads += direction == CH_KEY_READ;
        application_writes += direction == CH_KEY_WRITE;
    }
}

static void check_discard_before_finished(const ch_cfg *ccfg, const ch_cfg *scfg) {
    application_reads = 0;
    application_writes = 0;
    CHECK(init_both(ccfg, scfg) && run_flights(1));
    CHECK((ch_quic_levels_ready(quic_public(&server)) & DISCARD_WRITE_BIT) != 0);
    CHECK(ch_quic_discard(quic_public(&server), CH_LEVEL_APPLICATION) == CH_OK);
    CHECK(deliver_client_last());
    CHECK(application_writes == 1 && application_reads == 0);
    check_application_refused(&server);
    check_wiped_sets_never_open(&server);
}

static void check_discard_after_handshake(const ch_cfg *ccfg, const ch_cfg *scfg) {
    application_reads = 0;
    CHECK(run_quic(ccfg, scfg));
    CHECK(application_reads == 1);
    CHECK(ch_quic_discard(quic_public(&server), CH_LEVEL_APPLICATION) == CH_OK);
    check_application_refused(&server);
    check_wiped_sets_never_open(&server);
}

static void check_discard_before_flight(const ch_cfg *ccfg, const ch_cfg *scfg) {
    static const uint8_t hdr[3] = {0x41, 0x00, DISCARD_LOWEST_PN};
    static const uint8_t pt[16] = {'g', 'e', 'n', 'u', 'i', 'n', 'e'};
    CHECK(init_both(ccfg, scfg));
    CHECK(ch_quic_discard(quic_public(&server), CH_LEVEL_APPLICATION) == CH_OK);
    CHECK(run_flights(1) && deliver_client_last());
    CHECK((ch_quic_levels_ready(quic_public(&server)) & DISCARD_READ_BIT) != 0);
    check_keys_agree();
    zero_packet p;
    CHECK(ch_quic_seal(quic_public(&client), CH_LEVEL_APPLICATION, CH_QUIC_VERSION_1,
                       DISCARD_LOWEST_PN, 2, hdr, sizeof hdr, pt, sizeof pt, p.bytes,
                       sizeof p.bytes, &p.len) == CH_OK);
    CHECK(open_zero_packet(&server, &p) == CH_OK);
    // The same session under its real keys discards a packet sealed under
    // zero bytes.
    for (uint8_t set = 0; set < CH_QUIC_KEY_SETS; set++) {
        seal_under_zero_keys(&server, set, &p);
        CHECK(open_zero_packet(&server, &p) == CH_QUIC_DISCARD);
    }
}

// Every row above, over one client and server configuration.
static void check_application_discard(const ch_cfg *ccfg, ch_cfg *scfg) {
    scfg->on_level_ready = count_application_ready;
    check_discard_before_finished(ccfg, scfg);
    check_discard_after_handshake(ccfg, scfg);
    check_discard_before_flight(ccfg, scfg);
}

#endif
