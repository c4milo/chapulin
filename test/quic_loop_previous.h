// The 1-RTT previous receive set of RFC 9001 §6.5, in the TRUST=raw-ecdsa
// build of test/quic_loop_test.c (INV-81). A packet sealed under 32 zero
// key bytes and a zero IV, with the session's real header protection key,
// selects the previous set: its Key Phase bit differs from the session's
// and its packet number is below current_phase_lowest_pn. ch_quic_open
// must discard it before any key update and after
// ch_quic_drop_previous_keys, when the session holds no previous set and
// that slot holds zero bytes. A packet the peer sealed before a key update
// still opens under the previous set the update kept, and is a discard
// once that set is dropped. Included by that file before
// quic_loop_version.h, which runs these checks around its key updates.
#ifndef CH_TEST_QUIC_LOOP_PREVIOUS_H
#define CH_TEST_QUIC_LOOP_PREVIOUS_H

#include "cpu.h"
#include "quic_packet.h"

// The packet numbers the forged and the delayed packets carry, and the
// lowest packet number the receiver says it took under its current phase.
// Both packets are below it, so a Key Phase bit that differs selects the
// previous set (rfc9001.txt:1735-1743).
#define PREVIOUS_FORGED_PN 3
#define PREVIOUS_DELAYED_PN 6
#define PREVIOUS_LOWEST_PN 10
#define PREVIOUS_LARGEST_PN 9
#define PREVIOUS_BIT QUIC_KEY_SET_BIT(CH_QUIC_KEY_PREVIOUS)

static uint8_t delayed_packet[64];
static size_t delayed_packet_len;

// A 1-RTT packet under the all-zero key set, at the Key Phase bit to does
// not hold, written to pkt. The attacker this models does not know the
// header protection key; the test borrows to's so that the packet reaches
// the AEAD at all, which a real attacker does by guessing 13 bits.
static size_t forge_previous_packet(const ch_quic_priv *to, uint8_t *pkt, size_t cap) {
    quic_keys zero;
    memset(&zero, 0, sizeof zero);
#ifdef CH_SUITE_AES_GCM
    zero.suite = to->app_rx[CH_QUIC_KEY_CURRENT].suite;
#endif
    uint8_t hdr[3] = {0x41, 0x00, PREVIOUS_FORGED_PN};
    static const uint8_t pt[16] = {'f', 'o', 'r', 'g', 'e', 'd'};
    size_t pkt_len = 0;
    CHECK(quic_packet_seal(CH_CFG_CPU(to->t.cfg), &zero, &to->app_hp_rx, CH_LEVEL_APPLICATION,
                           (uint8_t)(to->key_phase ^ 1U), PREVIOUS_FORGED_PN, 2, hdr, sizeof hdr,
                           pt, sizeof pt, pkt, cap, &pkt_len) == CH_OK);
    return pkt_len;
}

// The forged packet is a discard through ch_quic_open, counted as an
// authentication failure, with its body wiped. The same bytes open under
// the same three sets when the previous set's bit is passed too, so the
// discard is the bit's work and not a mistake in the forgery.
static void check_forged_previous_discarded(ch_quic_priv *to, uint32_t version) {
    uint8_t pkt[64];
    uint8_t copy[64];
    size_t pkt_len = forge_previous_packet(to, pkt, sizeof pkt);
    memcpy(copy, pkt, pkt_len);
    uint8_t key_set = 0xff;
    uint64_t pn = 0;
    size_t pt_len = 0;
    uint8_t with_previous = to->app_rx_installed | PREVIOUS_BIT;
    CHECK(quic_packet_open_application(CH_CFG_CPU(to->t.cfg), to->app_rx, with_previous,
                                       &to->app_hp_rx, to->key_phase, copy, pkt_len, 1,
                                       PREVIOUS_LARGEST_PN, PREVIOUS_LOWEST_PN, &key_set, &pn,
                                       &pt_len) == CH_OK);
    CHECK(key_set == CH_QUIC_KEY_PREVIOUS && pn == PREVIOUS_FORGED_PN);

    CHECK((to->app_rx_installed & PREVIOUS_BIT) == 0);
    uint64_t failures_before = to->open_failures;
    key_set = 0xff;
    pn = 0;
    pt_len = 0;
    CHECK(ch_quic_open(quic_public(to), CH_LEVEL_APPLICATION, version, pkt, pkt_len, 1,
                       PREVIOUS_LARGEST_PN, PREVIOUS_LOWEST_PN, &key_set, &pn,
                       &pt_len) == CH_QUIC_DISCARD);
    CHECK(key_set == 0xff && pn == 0 && pt_len == 0);
    CHECK(to->open_failures == failures_before + 1);
    uint8_t body = 0;
    for (size_t i = 3; i < pkt_len - AEAD_TAG; i++) {
        body |= pkt[i];
    }
    CHECK(body == 0);
}

// Seals a packet from from at its current phase, before a key update, and
// keeps it for check_delayed_previous.
static void seal_delayed_packet(ch_quic_priv *from, uint32_t version) {
    uint8_t hdr[3] = {0x41, 0x00, PREVIOUS_DELAYED_PN};
    static const uint8_t pt[16] = {'d', 'e', 'l', 'a', 'y', 'e', 'd'};
    CHECK(ch_quic_seal(quic_public(from), CH_LEVEL_APPLICATION, version, PREVIOUS_DELAYED_PN, 2,
                       hdr, sizeof hdr, pt, sizeof pt, delayed_packet, sizeof delayed_packet,
                       &delayed_packet_len) == CH_OK);
}

// After to's key update the delayed packet opens under the previous set.
// After ch_quic_drop_previous_keys it is a discard, and so is a forged one.
static void check_delayed_previous(ch_quic_priv *to, uint32_t version) {
    uint8_t pkt[64];
    uint8_t key_set = 0xff;
    uint64_t pn = 0;
    size_t pt_len = 0;
    CHECK((to->app_rx_installed & PREVIOUS_BIT) != 0);
    memcpy(pkt, delayed_packet, delayed_packet_len);
    CHECK(ch_quic_open(quic_public(to), CH_LEVEL_APPLICATION, version, pkt, delayed_packet_len, 1,
                       PREVIOUS_LARGEST_PN, PREVIOUS_LOWEST_PN, &key_set, &pn, &pt_len) == CH_OK);
    CHECK(key_set == CH_QUIC_KEY_PREVIOUS && pn == PREVIOUS_DELAYED_PN && pt_len == 16);
    CHECK(memcmp(pkt + 3, "delayed", 7) == 0);

    ch_quic_drop_previous_keys(quic_public(to));
    memcpy(pkt, delayed_packet, delayed_packet_len);
    CHECK(ch_quic_open(quic_public(to), CH_LEVEL_APPLICATION, version, pkt, delayed_packet_len, 1,
                       PREVIOUS_LARGEST_PN, PREVIOUS_LOWEST_PN, &key_set, &pn,
                       &pt_len) == CH_QUIC_DISCARD);
    check_forged_previous_discarded(to, version);
}

#endif
