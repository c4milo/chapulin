// The packet number rule of the two seal calls, included by quic_driver_test.c after its
// helpers. RFC 9000 §12.3 makes each packet in a space increase the packet number by at least
// one, and a sender stops before 2^62 (rfc9000.txt:3819-3830). The nonce is the IV XOR the
// packet number, so ch_quic_seal and ch_quic_seal_close refuse a number below the next one of
// its space, and one at 2^62 or above (docs/decisions.md 316).

#ifndef QUIC_PN_TESTS_H
#define QUIC_PN_TESTS_H

#include <stdint.h>

#define PN_TEST_LIMIT (UINT64_C(1) << 62)

// One Initial packet under pn, into pkt. Before the call, pkt[0] is 0xa5 and pkt_len is 7, so a
// refused seal shows that it wrote nothing.
static int seal_initial_at(uint64_t pn, uint8_t *pkt, size_t cap, size_t *pkt_len) {
    static const uint8_t hdr[5] = {0xc0, 0, 0, 0, 1};
    static const uint8_t pt[8] = {0};
    pkt[0] = 0xa5;
    *pkt_len = 7;
    return ch_quic_seal(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, pn, 1, hdr,
                        sizeof hdr, pt, sizeof pt, pkt, cap, pkt_len);
}

// The Initial space: a number sealed once is refused after, and so is a smaller one; the next
// one seals. A refusal writes nothing and counts no packet against RFC 9001 §6.6. A second
// ch_quic_initial_keys, as after a Retry, keeps the space, because a client does not reset its
// packet numbers after a Retry.
static void test_packet_number_reused(void) {
    uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    uint8_t pkt[64];
    size_t pkt_len = 0;
    ch_cfg cfg;
    configure(&cfg);
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK);
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, sizeof dcid) == CH_OK);
    CHECK(seal_initial_at(5, pkt, sizeof pkt, &pkt_len) == CH_OK && q.initial_sealed == 1);
    CHECK(seal_initial_at(5, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(pkt_len == 7 && pkt[0] == 0xa5 && q.initial_sealed == 1);
    CHECK(seal_initial_at(4, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(seal_initial_at(0, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(pkt_len == 7 && pkt[0] == 0xa5 && q.initial_sealed == 1);
    // A short buffer seals nothing, so the number stays free.
    CHECK(seal_initial_at(6, pkt, 8, &pkt_len) == CH_ECAP);
    CHECK(seal_initial_at(6, pkt, sizeof pkt, &pkt_len) == CH_OK && q.initial_sealed == 2);
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, sizeof dcid) == CH_OK);
    CHECK(seal_initial_at(6, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    // A gap is legal: the rule is "at least one more", not "exactly one more".
    CHECK(seal_initial_at(100, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(seal_initial_at(99, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    ch_quic_close(quic_public(&q));
}

// The last packet number a space may seal is 2^62 - 1, and 2^62 is the first refused one, on a
// fresh space and after the last one alike.
static void test_packet_number_limit(void) {
    uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    uint8_t pkt[64];
    size_t pkt_len = 0;
    ch_cfg cfg;
    configure(&cfg);
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK);
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, sizeof dcid) == CH_OK);
    CHECK(seal_initial_at(PN_TEST_LIMIT, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(seal_initial_at(UINT64_MAX, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(pkt_len == 7 && pkt[0] == 0xa5 && q.initial_sealed == 0);
    CHECK(seal_initial_at(PN_TEST_LIMIT - 1, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(seal_initial_at(PN_TEST_LIMIT, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(seal_initial_at(PN_TEST_LIMIT - 1, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(q.initial_sealed == 1);
    ch_quic_close(quic_public(&q));
}

// Each space counts on its own: a high Initial number leaves the Handshake space at 0. And
// ch_quic_seal_close keeps the rule: after a failure it refuses a number the level already
// sealed and keeps the write keys, and a fresh number then seals the close.
static void test_packet_number_spaces(void) {
    uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    static const uint8_t hdr[5] = {0xc0, 0, 0, 0, 1};
    static const uint8_t pt[8] = {0};
    uint8_t out[CH_TX_STAGE];
    uint8_t sh[128];
    uint8_t frame[64];
    uint8_t pkt[CH_QUIC_CLOSE_MAX];
    size_t n = 0;
    size_t pkt_len = 0;
    ch_cfg cfg;
    configure(&cfg);
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, sizeof out, &n) == CH_OK);
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, sizeof dcid) == CH_OK);
    CHECK(seal_initial_at(40, pkt, sizeof pkt, &pkt_len) == CH_OK);
    size_t sh_len = build_server_hello(sh, sizeof sh, SUITE_CHACHA20_POLY1305_SHA256);
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len) == CH_OK);
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 0, 1, hdr,
                       sizeof hdr, pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 0, 1, hdr,
                       sizeof hdr, pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    // Bytes at a level this client has left fail the session (§4.1.3).
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len) == CH_EPROTO);
    size_t frame_len = close_frame(frame, 0x0a, 0);
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 0, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(!all_zero(&q.handshake_tx, sizeof q.handshake_tx));
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 1, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(all_zero(&q.handshake_tx, sizeof q.handshake_tx));
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 40, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 41, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_OK);
    ch_quic_close(quic_public(&q));
}

static void test_packet_numbers(void) {
    test_packet_number_reused();
    test_packet_number_limit();
    test_packet_number_spaces();
}

#endif
