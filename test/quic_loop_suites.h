// The three cipher suites over QUIC, end to end: this tree's QUIC
// TRUST=webpki client against this tree's QUIC server in the ROLE=both
// TRANSPORT=quic-nonblocking TRUST=webpki object compiled with -DCH_SUITE_AES_GCM.
// bin/quic_loop_aes runs them in a host object and bin/quic_loop_aes_extern on
// AES=extern; test/quic_loop_test.c includes this file
// after quic_loop_webpki.h, and a build without the define compiles none
// of it.
//
// Each row names one suite in ch_srv_cfg.cipher_suites and runs a full
// handshake and then the ticket it issued resumed, both at that suite.
// Every Handshake and 1-RTT packet of the row runs the suite's AEAD and
// header protection (RFC 9001 §5.3, §5.4.3), the Initial packets
// AES-128-GCM under their public keys, and a 1-RTT key update keeps the
// suite (§6.1). TLS_AES_256_GCM_SHA384 runs its key schedule and the
// ticket's PSK on SHA-384 too. A last row runs the client's own order,
// ch_cfg.cipher_suites, through ch_quic_init's refusals and one
// handshake.
#ifndef CH_TEST_QUIC_LOOP_SUITES_H
#define CH_TEST_QUIC_LOOP_SUITES_H
#ifdef CH_SUITE_AES_GCM

#include "quic_packet.h"

// The server's order for one row, in static storage because the config
// keeps the pointer for the life of the session.
static uint16_t row_suite;

static void webpki_server_suite(ch_cfg *cfg, uint16_t suite) {
    webpki_server(cfg, ticket_key);
    row_suite = suite;
    cfg->srv.cipher_suites = &row_suite;
    cfg->srv.cipher_suite_count = 1;
}

// The 1-RTT keys agree after a key update: the server updates and seals,
// ch_quic_seal writes the Key Phase bit the server now names, and the
// client opens the packet with its next receive set, which
// ch_quic_key_update derived at the suite's hash for the suite's AEAD.
static void check_keys_agree_after_update(void) {
    CHECK(ch_quic_key_update(quic_public(&server)) == CH_OK);
    static const uint8_t hdr[3] = {0x41, 0x00, 0x06};
    static const uint8_t pt[24] = {'u', 'p', 'd', 'a', 't', 'e'};
    uint8_t pkt[64];
    size_t pkt_len = 0;
    CHECK(ch_quic_seal(quic_public(&server), CH_LEVEL_APPLICATION, CH_QUIC_VERSION_1, 6, 2, hdr,
                       sizeof hdr, pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_OK);
    uint8_t key_set = 0;
    uint64_t pn = 0;
    size_t pt_len = 0;
    CHECK(ch_quic_open(quic_public(&client), CH_LEVEL_APPLICATION, CH_QUIC_VERSION_1, pkt, pkt_len,
                       1, 5, 0, &key_set, &pn, &pt_len) == CH_OK);
    CHECK(key_set == CH_QUIC_KEY_NEXT && pn == 6 && pt_len == sizeof pt);
}

// After ch_quic_discard of the Application level a connected session has
// no 1-RTT set to advance, so ch_quic_key_update refuses and keeps the key
// phase. Under an AES-GCM suite the update derived from a wiped set of
// suite 0 and halted in HKDF before the refusal.
static void check_no_update_after_discard(void) {
    uint8_t phase = ch_quic_key_phase(quic_public(&server));
    CHECK(ch_quic_discard(quic_public(&server), CH_LEVEL_APPLICATION) == CH_OK);
    CHECK(ch_quic_key_update(quic_public(&server)) == CH_EINVAL);
    CHECK(ch_quic_key_phase(quic_public(&server)) == phase);
}

// One suite, full and resumed, with the 1-RTT keys checked each time and
// a key update after the full handshake.
static void check_quic_suite(uint16_t suite) {
    ch_cfg scfg;
    ch_cfg ccfg;
    webpki_server_suite(&scfg, suite);
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(client.t.suite == suite && server.t.suite == suite);
    CHECK(client.t.psk_selected == 0 && server.t.psk_selected == 0);
    CHECK(handshake_messages() == 4);
    check_keys_agree();
    take_ticket();
    CHECK(kept.psk_len == suite_hash_len(suite));
    check_keys_agree_after_update();
    check_no_update_after_discard();

    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    present_ticket(&ccfg);
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(client.t.suite == suite && server.t.suite == suite);
    CHECK(client.t.psk_selected == 1 && server.t.psk_selected == 1);
    CHECK(handshake_messages() == 2);
    check_keys_agree();
    take_ticket();
    CHECK(kept.psk_len == suite_hash_len(suite));

    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    check_application_discard(&ccfg, &scfg);
}

// The client's own order over QUIC, ch_cfg.cipher_suites, which
// ch_quic_init checks as ch_connect does (webpki_cfg.h): a code point the
// build does not hold, a repeat and a fourth entry are each CH_EINVAL,
// and three distinct suites are taken. A client that lists AES-128-GCM
// alone gets it from a server whose default order puts another suite
// first, and its 1-RTT keys agree (docs/decisions.md 80).
static void check_quic_client_order(void) {
    static const uint16_t unheld[] = {0x1304};
    static const uint16_t repeat[] = {SUITE_CHACHA20_POLY1305_SHA256,
                                      SUITE_CHACHA20_POLY1305_SHA256};
    static const uint16_t four[] = {SUITE_AES_256_GCM_SHA384, SUITE_AES_128_GCM_SHA256,
                                    SUITE_CHACHA20_POLY1305_SHA256, SUITE_AES_256_GCM_SHA384};
    static const uint16_t aes128[] = {SUITE_AES_128_GCM_SHA256};
    static ch_quic probe;
    ch_cfg ccfg;
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    ccfg.cipher_suites = unheld;
    ccfg.cipher_suite_count = 1;
    CHECK(ch_quic_init(&probe, &ccfg) == CH_EINVAL);
    ccfg.cipher_suites = repeat;
    ccfg.cipher_suite_count = 2;
    CHECK(ch_quic_init(&probe, &ccfg) == CH_EINVAL);
    ccfg.cipher_suites = four;
    ccfg.cipher_suite_count = 4;
    CHECK(ch_quic_init(&probe, &ccfg) == CH_EINVAL);
    ccfg.cipher_suite_count = 3;
    CHECK(ch_quic_init(&probe, &ccfg) == CH_OK);
    ch_quic_close(&probe);

    ch_cfg scfg;
    webpki_server(&scfg, ticket_key);
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    ccfg.cipher_suites = aes128;
    ccfg.cipher_suite_count = 1;
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(client.t.suite == SUITE_AES_128_GCM_SHA256 && server.t.suite == SUITE_AES_128_GCM_SHA256);
    check_keys_agree();
}

static void test_quic_suites(void) {
    check_quic_suite(SUITE_CHACHA20_POLY1305_SHA256);
    check_quic_suite(SUITE_AES_128_GCM_SHA256);
    check_quic_suite(SUITE_AES_256_GCM_SHA384);
    check_quic_client_order();
}

#endif // CH_SUITE_AES_GCM
#endif
