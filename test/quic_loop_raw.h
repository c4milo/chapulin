// The TRUST=raw-ecdsa half of test/quic_loop_test.c: a full handshake
// against a pinned P-256 key, the ticket at the 1-RTT level, and the
// resumed handshake with no Certificate. Included by that file, whose
// helpers it reads.
#ifndef CH_TEST_QUIC_LOOP_RAW_H
#define CH_TEST_QUIC_LOOP_RAW_H

// test/quic_loop_discard.h's rows under a pinned key.
static void test_raw_discard(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg);
    pinned_client_config(&ccfg, &server_alpn[0]);
    check_application_discard(&ccfg, &scfg);
}

static void test_raw_resumption(void) {
    ch_cfg scfg;
    ch_cfg ccfg;

    // The full handshake: the client pins the server's key, and the server
    // sends EncryptedExtensions, Certificate, CertificateVerify and
    // Finished, then one ticket at the 1-RTT level.
    server_config(&scfg);
    client_config(&ccfg, &server_alpn[0]);
    ccfg.server_pubkey = p256_sign_vectors[0].pub;
    ccfg.server_pubkey_len = sizeof p256_sign_vectors[0].pub;
    memset(&kept, 0, sizeof kept);
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(server.t.psk_selected == 0 && server.t.sigalg == SIGALG_ECDSA_P256_SHA256);
    CHECK(handshake_messages() == 4);
    // The client offers x25519 alone, so the server, which holds both
    // groups, selects x25519, and both ends report it.
    CHECK(server.t.group == CH_GROUP_X25519 && client.t.group == CH_GROUP_X25519);
    take_ticket();
    CHECK(kept.count == 1 && kept.lifetime_s == SRV_TICKET_LIFETIME);
    CHECK(kept.identity_len == SRV_TICKET_LEN);
    check_keys_agree();

    // The resumed handshake: the client presents the ticket and pins
    // nothing, the server sends EncryptedExtensions and Finished alone, and
    // a fresh ticket follows.
    client_config(&ccfg, &server_alpn[0]);
    present_ticket(&ccfg);
    check_ticket_age(&ccfg);
    test_clock_set(&scfg, test_server_seconds(), LOOP_NOW + 30);
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(server.t.psk_selected == 1 && server.t.sigalg == 0);
    CHECK(handshake_messages() == 2);
    CHECK(server.t.group == CH_GROUP_X25519 && client.t.group == CH_GROUP_X25519);
    check_keys_agree();
    take_ticket();
    CHECK(kept.count == 2 && kept.lifetime_s == SRV_TICKET_LIFETIME - 30);

    // The ticket was issued under hq-interop. A connection that selects h3
    // does not resume it: the server passes the ticket over, and a client
    // that offered no signature scheme gets missing_extension.
    client_config(&ccfg, &server_alpn[1]);
    present_ticket(&ccfg);
    CHECK(!run_quic(&ccfg, &scfg));
    CHECK(ch_quic_state(quic_public(&server)) == CH_ST_FAILED);
    CHECK(ch_quic_alert(quic_public(&server)) == ALERT_MISSING_EXTENSION);

    // No clock: the full handshake completes and no ticket follows.
    test_clock_set(&scfg, test_server_seconds(), 0);
    client_config(&ccfg, &server_alpn[0]);
    ccfg.server_pubkey = p256_sign_vectors[0].pub;
    ccfg.server_pubkey_len = sizeof p256_sign_vectors[0].pub;
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(from_server.len[CH_LEVEL_APPLICATION] == 0);

    // The server changed its ticket key, and the old key is now its
    // previous key. The kept ticket resumes, and the server seals the next
    // ticket under the new key alone (docs/decisions.md 220).
    static const uint8_t new_ticket_key[CH_SRV_TICKET_KEY_LEN] = {0x61};
    test_clock_set(&scfg, test_server_seconds(), LOOP_NOW + 30);
    scfg.srv.ticket_key = new_ticket_key;
    scfg.srv.ticket_key_previous = ticket_key;
    client_config(&ccfg, &server_alpn[0]);
    present_ticket(&ccfg);
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(server.t.psk_selected == 1 && handshake_messages() == 2);
    take_ticket();
    srv_ticket_contents c;
    CHECK(srv_ticket_open(TEST_WIDEMUL, new_ticket_key, kept.identity, kept.identity_len, &c) ==
          CH_OK);
    CHECK(srv_ticket_open(TEST_WIDEMUL, ticket_key, kept.identity, kept.identity_len, &c) ==
          CH_EAUTH);
}

#endif
