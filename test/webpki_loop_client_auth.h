// A tcp-nonblocking server that asks its client for a certificate
// (docs/decisions.md 257), against this tree's client, which presents
// none yet and answers a CertificateRequest with an empty Certificate
// (RFC 9846 §4.5.1). So each case here ends at a server that requires a
// certificate, or completes with no client certificate: the ticket rules
// of a server that asks. test/srv_client_auth_test.c holds the
// handshakes a certificate completes, over the blocking transport and a
// scripted client.
//
// Included by test/webpki_loop_test.c, whose sessions, configurations and
// run() it uses.
#ifndef CH_TEST_WEBPKI_LOOP_CLIENT_AUTH_H
#define CH_TEST_WEBPKI_LOOP_CLIENT_AUTH_H

static ch_trust_anchor loop_client_anchors[1];
static uint8_t loop_client_room[sizeof srv_buf];

// Makes scfg's server ask its clients for a certificate under mode, with
// the r2 chain's root as their one anchor and a room for their path.
static void ask_for_certificate(ch_cfg *scfg, uint8_t mode) {
    const webpki_corpus_anchor *root = &webpki_corpus_anchors_root_p384[0];
    loop_client_anchors[0] =
        (ch_trust_anchor){root->name, root->name_len, root->spki, root->spki_len};
    scfg->srv.client_auth = mode;
    scfg->srv.client_anchors = loop_client_anchors;
    scfg->srv.client_anchor_count = 1;
    scfg->peer_chain = loop_client_room;
    scfg->peer_chain_cap = sizeof loop_client_room;
}

// The server asked in a full handshake, the client answered with an
// empty Certificate and its Finished, and the server, which requires a
// certificate, ended the handshake with certificate_required (RFC 9846
// §4.5.1).
static void check_refused_empty_certificate(void) {
    CHECK(server.t.psk_selected == 0 && client.t.psk_selected == 0);
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_CONNECTED);
    CHECK(ch_tcp_state(tcp_public(&server)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&server))) == ALERT_CERTIFICATE_REQUIRED);
    ch_client_auth_info who;
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);
}

static void check_client_auth(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;
    const uint8_t *der = NULL;
    size_t der_len = 0;
    // A ticket from a server that asks for nothing.
    kept.count = 0;
    server_config(&scfg, ticket_key);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    CHECK(run(&ccfg, &scfg) && kept.count == 1);
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);

    // A server with the same ticket key that requires a certificate
    // selects no ticket: a resumed handshake carries no certificate. It
    // asks, in a full handshake.
    server_config(&scfg, ticket_key);
    ask_for_certificate(&scfg, CH_CLIENT_AUTH_REQUIRED);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 1);
    CHECK(!run(&ccfg, &scfg));
    check_refused_empty_certificate();

    // One that asks and does not require selects the ticket, and a resumed
    // handshake has no request: it completes, and reports no client.
    server_config(&scfg, ticket_key);
    ask_for_certificate(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 1);
    CHECK(run(&ccfg, &scfg));
    CHECK(server.t.psk_selected == 1 && client.t.psk_selected == 1);
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);
    CHECK(ch_peer_certificate(ch_tcp_tls(tcp_public(&server)), 0, &der, &der_len) == CH_EINVAL);

    // With no ticket offered it asks, as the server that requires does.
    // The client's empty Certificate completes the handshake: the server
    // reports no client and issues a ticket.
    kept.count = 0;
    server_config(&scfg, ticket_key);
    ask_for_certificate(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    CHECK(run(&ccfg, &scfg) && kept.count == 1);
    CHECK(server.t.psk_selected == 0 && client.t.psk_selected == 0);
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);

    // No clock, no question: the walk judges each certificate's dates.
    server_config(&scfg, ticket_key);
    ask_for_certificate(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    scfg.now_seconds = NULL;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &scfg) == CH_EINVAL);
}

#endif
