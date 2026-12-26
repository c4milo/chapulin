// A tcp-nonblocking server that asks its client for a certificate
// (docs/decisions.md 257), against this tree's client. A client with no
// slot answers with an empty Certificate (RFC 9846 §4.5.1): the ticket
// rules of a server that asks. A client with the r2 chain in its ECDSA
// slot presents it, and writes the records before its last one through
// client_sink (test/webpki_loop_client_sink.h).
//
// Included by test/webpki_loop_test.c, whose sessions, configurations and
// run() it uses.
#ifndef CH_TEST_WEBPKI_LOOP_CLIENT_AUTH_H
#define CH_TEST_WEBPKI_LOOP_CLIENT_AUTH_H

static ch_trust_anchor loop_client_anchors[1];
static uint8_t loop_client_buffer[sizeof srv_buf];

// Makes scfg's server ask its clients for a certificate under mode, with
// the r2 chain's root as their one anchor and a buffer for their path.
static void ask_for_certificate(ch_cfg *scfg, uint8_t mode) {
    const webpki_corpus_anchor *root = &webpki_corpus_anchors_root_p384[0];
    loop_client_anchors[0] =
        (ch_trust_anchor){root->name, root->name_len, root->spki, root->spki_len, NULL, 0, 0};
    scfg->srv.client_auth = mode;
    scfg->srv.client_anchors = loop_client_anchors;
    scfg->srv.client_anchor_count = 1;
    scfg->peer_chain = loop_client_buffer;
    scfg->peer_chain_cap = sizeof loop_client_buffer;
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

static void check_client_auth_tickets(void) {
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

// ask_for_certificate with the server's clock at the instant the client
// walks the r2 chain at, so the server's walk of that chain judges the
// same dates. No row here carries a ticket across that clock.
static void ask_at_r2_instant(ch_cfg *scfg, uint8_t mode) {
    ask_for_certificate(scfg, mode);
    test_clock_set(scfg, test_server_seconds(), r2_row()->now_seconds);
}

// A client that verifies the r2 chain as client_config's does, with that
// chain and its leaf key in its ECDSA slot and client_sink as its sink.
static void presenting_config(ch_cfg *ccfg) {
    client_config(ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    CHECK(r2_identity(&ccfg->client_ecdsa_p256));
    ccfg->on_record_out = client_sink;
}

// The server that requires a certificate verified the client's chain and
// signature: it reports the anchor, the leaf's key and the leaf.
static void check_client_reported(void) {
    ch_client_auth_info who;
    const uint8_t *der = NULL;
    size_t der_len = 0;
    const ch_tls *s = ch_tcp_tls(tcp_public(&server));
    CHECK(ch_client_auth(s, &who) == CH_OK && who.anchor_index == 0);
    CHECK(r2_pin(0) && memcmp(who.spki_sha256, loop_pin[0], SHA256_LEN) == 0);
    CHECK(ch_peer_certificate(s, 0, &der, &der_len) == CH_OK && der_len == r2_chain[0].len &&
          memcmp(der, r2_chain[0].der, der_len) == 0);
}

static void check_client_presents(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;
    // The r2 chain is longer than one record, so the client pushes at
    // least one record before the one it stages.
    memset(&to_server, 0, sizeof to_server);
    server_config(&scfg, ticket_key);
    ask_at_r2_instant(&scfg, CH_CLIENT_AUTH_REQUIRED);
    presenting_config(&ccfg);
    CHECK(run(&ccfg, &scfg) && to_server.records >= 1);
    check_client_reported();

    // A server that asks for nothing gets nothing, and the sink no record.
    memset(&to_server, 0, sizeof to_server);
    server_config(&scfg, ticket_key);
    presenting_config(&ccfg);
    CHECK(run(&ccfg, &scfg) && to_server.records == 0);
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);

    // A sink that refuses fails the handshake with internal_error.
    memset(&to_server, 0, sizeof to_server);
    to_server.refuse = 1;
    server_config(&scfg, ticket_key);
    ask_at_r2_instant(&scfg, CH_CLIENT_AUTH_REQUIRED);
    presenting_config(&ccfg);
    CHECK(!run(&ccfg, &scfg));
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&client))) == ALERT_INTERNAL_ERROR);
    to_server.refuse = 0;
}

// The sink rule (srv_cfg_types.h): a provisioned slot needs the sink, the
// sink needs a provisioned slot, and a server takes neither.
static void check_client_sink_rule(void) {
    ch_cfg cfg;
    presenting_config(&cfg);
    cfg.on_record_out = NULL;
    CHECK(ch_tcp_init(tcp_public(&client), &cfg) == CH_EINVAL);
    client_config(&cfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    cfg.on_record_out = client_sink;
    CHECK(ch_tcp_init(tcp_public(&client), &cfg) == CH_EINVAL);
    server_config(&cfg, ticket_key);
    cfg.on_record_out = client_sink;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &cfg) == CH_EINVAL);
    server_config(&cfg, ticket_key);
    CHECK(r2_identity(&cfg.client_ecdsa_p256));
    CHECK(ch_srv_tcp_init(tcp_public(&server), &cfg) == CH_EINVAL);
}

// The device arm of the same question, against the same client.
#include "webpki_loop_client_device.h"

static void check_client_auth(void) {
    check_client_auth_tickets();
    check_client_presents();
    check_client_sink_rule();
    check_client_device();
}

#endif
