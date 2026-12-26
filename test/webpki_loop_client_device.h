// A tcp-nonblocking server that asks its client for a certificate on the
// device arm (srv_client_auth_device.h, docs/decisions.md 257), in a
// TRUST=webpki object, against this tree's client. The client holds a
// P-256 certificate of test/x509_client_vectors.h in its ECDSA slot: the
// leaf that the vectors' intermediate signed, then the intermediate.
//
// A TRUST=webpki object holds both arms, so these cases also hold the
// rule that a server names one, the buffer for the client's path, and the
// clock, which the device arm does not read.
//
// Included by test/webpki_loop_client_auth.h, whose buffer and sink it uses.
#ifndef CH_TEST_WEBPKI_LOOP_CLIENT_DEVICE_H
#define CH_TEST_WEBPKI_LOOP_CLIENT_DEVICE_H

#include "x509_client_vectors.h"

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf loop_device_client_leaf;

static ch_cert device_client_chain[2];
// Two pins: one that names no key, then the P-256 leaves' key.
static uint8_t device_pins[2 * CH_SPKI_PIN_LEN];

// The client of client_config with the vectors' chain and its leaf key in
// its ECDSA slot, and client_sink as its sink.
static void device_client(ch_cfg *ccfg) {
    client_config(ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    device_client_chain[0] = (ch_cert){clientv_leaf_via_int_p256, sizeof clientv_leaf_via_int_p256};
    device_client_chain[1] = (ch_cert){clientv_int_p256, sizeof clientv_int_p256};
    ccfg->client_ecdsa_p256.chain = device_client_chain;
    ccfg->client_ecdsa_p256.chain_count = 2;
    ccfg->client_ecdsa_p256.priv = clientv_leaf_p256_priv;
    ccfg->client_ecdsa_p256.priv_len = sizeof clientv_leaf_p256_priv;
    ccfg->client_ecdsa_p256.pub = clientv_leaf_p256_key;
    ccfg->client_ecdsa_p256.pub_len = sizeof clientv_leaf_p256_key;
    ccfg->on_record_out = client_sink;
}

// The server of server_config, which asks under mode with a buffer for the
// client's path and no field of either arm.
static void device_server(ch_cfg *scfg, uint8_t mode) {
    server_config(scfg, ticket_key);
    scfg->srv.client_auth = mode;
    scfg->peer_chain = loop_client_buffer;
    scfg->peer_chain_cap = sizeof loop_client_buffer;
}

static void name_ca_key(ch_cfg *scfg, uint8_t algorithm) {
    int p256 = algorithm == CH_CLIENT_CA_ECDSA_P256;
    scfg->srv.client_ca_key = p256 ? clientv_ca_p256 : clientv_ca_rsa;
    scfg->srv.client_ca_key_len = p256 ? sizeof clientv_ca_p256 : sizeof clientv_ca_rsa;
    scfg->srv.client_ca_algorithm = algorithm;
    scfg->srv.client_leaf = &loop_device_client_leaf;
}

static void name_pins(ch_cfg *scfg) {
    memset(device_pins, 0x77, CH_SPKI_PIN_LEN);
    memcpy(device_pins + CH_SPKI_PIN_LEN, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN);
    scfg->srv.client_pins = device_pins;
    scfg->srv.client_pin_count = 2;
    scfg->srv.client_leaf = &loop_device_client_leaf;
}

// What the server reports of the client it connected: what matched, the
// pin's index, the hash of the leaf's key, the scheme, and the path of
// path_entries certificates. It issued no ticket.
static void check_device_reported(uint8_t matched, size_t pin_index, size_t path_entries,
                                  size_t tickets_before) {
    ch_client_auth_info who;
    const uint8_t *der = NULL;
    size_t der_len = 0;
    const ch_tls *s = ch_tcp_tls(tcp_public(&server));
    memset(&who, 0xa5, sizeof who);
    CHECK(ch_client_auth(s, &who) == CH_OK);
    CHECK(who.matched == matched && who.pin_index == pin_index && who.anchor_index == 0);
    CHECK(memcmp(who.spki_sha256, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN) == 0);
    CHECK(ch_peer_scheme(s) == CH_SCHEME_ECDSA_SECP256R1_SHA256);
    CHECK(ch_peer_certificate(s, 0, &der, &der_len) == CH_OK);
    CHECK(der_len == sizeof clientv_leaf_via_int_p256 &&
          memcmp(der, clientv_leaf_via_int_p256, der_len) == 0);
    if (path_entries == 2) {
        CHECK(ch_peer_certificate(s, 1, &der, &der_len) == CH_OK);
        CHECK(der_len == sizeof clientv_int_p256 && memcmp(der, clientv_int_p256, der_len) == 0);
    }
    CHECK(ch_peer_certificate(s, path_entries, &der, &der_len) == CH_EINVAL);
    CHECK(kept.count == tickets_before);
}

// The client presents its chain, and the server takes it under a CA key,
// under a pin, and under either.
static void check_device_presents(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    size_t tickets = kept.count;
    // The chain reaches the CA key through its intermediate: the path is
    // both certificates.
    device_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    name_ca_key(&scfg, CH_CLIENT_CA_ECDSA_P256);
    device_client(&ccfg);
    CHECK(run(&ccfg, &scfg));
    check_device_reported(CH_CLIENT_MATCHED_CA_KEY, 0, 2, tickets);
    // A pin vouches for the leaf alone: the path is the leaf.
    device_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    name_pins(&scfg);
    device_client(&ccfg);
    CHECK(run(&ccfg, &scfg));
    check_device_reported(CH_CLIENT_MATCHED_PIN, 1, 1, tickets);
    // An RSA CA key beside the pin: the request lists both schemes, the
    // client presents, and the pin takes it.
    device_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    name_ca_key(&scfg, CH_CLIENT_CA_RSA_PSS);
    name_pins(&scfg);
    device_client(&ccfg);
    CHECK(run(&ccfg, &scfg));
    check_device_reported(CH_CLIENT_MATCHED_PIN, 1, 1, tickets);
    // No buffer: the server reports the client and hands over no path.
    const uint8_t *der = NULL;
    size_t der_len = 0;
    device_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    name_ca_key(&scfg, CH_CLIENT_CA_ECDSA_P256);
    scfg.peer_chain = NULL;
    scfg.peer_chain_cap = 0;
    device_client(&ccfg);
    CHECK(run(&ccfg, &scfg));
    ch_client_auth_info who;
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_OK);
    CHECK(ch_peer_certificate(ch_tcp_tls(tcp_public(&server)), 0, &der, &der_len) == CH_EINVAL);
}

// An RSA CA key alone lists rsa_pss_rsae_sha256 alone, so a client with
// an ECDSA slot presents nothing, and a P-256 chain under another CA's
// key reaches no key the server names.
static void check_device_refuses(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;
    memset(&to_server, 0, sizeof to_server);
    device_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    name_ca_key(&scfg, CH_CLIENT_CA_RSA_PSS);
    device_client(&ccfg);
    CHECK(!run(&ccfg, &scfg) && to_server.records == 0);
    CHECK(ch_tcp_state(tcp_public(&server)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&server))) == ALERT_CERTIFICATE_REQUIRED);
    device_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    name_ca_key(&scfg, CH_CLIENT_CA_RSA_PSS);
    device_client(&ccfg);
    CHECK(run(&ccfg, &scfg));
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);

    // The leaf's own key in the CA key's place.
    memset(&to_server, 0, sizeof to_server);
    device_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    name_ca_key(&scfg, CH_CLIENT_CA_ECDSA_P256);
    scfg.srv.client_ca_key = clientv_leaf_p256_key;
    scfg.srv.client_leaf = &loop_device_client_leaf;
    device_client(&ccfg);
    CHECK(!run(&ccfg, &scfg));
    CHECK(ch_tcp_state(tcp_public(&server)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&server))) == ALERT_UNKNOWN_CA);
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_EINVAL);
    memset(&to_server, 0, sizeof to_server);
}

// The rules of a TRUST=webpki object's server (srv_cfg.h): one arm, a
// buffer that holds any Certificate message, and no clock for this arm.
static void check_device_rules(void) {
    ch_cfg scfg;
    ch_cfg changed;
    device_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    name_ca_key(&scfg, CH_CLIENT_CA_ECDSA_P256);
    CHECK(ch_srv_tcp_init(tcp_public(&server), &scfg) == CH_OK);
    // Anchors beside a CA key, beside pins, and CRLs with no anchor.
    changed = scfg;
    ask_for_certificate(&changed, CH_CLIENT_AUTH_OPTIONAL);
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_EINVAL);
    device_server(&changed, CH_CLIENT_AUTH_OPTIONAL);
    name_pins(&changed);
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_OK);
    ask_for_certificate(&changed, CH_CLIENT_AUTH_OPTIONAL);
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_EINVAL);
    changed = scfg;
    changed.srv.client_crl_scope = CH_CRL_SCOPE_LEAF;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_EINVAL);
    // A buffer one byte short of the buffer.
    changed = scfg;
    changed.peer_chain_cap = changed.buf_len - 1;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_EINVAL);
    // The device arm reads no clock, so a server with none may ask.
    changed = scfg;
    changed.srv.ticket_key = NULL;
    changed.now_seconds = NULL;
    changed.clock_io = NULL;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_OK);
    test_clock_set(&changed, test_server_seconds(), 0);
    CHECK(ch_srv_tcp_init(tcp_public(&server), &changed) == CH_OK);
}

static void check_client_device(void) {
    check_device_presents();
    check_device_refuses();
    check_device_rules();
}

#endif
