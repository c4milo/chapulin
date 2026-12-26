// A TRUST=raw-ecdsa QUIC client that presents a certificate of its own
// (cfg.h's client_ecdsa_p256, docs/decisions.md 257), against this
// tree's server on the device arm (srv_client_auth_device.h). The client
// pins the server's key as test/quic_loop_raw.h's client does. Its ECDSA
// slot holds the P-256 leaf of test/x509_client_vectors.h that the
// clients' CA signed, and its key.
//
// Included by test/quic_loop_test.c, after test/quic_loop_presenting.h,
// whose sink and run it uses.
#ifndef CH_TEST_QUIC_LOOP_CLIENT_RAW_H
#define CH_TEST_QUIC_LOOP_CLIENT_RAW_H

#include "session_report.h"
#include "x509_client_vectors.h"

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf raw_client_leaf;

static const ch_cert raw_client_chain[1] = {
    {clientv_leaf_p256, sizeof clientv_leaf_p256}
};

// The pinning client with the leaf in its ECDSA slot and
// client_crypto_sink as its sink.
static void raw_presenting_client(ch_cfg *ccfg) {
    client_config(ccfg, &server_alpn[0]);
    ccfg->server_pubkey = p256_sign_vectors[0].pub;
    ccfg->server_pubkey_len = sizeof p256_sign_vectors[0].pub;
    ccfg->client_ecdsa_p256.chain = raw_client_chain;
    ccfg->client_ecdsa_p256.chain_count = 1;
    ccfg->client_ecdsa_p256.priv = clientv_leaf_p256_priv;
    ccfg->client_ecdsa_p256.priv_len = sizeof clientv_leaf_p256_priv;
    ccfg->client_ecdsa_p256.pub = clientv_leaf_p256_key;
    ccfg->client_ecdsa_p256.pub_len = sizeof clientv_leaf_p256_key;
    ccfg->on_crypto_out = client_crypto_sink;
}

// The server's buffer under a CA key holds the longest Certificate that
// key admits, two entries at the cap of its algorithm
// (srv_client_auth_device.c), past server_buf's floor.
static uint8_t raw_auth_server_buf[4096];

// The server of server_config, which asks under mode.
static void raw_asking_server(ch_cfg *scfg, uint8_t mode) {
    server_config(scfg);
    scfg->buf = raw_auth_server_buf;
    scfg->buf_len = sizeof raw_auth_server_buf;
    scfg->srv.client_auth = mode;
}

// The server verified the leaf and its signature, reports what they
// matched, and issued no ticket.
static void check_raw_client_matched(uint8_t matched) {
    ch_client_auth_info who;
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_OK);
    CHECK(who.matched == matched && who.pin_index == 0 && who.anchor_index == 0);
    CHECK(memcmp(who.spki_sha256, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN) == 0);
    CHECK(from_server.len[CH_LEVEL_APPLICATION] == 0);
}

// The server failed the handshake with alert, as a QUIC error.
static void check_raw_server_refused(uint8_t alert) {
    CHECK(ch_quic_state(quic_public(&server)) == CH_ST_FAILED);
    CHECK(ch_quic_error_code(quic_public(&server)) == 0x0100U + alert);
}

// The client presents its leaf under a pin and under the CA key. It
// answers a request that lists no scheme its slot signs with an empty
// Certificate, and pushes nothing to a server that asks for nothing.
static void test_quic_raw_client_presents(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    raw_asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_pins = clientv_leaf_p256_pin;
    scfg.srv.client_pin_count = 1;
    scfg.srv.client_leaf = &raw_client_leaf;
    raw_presenting_client(&ccfg);
    CHECK(run_presenting(&ccfg, &scfg));
    CHECK(client_pushed.len > 0 && client_pushed.bytes[0] == HS_CERTIFICATE);
    check_raw_client_matched(CH_CLIENT_MATCHED_PIN);

    raw_asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_ca_key = clientv_ca_p256;
    scfg.srv.client_ca_key_len = sizeof clientv_ca_p256;
    scfg.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    scfg.srv.client_leaf = &raw_client_leaf;
    raw_presenting_client(&ccfg);
    CHECK(run_presenting(&ccfg, &scfg));
    check_raw_client_matched(CH_CLIENT_MATCHED_CA_KEY);

    // An RSA-PSS CA key: the request lists that scheme alone, which the
    // ECDSA slot cannot sign. The client sends an empty Certificate (RFC
    // 9846 §4.4.2) and connects, and the server that requires one ends the
    // connection (§4.5.1).
    raw_asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_ca_key = clientv_ca_rsa;
    scfg.srv.client_ca_key_len = sizeof clientv_ca_rsa;
    scfg.srv.client_ca_algorithm = CH_CLIENT_CA_RSA_PSS;
    scfg.srv.client_leaf = &raw_client_leaf;
    raw_presenting_client(&ccfg);
    client_pushed.len = 0;
    CHECK(!run_quic(&ccfg, &scfg));
    CHECK(client_pushed.len == 0);
    CHECK(ch_quic_state(quic_public(&client)) == CH_ST_CONNECTED);
    check_raw_server_refused(ALERT_CERTIFICATE_REQUIRED);

    // A server that asks for nothing.
    ch_client_auth_info who;
    server_config(&scfg);
    raw_presenting_client(&ccfg);
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(client_pushed.len == 0);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_EINVAL);

    // A pin of another key.
    static const uint8_t other_pin[CH_SPKI_PIN_LEN] = {1};
    raw_asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_pins = other_pin;
    scfg.srv.client_pin_count = 1;
    scfg.srv.client_leaf = &raw_client_leaf;
    raw_presenting_client(&ccfg);
    CHECK(!run_presenting(&ccfg, &scfg));
    check_raw_server_refused(ALERT_BAD_CERTIFICATE);
}

// ch_quic_init holds the slot to its rules: a sink beside a provisioned
// slot and none beside an empty one, and the lengths of a P-256 key.
static void test_quic_raw_slot_rules(void) {
    ch_cfg ccfg;
    raw_presenting_client(&ccfg);
    CHECK(ch_quic_init(quic_public(&client), &ccfg) == CH_OK);
    ccfg.on_crypto_out = NULL;
    CHECK(ch_quic_init(quic_public(&client), &ccfg) == CH_EINVAL);
    client_config(&ccfg, &server_alpn[0]);
    ccfg.server_pubkey = p256_sign_vectors[0].pub;
    ccfg.server_pubkey_len = sizeof p256_sign_vectors[0].pub;
    ccfg.on_crypto_out = client_crypto_sink;
    CHECK(ch_quic_init(quic_public(&client), &ccfg) == CH_EINVAL);
    raw_presenting_client(&ccfg);
    ccfg.client_ecdsa_p256.priv_len = sizeof clientv_leaf_p256_priv - 1;
    CHECK(ch_quic_init(quic_public(&client), &ccfg) == CH_EINVAL);
    raw_presenting_client(&ccfg);
    ccfg.client_ecdsa_p256.pub_len = sizeof clientv_leaf_p256_key - 1;
    CHECK(ch_quic_init(quic_public(&client), &ccfg) == CH_EINVAL);
    // A scalar of zero, which no P-256 key holds.
    static const uint8_t zero[sizeof clientv_leaf_p256_priv] = {0};
    raw_presenting_client(&ccfg);
    ccfg.client_ecdsa_p256.priv = zero;
    CHECK(ch_quic_init(quic_public(&client), &ccfg) == CH_EINVAL);
}

#endif
