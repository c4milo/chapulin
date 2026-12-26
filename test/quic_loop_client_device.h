// A QUIC server that asks its client for a certificate on the device arm
// (srv_client_auth_device.h, docs/decisions.md 257), in a TRUST=webpki
// object, against this tree's client. The client holds a P-256
// certificate of test/x509_client_vectors.h in its ECDSA slot: the leaf
// that the vectors' intermediate signed, then the intermediate. It
// presents them through client_crypto_sink.
//
// Included by test/quic_loop_client_auth.h, whose buffer, sink and
// run_presenting it uses.
#ifndef CH_TEST_QUIC_LOOP_CLIENT_DEVICE_H
#define CH_TEST_QUIC_LOOP_CLIENT_DEVICE_H

#include "x509_client_vectors.h"

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf quic_device_client_leaf;

static ch_cert quic_device_chain[2];
// Two pins: one that names no key, then the P-256 leaves' key.
static uint8_t quic_device_pins[2 * CH_SPKI_PIN_LEN];

// The real client with the vectors' chain and its leaf key in its ECDSA
// slot.
static void quic_device_client(ch_cfg *ccfg) {
    webpki_client(ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    quic_device_chain[0] = (ch_cert){clientv_leaf_via_int_p256, sizeof clientv_leaf_via_int_p256};
    quic_device_chain[1] = (ch_cert){clientv_int_p256, sizeof clientv_int_p256};
    ccfg->client_ecdsa_p256.chain = quic_device_chain;
    ccfg->client_ecdsa_p256.chain_count = 2;
    ccfg->client_ecdsa_p256.priv = clientv_leaf_p256_priv;
    ccfg->client_ecdsa_p256.priv_len = sizeof clientv_leaf_p256_priv;
    ccfg->client_ecdsa_p256.pub = clientv_leaf_p256_key;
    ccfg->client_ecdsa_p256.pub_len = sizeof clientv_leaf_p256_key;
    ccfg->on_crypto_out = client_crypto_sink;
}

// The server of quic_loop_webpki.h, which asks under mode with a buffer for
// the client's path and no field of either arm.
static void quic_device_server(ch_cfg *scfg, uint8_t mode) {
    webpki_server(scfg, ticket_key);
    scfg->srv.client_auth = mode;
    scfg->peer_chain = quic_client_buffer;
    scfg->peer_chain_cap = sizeof quic_client_buffer;
}

// What the server reports of the client it connected: what matched, the
// pin's index, the hash of the leaf's key, the scheme, and the path of
// path_entries certificates. It issued no ticket.
static void check_quic_device_reported(uint8_t matched, size_t pin_index, size_t path_entries) {
    ch_client_auth_info who;
    const uint8_t *der = NULL;
    size_t der_len = 0;
    const ch_tls *s = ch_quic_tls(quic_public(&server));
    memset(&who, 0xa5, sizeof who);
    CHECK(ch_client_auth(s, &who) == CH_OK);
    CHECK(who.matched == matched && who.pin_index == pin_index && who.anchor_index == 0);
    CHECK(memcmp(who.spki_sha256, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN) == 0);
    CHECK(ch_peer_scheme(s) == CH_SCHEME_ECDSA_SECP256R1_SHA256);
    CHECK(ch_peer_certificate(s, 0, &der, &der_len) == CH_OK);
    CHECK(der_len == sizeof clientv_leaf_via_int_p256 &&
          memcmp(der, clientv_leaf_via_int_p256, der_len) == 0);
    CHECK(ch_peer_certificate(s, path_entries, &der, &der_len) == CH_EINVAL);
    CHECK(from_server.len[CH_LEVEL_APPLICATION] == 0);
}

static void test_quic_client_device(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    // Under the key of the clients' CA, which the chain reaches through
    // its intermediate. The server needs no clock for it.
    quic_device_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_ca_key = clientv_ca_p256;
    scfg.srv.client_ca_key_len = sizeof clientv_ca_p256;
    scfg.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    scfg.srv.client_leaf = &quic_device_client_leaf;
    quic_device_client(&ccfg);
    CHECK(run_presenting(&ccfg, &scfg));
    check_quic_device_reported(CH_CLIENT_MATCHED_CA_KEY, 0, 2);
    // Anchors beside the CA key: a server names one arm.
    ch_cfg both = scfg;
    both.srv.client_anchors = quic_client_anchors;
    both.srv.client_anchor_count = 1;
    CHECK(ch_srv_quic_init(quic_public(&server), &both) == CH_EINVAL);

    // Under a pin, which vouches for the leaf alone.
    memset(quic_device_pins, 0x77, CH_SPKI_PIN_LEN);
    memcpy(quic_device_pins + CH_SPKI_PIN_LEN, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN);
    quic_device_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    scfg.srv.client_pins = quic_device_pins;
    scfg.srv.client_pin_count = 2;
    scfg.srv.client_leaf = &quic_device_client_leaf;
    quic_device_client(&ccfg);
    CHECK(run_presenting(&ccfg, &scfg));
    check_quic_device_reported(CH_CLIENT_MATCHED_PIN, 1, 1);

    // No pin names the client's key: bad_certificate as the QUIC error.
    quic_device_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    scfg.srv.client_pins = quic_device_pins;
    scfg.srv.client_pin_count = 1;
    scfg.srv.client_leaf = &quic_device_client_leaf;
    quic_device_client(&ccfg);
    CHECK(!run_presenting(&ccfg, &scfg));
    check_server_refused(ALERT_BAD_CERTIFICATE);
}

#endif
