// A raw-rsa client that presents a certificate of its own (cfg.h's
// client_rsa_pss, docs/decisions.md 257), against this tree's server on
// the device arm (srv_client_auth_device.h). The client signs with the
// RSA-PSS key of test/x509_client_vectors.h's leaf, which
// ch_rsa_key_from_pem decodes. It writes the records before its last one
// through client_sink, and the server checks them against a pin of the
// leaf's key or against the key of the clients' CA.
//
// Included by test/tcp_nonblocking_loop_test.c, whose sessions,
// configurations and run_handshake it uses.
#ifndef CH_TEST_TCP_NONBLOCKING_CLIENT_AUTH_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_CLIENT_AUTH_TESTS_H

#ifdef CH_CLIENT_SLOT_RSA_PSS

#include "pem_files.h"
#include "x509_client_vectors.h"

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf nonblocking_client_leaf;

// The server reassembles the client's Certificate in its buffer: the
// RSA-3072 leaf and its framing, past srv_buf's floor.
static uint8_t client_auth_srv_buf[4096];
static ch_rsa_priv client_rsa_key;
static const ch_cert client_rsa_chain[1] = {
    {clientv_leaf_rsa, sizeof clientv_leaf_rsa}
};

// What the client pushed through its sink, waiting for the server: the
// leaf and its CertificateVerify fill a few records of 512 bytes.
static struct {
    uint8_t bytes[4096];
    size_t len;
    size_t records;
} sunk_records;

static int client_sink(void *io, const uint8_t *p, size_t n) {
    (void)io;
    if (sunk_records.len + n > sizeof sunk_records.bytes) {
        return -1;
    }
    memcpy(sunk_records.bytes + sunk_records.len, p, n);
    sunk_records.len += n;
    sunk_records.records++;
    return 0;
}

// The value the key call takes: the session's cpu value in a host
// object, and 0 in a device one (pem_files.h).
#ifdef CH_CPU_RUNTIME
#define CLIENT_AUTH_KEY_CPU TEST_SESSION_CPU
#else
#define CLIENT_AUTH_KEY_CPU 0
#endif

// The client of client_config with the leaf in its RSA-PSS slot and
// client_sink as its sink.
static void presenting_client(ch_cfg *ccfg) {
    client_config(ccfg);
    CHECK(ch_rsa_key_from_pem(CLIENT_AUTH_KEY_CPU, clientv_leaf_rsa_key_pem,
                              sizeof clientv_leaf_rsa_key_pem, clientv_leaf_rsa,
                              sizeof clientv_leaf_rsa, &client_rsa_key) == CH_OK);
    ccfg->client_rsa_pss.chain = client_rsa_chain;
    ccfg->client_rsa_pss.chain_count = 1;
    ccfg->client_rsa_pss.priv = &client_rsa_key;
    ccfg->client_rsa_pss.priv_len = sizeof client_rsa_key;
    ccfg->client_rsa_pss.pub = clientv_leaf_rsa_key;
    ccfg->client_rsa_pss.pub_len = sizeof clientv_leaf_rsa_key;
    ccfg->on_record_out = client_sink;
}

// The server of server_config, which asks under mode with a buffer that
// holds the client's Certificate.
static void asking_server(ch_cfg *scfg, uint8_t mode) {
    server_config(scfg);
    scfg->buf = client_auth_srv_buf;
    scfg->buf_len = sizeof client_auth_srv_buf;
    scfg->srv.client_auth = mode;
}

// Moves what the client pushed through its sink, and then what ch_tcp_out
// hands over, into the server, in that order. Returns 0 on a refusal.
static int presenting_to_server(ch_tcp_priv *client, ch_tcp_priv *server) {
    if (sunk_records.len != 0) {
        size_t consumed = 0;
        int rc = ch_srv_tcp_in(tcp_public(server), sunk_records.bytes, sunk_records.len, &consumed);
        sunk_records.len = 0;
        if (rc != CH_OK) {
            return 0;
        }
    }
    return client_to_server(client, server);
}

// run_handshake with the client's sink moved first. Returns 1 when both
// ends connected.
static int run_presenting(ch_tcp_priv *client, ch_tcp_priv *server, const ch_cfg *ccfg,
                          const ch_cfg *scfg) {
    test_read_reset();
    to_client.len = 0;
    sunk_records.len = 0;
    sunk_records.records = 0;
    records_pushed = 0;
    logged_count = 0;
    CHECK(server_init(server, scfg) == CH_OK);
    CHECK(client_init(client, ccfg) == CH_OK);
    // One round trip and the client's last flight, as run_handshake counts.
    for (int round = 0; round < 4; round++) {
        if (!presenting_to_server(client, server) || !server_to_client(client)) {
            break;
        }
    }
    return ch_tcp_state(tcp_public(client)) == CH_ST_CONNECTED &&
           ch_tcp_state(tcp_public(server)) == CH_ST_CONNECTED;
}

// The server verified the client's leaf and signature and reports what
// they matched.
static void check_client_matched(ch_tcp_priv *server, uint8_t matched) {
    ch_client_auth_info who;
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(server)), &who) == CH_OK);
    CHECK(who.matched == matched && who.pin_index == 0 && who.anchor_index == 0);
    CHECK(memcmp(who.spki_sha256, clientv_leaf_rsa_pin, sizeof clientv_leaf_rsa_pin) == 0);
}

// The server failed the handshake with alert, and the client presented.
static void check_server_refused(ch_tcp_priv *server, uint8_t alert) {
    CHECK(ch_tcp_state(tcp_public(server)) == CH_ST_FAILED);
    CHECK(ch_alert_sent(ch_tcp_tls(tcp_public(server))) == alert);
}

// The client presents its leaf under a pin, under the CA key, and to a
// server that asks for nothing; and answers a request that lists no
// scheme its slot signs with an empty Certificate.
static void test_client_presents(ch_tcp_priv *client, ch_tcp_priv *server) {
    ch_cfg ccfg;
    ch_cfg scfg;
    // A pin of the leaf's key.
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_pins = clientv_leaf_rsa_pin;
    scfg.srv.client_pin_count = 1;
    scfg.srv.client_leaf = &nonblocking_client_leaf;
    presenting_client(&ccfg);
    CHECK(run_presenting(client, server, &ccfg, &scfg));
    CHECK(sunk_records.records > 0);
    check_client_matched(server, CH_CLIENT_MATCHED_PIN);

    // The key of the CA that signed the leaf.
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_ca_key = clientv_ca_rsa;
    scfg.srv.client_ca_key_len = sizeof clientv_ca_rsa;
    scfg.srv.client_ca_algorithm = CH_CLIENT_CA_RSA_PSS;
    scfg.srv.client_leaf = &nonblocking_client_leaf;
    presenting_client(&ccfg);
    CHECK(run_presenting(client, server, &ccfg, &scfg));
    check_client_matched(server, CH_CLIENT_MATCHED_CA_KEY);

    // A server that asks for nothing gets no certificate, and the client
    // pushes nothing through its sink.
    server_config(&scfg);
    presenting_client(&ccfg);
    CHECK(run_presenting(client, server, &ccfg, &scfg));
    CHECK(sunk_records.records == 0);
    ch_client_auth_info who;
    CHECK(ch_client_auth(ch_tcp_tls(tcp_public(server)), &who) == CH_EINVAL);

    // A CA key of ECDSA P-256: the request lists that scheme alone, which
    // the RSA-PSS slot cannot sign, so the client sends an empty
    // Certificate (RFC 9846 §4.4.2) and the server that requires one ends
    // the handshake (§4.5.1).
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_ca_key = clientv_ca_p256;
    scfg.srv.client_ca_key_len = sizeof clientv_ca_p256;
    scfg.srv.client_ca_algorithm = CH_CLIENT_CA_ECDSA_P256;
    scfg.srv.client_leaf = &nonblocking_client_leaf;
    presenting_client(&ccfg);
    expect_refusal = 1;
    CHECK(!run_presenting(client, server, &ccfg, &scfg));
    expect_refusal = 0;
    check_server_refused(server, ALERT_CERTIFICATE_REQUIRED);

    // A pin of another key: the server refuses the leaf.
    static const uint8_t other_pin[CH_SPKI_PIN_LEN] = {1};
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    scfg.srv.client_pins = other_pin;
    scfg.srv.client_pin_count = 1;
    scfg.srv.client_leaf = &nonblocking_client_leaf;
    presenting_client(&ccfg);
    expect_refusal = 1;
    CHECK(!run_presenting(client, server, &ccfg, &scfg));
    expect_refusal = 0;
    check_server_refused(server, ALERT_BAD_CERTIFICATE);
    ct_wipe(&client_rsa_key, sizeof client_rsa_key);
}

// ch_tcp_init holds the slot to its rules: a sink beside a provisioned
// slot and none beside an empty one, a key the signer takes, and a chain.
static void test_client_slot_rules(ch_tcp_priv *client) {
    ch_cfg ccfg;
    presenting_client(&ccfg);
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_OK);
    ccfg.on_record_out = NULL;
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_EINVAL);
    client_config(&ccfg);
    ccfg.on_record_out = client_sink;
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_EINVAL);
    presenting_client(&ccfg);
    ccfg.client_rsa_pss.chain_count = 0;
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_EINVAL);
    presenting_client(&ccfg);
    ccfg.client_rsa_pss.priv_len = sizeof client_rsa_key - 1;
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_EINVAL);
    // The leaf's modulus is 384 bytes, a device object's bound, so one
    // step past it is the first length the slot refuses (rsa_key.h).
    presenting_client(&ccfg);
    ccfg.client_rsa_pss.pub_len = CH_RSA_MODULUS_MAX + 8;
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_EINVAL);
    ct_wipe(&client_rsa_key, sizeof client_rsa_key);
}

#endif
#endif
