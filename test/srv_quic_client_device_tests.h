// A QUIC server that asks its client for a certificate on the device arm
// (srv_client_auth_device.h, docs/decisions.md 257), in an object with no
// TRUST=webpki. The client is scripted. A QUIC stack hands the server each
// handshake message as plain CRYPTO bytes, so the script needs no packet
// key: it sends a Certificate of test/x509_client_vectors.h, a
// CertificateVerify under that leaf's key and a Finished. It reads each
// transcript hash and the client's handshake secret from the server's own
// session, which holds the values a correct client holds at that point.
// test/srv_client_device_test.c is the test whose client keeps its own.
//
// These cases also hold the bound a CA key sets on a QUIC server's buffer,
// which has no record overhead (srv_cfg.h).
//
// Included by test/srv_quic_test.c, whose CHECK, seen, sink and base
// configuration it uses.
#ifndef CH_TEST_SRV_QUIC_CLIENT_DEVICE_TESTS_H
#define CH_TEST_SRV_QUIC_CLIENT_DEVICE_TESTS_H

#include "keysched.h"
#include "p256_sign.h"
#include "session_report.h"
#include "sha256.h"
#include "test_clock.h"
#include "widemul.h"
#include "x509_client_vectors.h"

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf device_quic_client_leaf;

// The buffer a server with an RSA CA key needs: the 8-byte head of a
// Certificate message and two entries at 1,536 bytes behind 5 bytes each.
#define DEVICE_QUIC_BUF_RSA 3090
// The same for a P-256 CA key, whose entries stop at 768 bytes.
#define DEVICE_QUIC_BUF_P256 1554
#define DEVICE_QUIC_MESSAGE_MAX 1024
#define DEVICE_QUIC_NOW 1800000000ULL

static uint8_t device_quic_buf[DEVICE_QUIC_BUF_RSA];
static ch_quic_priv device_quic_server;
static const uint8_t device_quic_ticket_key[CH_SRV_TICKET_KEY_LEN] = {0x4b};
// Two pins: one that names no key, then the P-256 leaves' key.
static uint8_t device_quic_pins[2 * CH_SPKI_PIN_LEN];

// One client of a row: the certificates it sends, and what it does wrong.
typedef struct {
    const uint8_t *leaf;
    size_t leaf_len;
    const uint8_t *issuer;
    size_t issuer_len;
    int flip_signature;
} device_quic_client;

// base with a buffer that holds any client's chain, a ticket key and a
// clock, which asks under mode and names no key and no pin yet. The sink
// stays main's, so seen counts what the server sent at each level.
static void device_quic_config(ch_cfg *cfg, const ch_cfg *base, uint8_t mode) {
    *cfg = *base;
    cfg->buf = device_quic_buf;
    cfg->buf_len = sizeof device_quic_buf;
    cfg->srv.ticket_key = device_quic_ticket_key;
    test_clock_set(cfg, test_server_seconds(), DEVICE_QUIC_NOW);
    cfg->srv.client_auth = mode;
}

static void device_quic_ca_key(ch_cfg *cfg, uint8_t algorithm) {
    int p256 = algorithm == CH_CLIENT_CA_ECDSA_P256;
    cfg->srv.client_ca_key = p256 ? clientv_ca_p256 : clientv_ca_rsa;
    cfg->srv.client_ca_key_len = p256 ? sizeof clientv_ca_p256 : sizeof clientv_ca_rsa;
    cfg->srv.client_ca_algorithm = algorithm;
    cfg->srv.client_leaf = &device_quic_client_leaf;
}

static void device_quic_pin(ch_cfg *cfg, size_t pin_count) {
    memset(device_quic_pins, 0x77, CH_SPKI_PIN_LEN);
    memcpy(device_quic_pins + CH_SPKI_PIN_LEN, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN);
    cfg->srv.client_pins = device_quic_pins;
    cfg->srv.client_pin_count = pin_count;
    cfg->srv.client_leaf = &device_quic_client_leaf;
}

// The hello, and the server's flight after it. Returns 1 when the server
// took the hello and waits for the client's Certificate.
static int device_quic_open(const ch_cfg *cfg, const uint8_t *hello, size_t hello_len) {
    memset(&seen, 0, sizeof seen);
    return ch_srv_quic_init(quic_public(&device_quic_server), cfg) == CH_OK &&
           ch_srv_quic_crypto_in(quic_public(&device_quic_server), CH_LEVEL_INITIAL, hello,
                                 hello_len) == CH_OK &&
           device_quic_server.step == SQ_STEP_AWAIT_CLIENT_CERTIFICATE;
}

static int device_quic_in(const uint8_t *msg, size_t n) {
    return ch_srv_quic_crypto_in(quic_public(&device_quic_server), CH_LEVEL_HANDSHAKE, msg, n);
}

static void device_quic_entry(wbuf *w, const uint8_t *der, size_t len) {
    wb_u24(w, (uint32_t)len);
    wb_bytes(w, der, len);
    wb_u16(w, 0);
}

// The client's Certificate (RFC 9846 §4.5.1): an empty context, then the
// client's leaf and its issuer, each with no extension. A client with no
// leaf sends the empty list.
static int device_quic_certificate(const device_quic_client *c) {
    static uint8_t msg[DEVICE_QUIC_MESSAGE_MAX];
    wbuf w;
    wb_init(&w, msg, sizeof msg);
    wb_u8(&w, HS_CERTIFICATE);
    size_t body = wb_mark(&w, 3);
    wb_u8(&w, 0);
    size_t list = wb_mark(&w, 3);
    if (c->leaf != NULL) {
        device_quic_entry(&w, c->leaf, c->leaf_len);
    }
    if (c->issuer != NULL) {
        device_quic_entry(&w, c->issuer, c->issuer_len);
    }
    wb_patch24(&w, list);
    wb_patch24(&w, body);
    CHECK(!w.err);
    return device_quic_in(msg, w.len);
}

// The client's CertificateVerify (RFC 9846 §4.5.2): the P-256 leaves'
// key signs 64 bytes of 0x20, the client's context string with its zero
// byte, and the transcript hash through the client's Certificate. The
// test writes the content itself, so the digest is not the library's.
static int device_quic_certificate_verify(const device_quic_client *c) {
    static const char context[] = "TLS 1.3, client CertificateVerify";
    uint8_t pad[64];
    uint8_t hash[HKDF_HASH_MAX];
    uint8_t digest[SHA256_LEN];
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    uint8_t msg[8 + P256_SIG_MAX];
    size_t hash_len = device_quic_server.t.hash_len;
    (void)hsr_transcript_hash(&device_quic_server.hs, hash_len, hash);
    memset(pad, 0x20, sizeof pad);
    sha256 ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, pad, sizeof pad);
    sha256_update(&ctx, (const uint8_t *)context, sizeof context);
    sha256_update(&ctx, hash, hash_len);
    sha256_final(&ctx, digest);
    CHECK(p256_sign(WIDEMUL_BUILD_ANSWER, clientv_leaf_p256_priv, digest, sig, sizeof sig,
                    &sig_len) == 1);
    if (c->flip_signature) {
        sig[sig_len - 1] ^= 1;
    }
    wbuf w;
    wb_init(&w, msg, sizeof msg);
    wb_u8(&w, HS_CERTIFICATE_VERIFY);
    size_t body = wb_mark(&w, 3);
    wb_u16(&w, SIGALG_ECDSA_P256_SHA256);
    wb_u16(&w, (uint16_t)sig_len);
    wb_bytes(&w, sig, sig_len);
    wb_patch24(&w, body);
    CHECK(!w.err);
    return device_quic_in(msg, w.len);
}

// The client's Finished (RFC 9846 §4.5.3) over the transcript the server
// holds, under the client's handshake secret.
static int device_quic_finished(void) {
    size_t hash_len = device_quic_server.t.hash_len;
    uint8_t hash[HKDF_HASH_MAX];
    uint8_t msg[4 + HKDF_HASH_MAX];
    (void)hsr_transcript_hash(&device_quic_server.hs, hash_len, hash);
    msg[0] = HS_FINISHED;
    msg[1] = 0;
    msg[2] = 0;
    msg[3] = (uint8_t)hash_len;
    ks_verify_data(hash_len, device_quic_server.hs.c_hs, hash, msg + 4);
    return device_quic_in(msg, 4 + hash_len);
}

// The server died with rc and with alert as its QUIC error (RFC 9001
// §4.8), and reports no client.
static void device_quic_refused(int got, int rc, uint8_t alert) {
    ch_client_auth_info who;
    CHECK(got == rc);
    CHECK(ch_quic_state(quic_public(&device_quic_server)) == CH_ST_FAILED);
    CHECK(ch_quic_error_code(quic_public(&device_quic_server)) == 0x0100U + alert);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&device_quic_server)), &who) == CH_EINVAL);
}

// A client that presents c and proves its key: each step of the driver,
// what the server reports, and no ticket.
static void device_quic_presents(const ch_cfg *cfg, const device_quic_client *c,
                                 const uint8_t *hello, size_t hello_len, uint8_t matched,
                                 size_t pin_index) {
    ch_client_auth_info who;
    CHECK(device_quic_open(cfg, hello, hello_len));
    CHECK(device_quic_certificate(c) == CH_OK);
    CHECK(device_quic_server.step == SQ_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY);
    CHECK(device_quic_certificate_verify(c) == CH_OK);
    CHECK(device_quic_server.step == SQ_STEP_AWAIT_CLIENT_FINISHED);
    CHECK(seen.ready[CH_LEVEL_APPLICATION][CH_KEY_READ] == 0);
    CHECK(device_quic_finished() == CH_OK);
    CHECK(ch_quic_state(quic_public(&device_quic_server)) == CH_ST_CONNECTED);
    CHECK(seen.ready[CH_LEVEL_APPLICATION][CH_KEY_READ] == 1);
    memset(&who, 0xa5, sizeof who);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&device_quic_server)), &who) == CH_OK);
    CHECK(who.matched == matched && who.pin_index == pin_index && who.anchor_index == 0);
    CHECK(memcmp(who.spki_sha256, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN) == 0);
    // The server issues no ticket to a client it certified (INV-86).
    CHECK(seen.total[CH_LEVEL_APPLICATION] == 0);
    ch_quic_close(quic_public(&device_quic_server));
}

// A client that sends the empty list: a server that requires a
// certificate refuses it, and one that only asks connects it, reports no
// client and issues its tickets.
static void test_device_quic_none_presented(const ch_cfg *base, const uint8_t *hello,
                                            size_t hello_len) {
    const device_quic_client none = {NULL, 0, NULL, 0, 0};
    ch_client_auth_info who;
    ch_cfg cfg;
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    device_quic_refused(device_quic_certificate(&none), CH_EAUTH, ALERT_CERTIFICATE_REQUIRED);

    device_quic_config(&cfg, base, CH_CLIENT_AUTH_OPTIONAL);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    CHECK(device_quic_certificate(&none) == CH_OK);
    CHECK(device_quic_server.step == SQ_STEP_AWAIT_CLIENT_FINISHED);
    CHECK(device_quic_finished() == CH_OK);
    CHECK(ch_quic_state(quic_public(&device_quic_server)) == CH_ST_CONNECTED);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&device_quic_server)), &who) == CH_EINVAL);
    CHECK(seen.total[CH_LEVEL_APPLICATION] > 0);
    ch_quic_close(quic_public(&device_quic_server));
}

// The chains and the signatures the server refuses, each with its code
// and its alert as the QUIC error.
static void test_device_quic_refusals(const ch_cfg *base, const uint8_t *hello, size_t hello_len) {
    const device_quic_client leaf = {clientv_leaf_p256, sizeof clientv_leaf_p256, NULL, 0, 0};
    const device_quic_client orphan = {clientv_leaf_via_int_p256, sizeof clientv_leaf_via_int_p256,
                                       NULL, 0, 0};
    const device_quic_client forged = {clientv_leaf_p256, sizeof clientv_leaf_p256, NULL, 0, 1};
    ch_cfg cfg;
    // Under one pin, which names another key.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_OPTIONAL);
    device_quic_pin(&cfg, 1);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    device_quic_refused(device_quic_certificate(&leaf), CH_EAUTH, ALERT_BAD_CERTIFICATE);
    // A leaf that the intermediate signed, with no intermediate.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    device_quic_refused(device_quic_certificate(&orphan), CH_EAUTH, ALERT_UNKNOWN_CA);
    // A P-256 chain under an RSA CA key.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_RSA_PSS);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    device_quic_refused(device_quic_certificate(&leaf), CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
    // A signature with one bit changed, under the CA key and under a pin.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    CHECK(device_quic_certificate(&forged) == CH_OK);
    device_quic_refused(device_quic_certificate_verify(&forged), CH_EAUTH, ALERT_DECRYPT_ERROR);
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_pin(&cfg, 2);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    CHECK(device_quic_certificate(&forged) == CH_OK);
    device_quic_refused(device_quic_certificate_verify(&forged), CH_EAUTH, ALERT_DECRYPT_ERROR);
    // A Finished in the CertificateVerify's place.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    CHECK(device_quic_open(&cfg, hello, hello_len));
    CHECK(device_quic_certificate(&leaf) == CH_OK);
    device_quic_refused(device_quic_finished(), CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
}

// A QUIC server's buffer holds one handshake message and no record, so a
// CA key asks for 8 + 2 * (768 + 5) = 1,554 bytes under P-256 and
// 8 + 2 * (1,536 + 5) = 3,090 under RSA. Pins set no such bound.
static void test_device_quic_buffer(const ch_cfg *base) {
    ch_cfg cfg;
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_OPTIONAL);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    cfg.buf_len = DEVICE_QUIC_BUF_P256;
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_OK);
    cfg.buf_len = DEVICE_QUIC_BUF_P256 - 1;
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_EINVAL);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_RSA_PSS);
    cfg.buf_len = DEVICE_QUIC_BUF_RSA;
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_OK);
    cfg.buf_len = DEVICE_QUIC_BUF_RSA - 1;
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_EINVAL);
    // A pin beside the key lifts nothing of the key's bound.
    device_quic_pin(&cfg, 2);
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_EINVAL);

    device_quic_config(&cfg, base, CH_CLIENT_AUTH_OPTIONAL);
    device_quic_pin(&cfg, 2);
    cfg.buf_len = CH_MIN_RXBUF;
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_OK);
    // A server that asks names a key or a pin.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_OPTIONAL);
    CHECK(ch_srv_quic_init(quic_public(&device_quic_server), &cfg) == CH_EINVAL);
}

static void test_client_device_arm(const ch_cfg *base, const uint8_t *hello, size_t hello_len) {
    const device_quic_client leaf = {clientv_leaf_p256, sizeof clientv_leaf_p256, NULL, 0, 0};
    const device_quic_client chain = {clientv_leaf_via_int_p256, sizeof clientv_leaf_via_int_p256,
                                      clientv_int_p256, sizeof clientv_int_p256, 0};
    ch_cfg cfg;
    // Under the key of the clients' CA: the leaf alone, and the leaf that
    // reaches the key through its intermediate.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_ECDSA_P256);
    device_quic_presents(&cfg, &leaf, hello, hello_len, CH_CLIENT_MATCHED_CA_KEY, 0);
    device_quic_presents(&cfg, &chain, hello, hello_len, CH_CLIENT_MATCHED_CA_KEY, 0);
    // Under pins, of which the second names the leaves' key.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_OPTIONAL);
    device_quic_pin(&cfg, 2);
    device_quic_presents(&cfg, &leaf, hello, hello_len, CH_CLIENT_MATCHED_PIN, 1);
    // Under an RSA CA key and the pins: the pin takes the P-256 leaf.
    device_quic_config(&cfg, base, CH_CLIENT_AUTH_REQUIRED);
    device_quic_ca_key(&cfg, CH_CLIENT_CA_RSA_PSS);
    device_quic_pin(&cfg, 2);
    device_quic_presents(&cfg, &chain, hello, hello_len, CH_CLIENT_MATCHED_PIN, 1);

    test_device_quic_none_presented(base, hello, hello_len);
    test_device_quic_refusals(base, hello, hello_len);
    test_device_quic_buffer(base);
}

#endif
