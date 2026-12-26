// The device arm of a server of PROFILE=cnsa2 (src/srv_client_auth_mldsa.c,
// docs/decisions.md 257), each rule held at its boundary, over the sources
// the profile's server object packages under the defines it packages them
// with. The profile refuses ROLE=both, so no client of this tree sends the
// flight: this file calls the arm's five calls itself, and test/e2e.sh runs
// the flight against OpenSSL's s_client.
//   - the configuration: a CA key of 2,592 bytes and not one byte more or
//     less, the buffer that holds two entries at the cap and not one byte
//     less, pins of a count, and a server that names neither;
//   - the scheme the request lists, mldsa87 alone;
//   - the chain: a pin that is the leaf's whole key, at its index, ahead
//     of the CA key; the CA key over a leaf and its intermediate; a key
//     one byte off, a pin of 2,592 bytes that holds the key's SHA-256, and
//     a leaf whose key is not 2,592 bytes, which no pin names;
//   - the CertificateVerify: mldsa87 over RFC 9846 §4.5.2's client
//     content, with each refusal's alert;
//   - the report: matched and pin_index, and no hash.
// Each certificate is built at run time by test/mldsa_cert.h and signed by
// the test-only signer.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "handshake_message.h"
#include "handshake_record.h"
#include "mldsa_cert.h"
#include "session_convert.h"
#include "session_report.h"
#include "sha256.h"
#include "srv.h"
#include "srv_client_auth.h"
#include "srv_client_auth_device.h"

#ifndef CH_PROFILE_CNSA2
#error "srv_client_mldsa_test runs the server of PROFILE=cnsa2"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// A counter, not entropy: every draw differs, and a failure replays.
void ch_rand_bytes(uint8_t *p, size_t n) {
    static uint8_t counter = 1;
    for (size_t i = 0; i < n; i++) {
        p[i] = counter++;
    }
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

enum { cap = CH_X509_DEFAULT_MAX_MLDSA, hash_len = 48 };

// The buffer for the longest Certificate message under a CA key, over the
// blocking transport: the message's head of 8 bytes, two entries of the
// cap and their 5-byte frames, and the 22 bytes of the record that
// completes the message (docs/server.md, "Client certificates").
#define CLIENT_CHAIN_CAP (8 + 2 * (cap + 5) + 22)

static mldsa_test_key root;
static mldsa_test_key inter;
static mldsa_test_key leaf_key;
static mldsa_test_key stranger;

static uint8_t cookie_key[CH_SRV_COOKIE_KEY_LEN];
static uint8_t rxbuf[CLIENT_CHAIN_CAP];
static uint8_t pins[3 * MLDSA87_PK_LEN];

static uint8_t list[2 * (cap + 5)];
static size_t list_len;

static ch_tls_priv session;
static handshake_state h;

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf client_leaf_buffer;

static void base_cfg(ch_cfg *cfg) {
    memset(cfg, 0, sizeof *cfg);
    cfg->srv.cookie_key = cookie_key;
    cfg->buf = rxbuf;
    cfg->buf_len = sizeof rxbuf;
    cfg->cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES;
    cfg->srv.client_auth = CH_CLIENT_AUTH_REQUIRED;
    cfg->srv.client_leaf = &client_leaf_buffer;
}

static void test_config_key(void) {
    ch_cfg cfg;
    base_cfg(&cfg);
    // A server that asks names a CA key or a pin.
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.srv.client_ca_key = root.pk;
    for (size_t len = MLDSA87_PK_LEN - 1; len <= MLDSA87_PK_LEN + 1; len++) {
        cfg.srv.client_ca_key_len = len;
        CHECK(srv_client_auth_config_ok(&cfg) == (len == MLDSA87_PK_LEN));
    }
    // The buffer holds two entries of the cap, and one byte less does not.
    cfg.srv.client_ca_key_len = MLDSA87_PK_LEN;
    cfg.buf_len = CLIENT_CHAIN_CAP - 1;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    // A length beside no key, beside a pin that the rule would take alone.
    base_cfg(&cfg);
    cfg.srv.client_pins = pins;
    cfg.srv.client_pin_count = 1;
    CHECK(srv_client_auth_config_ok(&cfg) == 1);
    cfg.srv.client_ca_key_len = MLDSA87_PK_LEN;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    // A server that asks for none names no field of the arm, and no buffer.
    base_cfg(&cfg);
    cfg.srv.client_auth = CH_CLIENT_AUTH_NONE;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.srv.client_leaf = NULL;
    CHECK(srv_client_auth_config_ok(&cfg) == 1);
    cfg.srv.client_ca_key = root.pk;
    cfg.srv.client_ca_key_len = MLDSA87_PK_LEN;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
}

static void test_config_pins(void) {
    ch_cfg cfg;
    base_cfg(&cfg);
    // Pins alone ask for no buffer: no rule of a pin bounds the message.
    cfg.buf_len = CH_MIN_RXBUF;
    cfg.srv.client_pins = pins;
    cfg.srv.client_pin_count = 1;
    CHECK(srv_client_auth_config_ok(&cfg) == 1);
    cfg.srv.client_pin_count = 0;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.srv.client_pins = NULL;
    cfg.srv.client_pin_count = 1;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.srv.client_auth = CH_CLIENT_AUTH_NONE;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    // Pins beside no buffer for the client's leaf (docs/decisions.md 324).
    base_cfg(&cfg);
    cfg.srv.client_pins = pins;
    cfg.srv.client_pin_count = 1;
    cfg.srv.client_leaf = NULL;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
}

static void test_schemes(void) {
    ch_cfg cfg;
    base_cfg(&cfg);
    cfg.srv.client_pins = pins;
    cfg.srv.client_pin_count = 1;
    uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX] = {0};
    CHECK(SRV_CLIENT_DEVICE_SCHEMES_MAX == 1);
    CHECK(srv_client_device_schemes(&cfg.srv, schemes) == 1);
    CHECK(schemes[0] == SIGALG_MLDSA87);
}

static void list_put(const uint8_t *cert, size_t n) {
    list[list_len] = (uint8_t)(n >> 16);
    list[list_len + 1] = (uint8_t)(n >> 8);
    list[list_len + 2] = (uint8_t)n;
    memcpy(list + list_len + 3, cert, n);
    list[list_len + 3 + n] = 0;
    list[list_len + 4 + n] = 0;
    list_len += 5 + n;
}

// The leaf of the client's key alone, issued by root, in shape.
static void put_leaf(const mldsa_cert_shape *shape) {
    static uint8_t cert[cap];
    list_len = 0;
    list_put(cert, mldsa_cert_build(cert, leaf_key.pk, "device-07", &root, "fleet-root", shape));
}

// The leaf under inter, then inter under root.
static void put_chain(void) {
    static uint8_t leaf_cert[cap];
    static uint8_t int_cert[cap];
    mldsa_cert_shape leaf_shape = {0};
    leaf_shape.client_auth = 1;
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    list_len = 0;
    list_put(leaf_cert, mldsa_cert_build(leaf_cert, leaf_key.pk, "device-07", &inter,
                                         "fleet-intermediate", &leaf_shape));
    list_put(int_cert, mldsa_cert_build(int_cert, inter.pk, "fleet-intermediate", &root,
                                        "fleet-root", &int_shape));
}

// A session whose server names the CA key ca, NULL for none, and the
// first pin_count pins.
static void session_reset(const uint8_t *ca, size_t pin_count) {
    memset(&session, 0, sizeof session);
    memset(&h, 0, sizeof h);
    base_cfg(&session.cfg);
    session.cfg.srv.client_ca_key = ca;
    session.cfg.srv.client_ca_key_len = ca == NULL ? 0 : MLDSA87_PK_LEN;
    session.cfg.srv.client_pins = pin_count == 0 ? NULL : pins;
    session.cfg.srv.client_pin_count = pin_count;
    h.t = &session;
}

static uint8_t entries;

static int verify_chain(void) {
    entries = 0;
    return srv_client_device_verify_chain(&h, list, list_len, &entries);
}

static int leaf_key_kept(void) {
    return client_leaf_buffer.key_len == MLDSA87_PK_LEN &&
           memcmp(client_leaf_buffer.key, leaf_key.pk, MLDSA87_PK_LEN) == 0;
}

// Pins: a stranger's key, then the leaf's key, then the leaf's key with
// its last byte changed.
static void pins_set(void) {
    memcpy(pins, stranger.pk, MLDSA87_PK_LEN);
    memcpy(pins + MLDSA87_PK_LEN, leaf_key.pk, MLDSA87_PK_LEN);
    memcpy(pins + 2 * MLDSA87_PK_LEN, leaf_key.pk, MLDSA87_PK_LEN);
    pins[3 * MLDSA87_PK_LEN - 1] ^= 1;
}

static void test_chain_pins(void) {
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    put_leaf(&shape);
    // The second pin is the leaf's key. The pin vouches for the leaf alone.
    session_reset(NULL, 2);
    CHECK(verify_chain() == CH_OK && entries == 1 && leaf_key_kept());
    CHECK(session.client_matched == CH_CLIENT_MATCHED_PIN && session.client_match_index == 1);
    // The first pin alone names a stranger: the pin is compared whole.
    session_reset(NULL, 1);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
    CHECK(session.client_matched == 0);
    // A pin compared first passes before the CA key, which it names too.
    session_reset(root.pk, 2);
    CHECK(verify_chain() == CH_OK && session.client_matched == CH_CLIENT_MATCHED_PIN);
    // A pin vouches for the key alone: a server's leaf passes on its pin.
    mldsa_cert_shape server_shape = {0};
    put_leaf(&server_shape);
    session_reset(NULL, 2);
    CHECK(verify_chain() == CH_OK && session.client_match_index == 1);
    // A pinned leaf sent with its intermediate: the path is the leaf.
    put_chain();
    session_reset(root.pk, 2);
    CHECK(verify_chain() == CH_OK && entries == 1);
    CHECK(session.client_matched == CH_CLIENT_MATCHED_PIN);
    // The leaf's key at two indexes: the report names the first.
    memcpy(pins + 2 * MLDSA87_PK_LEN, leaf_key.pk, MLDSA87_PK_LEN);
    session_reset(NULL, 3);
    CHECK(verify_chain() == CH_OK && session.client_match_index == 1);
    pins_set();
}

static void test_chain_pins_refused(void) {
    // The pin with its last byte changed names no key.
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    put_leaf(&shape);
    memcpy(pins + MLDSA87_PK_LEN, stranger.pk, MLDSA87_PK_LEN);
    session_reset(NULL, 3);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
    // A pin that holds the SHA-256 of the leaf's key, padded to 2,592
    // bytes, is no pin of the profile.
    memset(pins + MLDSA87_PK_LEN, 0, MLDSA87_PK_LEN);
    sha256_of(leaf_key.pk, MLDSA87_PK_LEN, pins + MLDSA87_PK_LEN);
    session_reset(NULL, 2);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
    // A leaf whose key is one byte short: the leaf's key, but no key of
    // ML-DSA-87, so the pin of its first 2,592 bytes cannot name it.
    pins_set();
    shape.key_delta = -1;
    put_leaf(&shape);
    session_reset(NULL, 2);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
}

static void test_chain_ca(void) {
    pins_set();
    // The CA key over the leaf and its intermediate.
    put_chain();
    session_reset(root.pk, 0);
    CHECK(verify_chain() == CH_OK && entries == 2 && leaf_key_kept());
    CHECK(session.client_matched == CH_CLIENT_MATCHED_CA_KEY && session.client_match_index == 0);
    // No pin names the leaf, so the CA key decides.
    session_reset(root.pk, 1);
    CHECK(verify_chain() == CH_OK && session.client_matched == CH_CLIENT_MATCHED_CA_KEY);
    // A stranger's CA key.
    session_reset(stranger.pk, 1);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_UNKNOWN_CA);
    // A server's leaf under the CA key: its purpose is not the client's.
    mldsa_cert_shape server_shape = {0};
    put_leaf(&server_shape);
    session_reset(root.pk, 0);
    CHECK(verify_chain() == CH_EPROTO && h.alert == ALERT_UNSUPPORTED_CERTIFICATE);
    // An empty list passes neither way.
    list_len = 0;
    session_reset(root.pk, 2);
    CHECK(verify_chain() != CH_OK && session.client_matched == 0);
}

// The CertificateVerify body: the scheme, then the signature behind its
// length, from key over RFC 9846 §4.5.2's content for context.
static size_t body_build(uint8_t *body, uint16_t scheme, const mldsa_test_key *key,
                         const char *context, const uint8_t transcript_hash[hash_len]) {
    uint8_t content[64 + 34 + 1 + hash_len];
    size_t context_len = strlen(context);
    memset(content, 0x20, 64);
    memcpy(content + 64, context, context_len);
    content[64 + context_len] = 0;
    memcpy(content + 65 + context_len, transcript_hash, hash_len);
    const uint8_t rnd[32] = {0};
    body[0] = (uint8_t)(scheme >> 8);
    body[1] = (uint8_t)scheme;
    body[2] = (uint8_t)(MLDSA87_SIG_LEN >> 8);
    body[3] = (uint8_t)MLDSA87_SIG_LEN;
    CHECK(mldsa_test_sign(key, content, 65 + context_len + hash_len, NULL, 0, rnd, body + 4));
    return 4 + MLDSA87_SIG_LEN;
}

static const char client_context[] = "TLS 1.3, client CertificateVerify";
static const char server_context[] = "TLS 1.3, server CertificateVerify";

static int verify_signature(const uint8_t *body, size_t body_len, const uint8_t *transcript_hash,
                            uint16_t *scheme) {
    *scheme = 0;
    return srv_client_device_verify_signature(&h, body, body_len, transcript_hash, hash_len,
                                              scheme);
}

static void test_signature(void) {
    static uint8_t body[4 + MLDSA87_SIG_LEN + 1];
    uint8_t transcript_hash[hash_len];
    memset(transcript_hash, 0x5a, sizeof transcript_hash);
    put_chain();
    session_reset(root.pk, 0);
    CHECK(verify_chain() == CH_OK);
    uint16_t scheme = 0;
    size_t n = body_build(body, SIGALG_MLDSA87, &leaf_key, client_context, transcript_hash);
    CHECK(verify_signature(body, n, transcript_hash, &scheme) == CH_OK);
    CHECK(scheme == SIGALG_MLDSA87);
    // Another transcript, the server's context and another key each fail.
    uint8_t other_hash[hash_len];
    memset(other_hash, 0x5b, sizeof other_hash);
    CHECK(verify_signature(body, n, other_hash, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_DECRYPT_ERROR && scheme == 0);
    n = body_build(body, SIGALG_MLDSA87, &leaf_key, server_context, transcript_hash);
    CHECK(verify_signature(body, n, transcript_hash, &scheme) == CH_EAUTH);
    n = body_build(body, SIGALG_MLDSA87, &stranger, client_context, transcript_hash);
    CHECK(verify_signature(body, n, transcript_hash, &scheme) == CH_EAUTH);
    // A scheme the request did not list.
    n = body_build(body, SIGALG_ECDSA_P256_SHA256, &leaf_key, client_context, transcript_hash);
    CHECK(verify_signature(body, n, transcript_hash, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_HANDSHAKE_FAILURE);
}

static void test_signature_framing(void) {
    static uint8_t body[4 + MLDSA87_SIG_LEN + 1];
    uint8_t transcript_hash[hash_len];
    memset(transcript_hash, 0x5a, sizeof transcript_hash);
    uint16_t scheme = 0;
    size_t n = body_build(body, SIGALG_MLDSA87, &leaf_key, client_context, transcript_hash);
    // One byte past the signature, and the message one byte short.
    body[n] = 0;
    CHECK(verify_signature(body, n + 1, transcript_hash, &scheme) == CH_EPROTO);
    CHECK(h.alert == ALERT_DECODE_ERROR);
    CHECK(verify_signature(body, n - 1, transcript_hash, &scheme) == CH_EPROTO);
    // A signature one byte short that fills its message.
    body[3] = (uint8_t)(MLDSA87_SIG_LEN - 1);
    CHECK(verify_signature(body, n - 1, transcript_hash, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_DECRYPT_ERROR);
}

// The report of a connected session: what matched and the pin's index.
// ch_client_auth_info holds no hash under the profile, so the compiler
// refuses a test that names one.
static void test_report(void) {
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    pins_set();
    put_leaf(&shape);
    session_reset(root.pk, 2);
    CHECK(verify_chain() == CH_OK);
    ch_client_auth_info info;
    CHECK(ch_client_auth(tls_public_const(&session), &info) == CH_EINVAL);
    session.state = CH_ST_CONNECTED;
    session.client_certified = 1;
    memset(&info, 0xff, sizeof info);
    CHECK(ch_client_auth(tls_public_const(&session), &info) == CH_OK);
    CHECK(info.matched == CH_CLIENT_MATCHED_PIN && info.pin_index == 1 && info.anchor_index == 0);
}

int main(void) {
    uint8_t seed[32] = {0};
    seed[0] = 1;
    mldsa_test_keygen(&root, seed);
    seed[0] = 2;
    mldsa_test_keygen(&inter, seed);
    seed[0] = 3;
    mldsa_test_keygen(&leaf_key, seed);
    seed[0] = 4;
    mldsa_test_keygen(&stranger, seed);
    pins_set();
    test_config_key();
    test_config_pins();
    test_schemes();
    test_chain_pins();
    test_chain_pins_refused();
    test_chain_ca();
    test_signature();
    test_signature_framing();
    test_report();
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("srv_client_mldsa_test: all checks passed\n");
    return 0;
}
