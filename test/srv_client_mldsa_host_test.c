// The device arm of a host server under a client's ML-DSA-87 key
// (src/srv_client_auth_device.c, docs/decisions.md 297), each rule held at
// its boundary, over the sources the host ROLE=server object packages under
// the defines it packages them with. This file calls the arm's calls
// itself, and test/e2e.sh runs the flight against OpenSSL's s_client and
// this tree's raw-mldsa client.
//   - the configuration: an ML-DSA-87 CA key of 2,592 bytes and not one
//     byte more or less, the algorithm that names it and no other, and the
//     buffer that holds two entries at the cap and not one byte less;
//   - the schemes the request lists: mldsa87 first under pins, then ECDSA
//     P-256 and RSA-PSS, and mldsa87 alone under an ML-DSA-87 CA key alone;
//   - the chain: a pin that is the SHA-256 of the leaf's
//     SubjectPublicKeyInfo, at its index, ahead of the CA key; a pin of a
//     leaf whose key is one byte off; the CA key over a leaf and its
//     intermediate; and an ML-DSA-87 chain under an ECDSA P-256 CA key;
//   - the CertificateVerify: mldsa87 over RFC 9846 §4.5.2's client content
//     under a SHA-256 and a SHA-384 transcript hash, with each refusal's
//     alert;
//   - the report: matched, pin_index and the SHA-256 of the leaf's
//     SubjectPublicKeyInfo.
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
#include "x509_client.h"

#if !defined(CH_SIGN_MLDSA) || !defined(CH_CPU_RUNTIME) || defined(CH_PROFILE_CNSA2)
#error "srv_client_mldsa_host_test runs a host server outside PROFILE=cnsa2"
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

enum { cap = CH_X509_DEFAULT_MAX_MLDSA, hash_max = 48 };

// The buffer for the longest Certificate message under an ML-DSA-87 CA key,
// over the blocking transport: the message's head of 8 bytes, two entries
// of the cap and their 5-byte frames, and the 22 bytes of the record that
// completes the message (docs/server.md, "Client certificates").
#define CLIENT_CHAIN_CAP (8 + 2 * (cap + 5) + 22)

static mldsa_test_key root;
static mldsa_test_key inter;
static mldsa_test_key leaf_key;
static mldsa_test_key stranger;

// The 64 bytes of a P-256 CA key. The ECDSA copy refuses an ML-DSA-87
// entry for its length before it reads the key.
static const uint8_t p256_ca_key[64] = {1};

static uint8_t cookie_key[CH_SRV_COOKIE_KEY_LEN];
static uint8_t rxbuf[CLIENT_CHAIN_CAP];
static uint8_t pins[3 * CH_SPKI_PIN_LEN];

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
    cfg->cpu = CH_CPU_PROBED;
    cfg->srv.client_auth = CH_CLIENT_AUTH_REQUIRED;
    cfg->srv.client_leaf = &client_leaf_buffer;
}

// The SHA-256 of the SubjectPublicKeyInfo of key in shape: the value a pin
// holds.
static void spki_pin(const mldsa_test_key *key, const mldsa_cert_shape *shape, uint8_t *pin) {
    static uint8_t spki[MLDSA87_PK_LEN + 64];
    sha256_of(spki, mldsa_cert_spki(spki, key->pk, shape), pin);
}

static void test_config_key(void) {
    ch_cfg cfg;
    base_cfg(&cfg);
    // A server that asks names a CA key or a pin.
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.srv.client_ca_key = root.pk;
    cfg.srv.client_ca_algorithm = CH_CLIENT_CA_MLDSA87;
    for (size_t len = MLDSA87_PK_LEN - 1; len <= MLDSA87_PK_LEN + 1; len++) {
        cfg.srv.client_ca_key_len = len;
        CHECK(srv_client_auth_config_ok(&cfg) == (len == MLDSA87_PK_LEN));
    }
    // The key's length names ML-DSA-87 alone: each other value refuses it.
    cfg.srv.client_ca_key_len = MLDSA87_PK_LEN;
    for (uint8_t algorithm = CH_CLIENT_CA_NONE; algorithm <= CH_CLIENT_CA_MLDSA87 + 1;
         algorithm++) {
        cfg.srv.client_ca_algorithm = algorithm;
        CHECK(srv_client_auth_config_ok(&cfg) == (algorithm == CH_CLIENT_CA_MLDSA87));
    }
    // ML-DSA-87 takes no key of another algorithm's length.
    cfg.srv.client_ca_algorithm = CH_CLIENT_CA_MLDSA87;
    cfg.srv.client_ca_key_len = 64;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.srv.client_ca_key_len = 384;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    // The buffer holds two entries of the cap, and one byte less does not.
    cfg.srv.client_ca_key_len = MLDSA87_PK_LEN;
    cfg.buf_len = CLIENT_CHAIN_CAP - 1;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    cfg.buf_len = CLIENT_CHAIN_CAP;
    CHECK(srv_client_auth_config_ok(&cfg) == 1);
    // A CA key beside no buffer for the client's leaf (docs/decisions.md 324).
    cfg.srv.client_leaf = NULL;
    CHECK(srv_client_auth_config_ok(&cfg) == 0);
    // Pins alone ask for no buffer: no rule of a pin bounds the message.
    base_cfg(&cfg);
    cfg.buf_len = CH_MIN_RXBUF;
    cfg.srv.client_pins = pins;
    cfg.srv.client_pin_count = 1;
    CHECK(srv_client_auth_config_ok(&cfg) == 1);
}

// The schemes of a server whose CA key has algorithm, CH_CLIENT_CA_NONE for
// no key, beside pins or not.
static size_t schemes_of(uint8_t algorithm, int with_pins, uint16_t *schemes) {
    ch_cfg cfg;
    base_cfg(&cfg);
    cfg.srv.client_ca_algorithm = algorithm;
    cfg.srv.client_ca_key = algorithm == CH_CLIENT_CA_NONE ? NULL : root.pk;
    cfg.srv.client_pins = with_pins ? pins : NULL;
    cfg.srv.client_pin_count = with_pins ? 1 : 0;
    memset(schemes, 0, SRV_CLIENT_DEVICE_SCHEMES_MAX * sizeof *schemes);
    return srv_client_device_schemes(&cfg.srv, schemes);
}

static void test_schemes(void) {
    uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX];
    CHECK(SRV_CLIENT_DEVICE_SCHEMES_MAX == 3);
    // A pin names a key of any algorithm: mldsa87 first, as a host server
    // signs with it first (docs/decisions.md 180).
    CHECK(schemes_of(CH_CLIENT_CA_NONE, 1, schemes) == 3);
    CHECK(schemes[0] == SIGALG_MLDSA87 && schemes[1] == SIGALG_ECDSA_P256_SHA256 &&
          schemes[2] == SIGALG_RSA_PSS_RSAE_SHA256);
    CHECK(schemes_of(CH_CLIENT_CA_MLDSA87, 1, schemes) == 3 && schemes[0] == SIGALG_MLDSA87);
    // A CA key alone names the scheme of its algorithm.
    CHECK(schemes_of(CH_CLIENT_CA_MLDSA87, 0, schemes) == 1 && schemes[0] == SIGALG_MLDSA87);
    CHECK(schemes_of(CH_CLIENT_CA_ECDSA_P256, 0, schemes) == 1 &&
          schemes[0] == SIGALG_ECDSA_P256_SHA256);
    CHECK(schemes_of(CH_CLIENT_CA_RSA_PSS, 0, schemes) == 1 &&
          schemes[0] == SIGALG_RSA_PSS_RSAE_SHA256);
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

// A session whose server names the CA key ca of algorithm, NULL for none,
// and the first pin_count pins.
static void session_reset(const uint8_t *ca, uint8_t algorithm, size_t ca_len, size_t pin_count) {
    memset(&session, 0, sizeof session);
    memset(&h, 0, sizeof h);
    base_cfg(&session.cfg);
    session.cfg.srv.client_ca_key = ca;
    session.cfg.srv.client_ca_key_len = ca == NULL ? 0 : ca_len;
    session.cfg.srv.client_ca_algorithm = ca == NULL ? CH_CLIENT_CA_NONE : algorithm;
    session.cfg.srv.client_pins = pin_count == 0 ? NULL : pins;
    session.cfg.srv.client_pin_count = pin_count;
    h.t = &session;
}

static void under_root(size_t pin_count) {
    session_reset(root.pk, CH_CLIENT_CA_MLDSA87, MLDSA87_PK_LEN, pin_count);
}

static void under_pins(size_t pin_count) {
    session_reset(NULL, CH_CLIENT_CA_NONE, 0, pin_count);
}

static uint8_t entries;

static int verify_chain(void) {
    entries = 0;
    return srv_client_device_verify_chain(&h, list, list_len, &entries);
}

static int leaf_key_kept(void) {
    return client_leaf_buffer.algorithm == X509_CLIENT_MLDSA87 &&
           client_leaf_buffer.key_len == MLDSA87_PK_LEN &&
           memcmp(client_leaf_buffer.key, leaf_key.pk, MLDSA87_PK_LEN) == 0;
}

// Pins: a stranger's key, then the leaf's key, then the leaf's pin with its
// last byte changed.
static void pins_set(void) {
    mldsa_cert_shape shape = {0};
    spki_pin(&stranger, &shape, pins);
    spki_pin(&leaf_key, &shape, pins + CH_SPKI_PIN_LEN);
    spki_pin(&leaf_key, &shape, pins + 2 * CH_SPKI_PIN_LEN);
    pins[3 * CH_SPKI_PIN_LEN - 1] ^= 1;
}

static void test_chain_pins(void) {
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    put_leaf(&shape);
    // The second pin names the leaf's key. The pin vouches for the leaf alone.
    under_pins(2);
    CHECK(verify_chain() == CH_OK && entries == 1 && leaf_key_kept());
    CHECK(session.client_matched == CH_CLIENT_MATCHED_PIN && session.client_match_index == 1);
    CHECK(memcmp(session.client_spki_hash, pins + CH_SPKI_PIN_LEN, CH_SPKI_PIN_LEN) == 0);
    // The first pin alone names a stranger.
    under_pins(1);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
    CHECK(session.client_matched == 0);
    // The pin with its last byte changed names no key.
    memcpy(pins + CH_SPKI_PIN_LEN, pins, CH_SPKI_PIN_LEN);
    under_pins(3);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
    pins_set();
    // A pin compared first passes before the CA key, which names it too.
    under_root(2);
    CHECK(verify_chain() == CH_OK && session.client_matched == CH_CLIENT_MATCHED_PIN);
    // A pin vouches for the key alone: a server's leaf passes on its pin.
    mldsa_cert_shape server_shape = {0};
    put_leaf(&server_shape);
    under_pins(2);
    CHECK(verify_chain() == CH_OK && session.client_match_index == 1);
    // A pinned leaf sent with its intermediate: the path is the leaf.
    put_chain();
    under_root(2);
    CHECK(verify_chain() == CH_OK && entries == 1);
    CHECK(session.client_matched == CH_CLIENT_MATCHED_PIN);
}

static void test_chain_pins_refused(void) {
    // A pin of the SHA-256 of the leaf's key, not of its SubjectPublicKeyInfo.
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    put_leaf(&shape);
    sha256_of(leaf_key.pk, MLDSA87_PK_LEN, pins + CH_SPKI_PIN_LEN);
    under_pins(2);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_BAD_CERTIFICATE);
    // A pin that names a leaf whose key is one byte short or one byte long:
    // the pin matches, and no reader takes the key.
    for (int delta = -1; delta <= 1; delta += 2) {
        shape.key_delta = delta;
        put_leaf(&shape);
        spki_pin(&leaf_key, &shape, pins + CH_SPKI_PIN_LEN);
        under_pins(2);
        CHECK(verify_chain() == CH_EPROTO && h.alert == ALERT_UNSUPPORTED_CERTIFICATE);
        CHECK(session.client_matched == 0);
    }
    pins_set();
}

static void test_chain_ca(void) {
    pins_set();
    // The CA key over the leaf and its intermediate.
    put_chain();
    under_root(0);
    CHECK(verify_chain() == CH_OK && entries == 2 && leaf_key_kept());
    CHECK(session.client_matched == CH_CLIENT_MATCHED_CA_KEY && session.client_match_index == 0);
    // No pin names the leaf, so the CA key decides.
    under_root(1);
    CHECK(verify_chain() == CH_OK && session.client_matched == CH_CLIENT_MATCHED_CA_KEY);
    // A stranger's CA key.
    session_reset(stranger.pk, CH_CLIENT_CA_MLDSA87, MLDSA87_PK_LEN, 1);
    CHECK(verify_chain() == CH_EAUTH && h.alert == ALERT_UNKNOWN_CA);
    // An ML-DSA-87 chain under a P-256 CA key: each entry is longer than
    // the ECDSA copy's cap, so the copy refuses it with the caller's seed.
    session_reset(p256_ca_key, CH_CLIENT_CA_ECDSA_P256, sizeof p256_ca_key, 0);
    CHECK(verify_chain() == CH_EPROTO && h.alert == ALERT_BAD_CERTIFICATE);
    // A server's leaf under the CA key: its purpose is not the client's.
    mldsa_cert_shape server_shape = {0};
    put_leaf(&server_shape);
    under_root(0);
    CHECK(verify_chain() == CH_EPROTO && h.alert == ALERT_UNSUPPORTED_CERTIFICATE);
    // An empty list passes neither way.
    list_len = 0;
    under_root(2);
    CHECK(verify_chain() != CH_OK && session.client_matched == 0);
}

// The CertificateVerify body: the scheme, then the signature behind its
// length, from key over RFC 9846 §4.5.2's content for context.
static size_t body_build(uint8_t *body, uint16_t scheme, const mldsa_test_key *key,
                         const char *context, const uint8_t *transcript_hash, size_t hash_len) {
    uint8_t content[64 + 34 + hash_max];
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
                            size_t hash_len, uint16_t *scheme) {
    *scheme = 0;
    return srv_client_device_verify_signature(&h, body, body_len, transcript_hash, hash_len,
                                              scheme);
}

// The signature over a transcript hash of hash_len bytes, SHA-256's or
// SHA-384's.
static void signature_at(size_t hash_len) {
    static uint8_t body[4 + MLDSA87_SIG_LEN];
    uint8_t transcript_hash[hash_max];
    memset(transcript_hash, 0x5a, sizeof transcript_hash);
    put_chain();
    under_root(0);
    CHECK(verify_chain() == CH_OK);
    uint16_t scheme = 0;
    size_t n =
        body_build(body, SIGALG_MLDSA87, &leaf_key, client_context, transcript_hash, hash_len);
    CHECK(verify_signature(body, n, transcript_hash, hash_len, &scheme) == CH_OK);
    CHECK(scheme == SIGALG_MLDSA87);
    // Another transcript, the server's context and another key each fail.
    uint8_t other_hash[hash_max];
    memset(other_hash, 0x5b, sizeof other_hash);
    CHECK(verify_signature(body, n, other_hash, hash_len, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_DECRYPT_ERROR && scheme == 0);
    n = body_build(body, SIGALG_MLDSA87, &leaf_key, server_context, transcript_hash, hash_len);
    CHECK(verify_signature(body, n, transcript_hash, hash_len, &scheme) == CH_EAUTH);
    n = body_build(body, SIGALG_MLDSA87, &stranger, client_context, transcript_hash, hash_len);
    CHECK(verify_signature(body, n, transcript_hash, hash_len, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_DECRYPT_ERROR);
}

static void test_signature(void) {
    signature_at(32);
    signature_at(hash_max);
}

// The scheme of the CertificateVerify against the request's list and the
// leaf's key.
static void test_signature_schemes(void) {
    static uint8_t body[4 + MLDSA87_SIG_LEN];
    uint8_t transcript_hash[32];
    memset(transcript_hash, 0x5a, sizeof transcript_hash);
    uint16_t scheme = 0;
    // An ML-DSA-87 CA key alone lists mldsa87 alone.
    put_chain();
    under_root(0);
    CHECK(verify_chain() == CH_OK);
    size_t n = body_build(body, SIGALG_ECDSA_P256_SHA256, &leaf_key, client_context,
                          transcript_hash, sizeof transcript_hash);
    CHECK(verify_signature(body, n, transcript_hash, sizeof transcript_hash, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_HANDSHAKE_FAILURE);
    // Pins list all three, and an ML-DSA-87 leaf signs with mldsa87 alone.
    under_pins(2);
    CHECK(verify_chain() == CH_OK);
    CHECK(verify_signature(body, n, transcript_hash, sizeof transcript_hash, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_ILLEGAL_PARAMETER);
    body[0] = (uint8_t)(SIGALG_RSA_PSS_RSAE_SHA256 >> 8);
    body[1] = (uint8_t)SIGALG_RSA_PSS_RSAE_SHA256;
    CHECK(verify_signature(body, n, transcript_hash, sizeof transcript_hash, &scheme) == CH_EAUTH);
    CHECK(h.alert == ALERT_ILLEGAL_PARAMETER);
    body[0] = (uint8_t)(SIGALG_MLDSA87 >> 8);
    body[1] = (uint8_t)SIGALG_MLDSA87;
    CHECK(verify_signature(body, n, transcript_hash, sizeof transcript_hash, &scheme) == CH_OK);
}

static void test_signature_framing(void) {
    static uint8_t body[4 + MLDSA87_SIG_LEN + 1];
    uint8_t transcript_hash[32];
    memset(transcript_hash, 0x5a, sizeof transcript_hash);
    put_chain();
    under_root(0);
    CHECK(verify_chain() == CH_OK);
    uint16_t scheme = 0;
    size_t n = body_build(body, SIGALG_MLDSA87, &leaf_key, client_context, transcript_hash,
                          sizeof transcript_hash);
    // One byte past the signature, and the message one byte short.
    body[n] = 0;
    CHECK(verify_signature(body, n + 1, transcript_hash, sizeof transcript_hash, &scheme) ==
          CH_EPROTO);
    CHECK(h.alert == ALERT_DECODE_ERROR);
    CHECK(verify_signature(body, n - 1, transcript_hash, sizeof transcript_hash, &scheme) ==
          CH_EPROTO);
    // A signature one byte short that fills its message.
    body[3] = (uint8_t)(MLDSA87_SIG_LEN - 1);
    CHECK(verify_signature(body, n - 1, transcript_hash, sizeof transcript_hash, &scheme) ==
          CH_EAUTH);
    CHECK(h.alert == ALERT_DECRYPT_ERROR);
}

// The report of a connected session: what matched, the pin's index and the
// SHA-256 of the leaf's SubjectPublicKeyInfo.
static void test_report(void) {
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    pins_set();
    put_leaf(&shape);
    under_root(2);
    CHECK(verify_chain() == CH_OK);
    ch_client_auth_info info;
    CHECK(ch_client_auth(tls_public_const(&session), &info) == CH_EINVAL);
    session.state = CH_ST_CONNECTED;
    session.client_certified = 1;
    memset(&info, 0xff, sizeof info);
    CHECK(ch_client_auth(tls_public_const(&session), &info) == CH_OK);
    CHECK(info.matched == CH_CLIENT_MATCHED_PIN && info.pin_index == 1 && info.anchor_index == 0);
    CHECK(memcmp(info.spki_sha256, pins + CH_SPKI_PIN_LEN, CH_SPKI_PIN_LEN) == 0);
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
    test_schemes();
    test_chain_pins();
    test_chain_pins_refused();
    test_chain_ca();
    test_signature();
    test_signature_schemes();
    test_signature_framing();
    test_report();
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("srv_client_mldsa_host_test: all checks passed\n");
    return 0;
}
