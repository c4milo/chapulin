// A server that asks its client for a certificate on the device arm
// (srv_client_auth_device.c, docs/decisions.md 257): the key of the
// clients' CA, pins of client keys, or both. It runs over the blocking
// transport of a ROLE=both object with a pinned server key, which holds
// no anchor and no clock for a chain: ch_srv_accept against a client this
// file scripts.
//
// The client is the client's own flight handlers up to the server's
// Finished, and then messages test/srv_client_device_script.h builds: a
// Certificate that carries certificates of test/x509_client_vectors.h, a
// CertificateVerify signed with the key of their leaves, and the
// Finished. A script names what the server trusts and what the client
// sends, so each case sends one thing the server must take or refuse.
//
// The pins are OpenSSL's hashes of the leaves' keys
// (test/gen_x509_client_vectors.py), so a pin that matches is not the
// library's own hash.
//
// Where the script writes the client's messages, the client's application
// secrets are not the server's: hsf_complete derives them from the
// transcript it meets, which holds the client's two messages. The
// Finished itself is right, and no case moves application data.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_auth.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "handshake_record.h"
#include "p256_sign.h"
#include "pem_files.h"
#include "rand.h"
#include "record.h"
#include "rsa_sign.h"
#include "rsa_sign_key.h"
#include "session_convert.h"
#include "session_report.h"
#include "sha256.h"
#include "srv.h"
#include "srv_client_auth_device.h"
#include "srv_message.h"
#include "tls.h"
#include "transcript.h"

#include "test_clock.h"
#include "test_cpu.h"
#include "test_widemul.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// A counter, not entropy: the cases compare codes and reports, and a fixed
// stream replays a failure exactly. Never a source outside tests.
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

#include "x509_client_vectors.h"

#include "srv_client_device_script.h"

// Two pins: the P-256 leaves' key first, then the RSA leaves' key.
static uint8_t both_pins[2 * CH_SPKI_PIN_LEN];
// Two pins: one that names no key, then the P-256 leaves' key.
static uint8_t second_pin[2 * CH_SPKI_PIN_LEN];

static void pins_ready(void) {
    memcpy(both_pins, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN);
    memcpy(both_pins + CH_SPKI_PIN_LEN, clientv_leaf_rsa_pin, CH_SPKI_PIN_LEN);
    memset(second_pin, 0x77, CH_SPKI_PIN_LEN);
    memcpy(second_pin + CH_SPKI_PIN_LEN, clientv_leaf_p256_pin, CH_SPKI_PIN_LEN);
}

// The client that the last case connected, as the session reports it:
// what matched, the pin's index, and the hash of the leaf's key. The
// session authenticated a client, so it issued no ticket.
static void check_reported(uint8_t matched, size_t pin_index, const uint8_t *pin, int line) {
    ch_client_auth_info who;
    memset(&who, 0xa5, sizeof who);
    int rc = ch_client_auth(tls_public(&server), &who);
    if (rc != CH_OK || server.state != CH_ST_CONNECTED || who.matched != matched ||
        who.pin_index != pin_index || who.anchor_index != 0 ||
        memcmp(who.spki_sha256, pin, CH_SPKI_PIN_LEN) != 0 || server_wrote_after_flight() != 0) {
        failures++;
        (void)fprintf(stderr, "FAIL %s:%d: rc %d state %d matched %u pin %zu anchor %zu\n",
                      __FILE__, line, rc, (int)server.state, who.matched, who.pin_index,
                      who.anchor_index);
    }
}
#define REPORTED(matched, pin_index, pin) check_reported(matched, pin_index, pin, __LINE__)

// One refusal: the script, what the server answers and the alert it sends.
// A refused client is not reported.
static void refused(const script *s, uint8_t mode, int want_rc, uint8_t want_alert, int line) {
    int rc = run_case(s, mode);
    ch_client_auth_info who;
    if (rc != want_rc || ch_alert_sent(tls_public(&server)) != want_alert ||
        server.state != CH_ST_FAILED || ch_client_auth(tls_public(&server), &who) != CH_EINVAL) {
        failures++;
        (void)fprintf(stderr, "FAIL %s:%d: rc %d alert %u, want rc %d alert %u\n", __FILE__, line,
                      rc, ch_alert_sent(tls_public(&server)), want_rc, want_alert);
    }
}
#define REFUSED(s, mode, rc, alert) refused(s, mode, rc, alert, __LINE__)

// The CertificateRequest of each shape of the arm, byte for byte: an
// empty context and signature_algorithms over the scheme of the CA key's
// algorithm, or over each scheme of the object where the server holds a
// pin, with mldsa87 first in a host object (docs/decisions.md 297). This
// tree's client parser takes each one.
static void check_request(const script *s, const uint8_t *want, size_t want_len, int line) {
    uint8_t offered = 0;
    uint8_t alert = 0;
    int rc = run_case(s, CH_CLIENT_AUTH_OPTIONAL);
    if (rc != CH_OK || request_len != want_len || memcmp(request, want, want_len) != 0 ||
        hsp_parse_certificate_request(request + 4, request_len - 4, &offered, &alert) != CH_OK) {
        failures++;
        (void)fprintf(stderr, "FAIL %s:%d: rc %d, a request of %zu bytes\n", __FILE__, line, rc,
                      request_len);
    }
}

static void test_request_bytes(void) {
    static const uint8_t p256_alone[] = {0x0d, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x08, 0x00,
                                         0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03};
    static const uint8_t rsa_alone[] = {0x0d, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x08, 0x00,
                                        0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04};
#ifdef CH_SIGN_MLDSA
    static const uint8_t both[] = {0x0d, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x0c, 0x00, 0x0d, 0x00,
                                   0x08, 0x00, 0x06, 0x09, 0x06, 0x04, 0x03, 0x08, 0x04};
#else
    static const uint8_t both[] = {0x0d, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x0a, 0x00, 0x0d,
                                   0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04};
#endif
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    check_request(&s, p256_alone, sizeof p256_alone, __LINE__);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    check_request(&s, rsa_alone, sizeof rsa_alone, __LINE__);
    // A pin names a key of either algorithm, beside a CA key too.
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, clientv_leaf_p256_pin, 1);
    check_request(&s, both, sizeof both, __LINE__);
    s = under_ca_key(CH_CLIENT_CA_RSA_PSS);
    s.pins = clientv_leaf_p256_pin;
    s.pin_count = 1;
    check_request(&s, both, sizeof both, __LINE__);
    // A server that asks for nothing sends no request.
    memset(&s, 0, sizeof s);
    CHECK(run_case(&s, CH_CLIENT_AUTH_NONE) == CH_OK && request_len == 0);
}

// A chain under the key of the clients' CA: the leaf alone, the leaf with
// the one intermediate that signed it, and a leaf at the entry cap.
static void test_ca_key(uint8_t algorithm, uint8_t mode) {
    int p256 = algorithm == CH_CLIENT_CA_ECDSA_P256;
    const uint8_t *pin = p256 ? clientv_leaf_p256_pin : clientv_leaf_rsa_pin;
    script s = under_ca_key(algorithm);
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_CA_KEY, 0, pin);

    s.cert_count = 2;
    if (p256) {
        s.certs[0] = (script_cert){clientv_leaf_via_int_p256, sizeof clientv_leaf_via_int_p256};
        s.certs[1] = (script_cert){clientv_int_p256, sizeof clientv_int_p256};
    } else {
        s.certs[0] = (script_cert){clientv_leaf_via_int_rsa, sizeof clientv_leaf_via_int_rsa};
        s.certs[1] = (script_cert){clientv_int_rsa, sizeof clientv_int_rsa};
    }
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_CA_KEY, 0, pin);
    // The intermediate signed that leaf, so alone it reaches no CA key.
    s.cert_count = 1;
    REFUSED(&s, mode, CH_EAUTH, ALERT_UNKNOWN_CA);

    s = under_ca_key(algorithm);
    s.certs[0] = p256 ? (script_cert){clientv_leaf_cap_p256, sizeof clientv_leaf_cap_p256}
                      : (script_cert){clientv_leaf_cap_rsa, sizeof clientv_leaf_cap_rsa};
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_CA_KEY, 0, pin);
}

// A pin names the key of the leaf: the session reports the pin's index,
// and the pin vouches for a leaf that the CA verifier refuses.
static void test_pins(uint8_t mode) {
    script s = under_pins(CH_CLIENT_CA_ECDSA_P256, both_pins, 2);
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 0, clientv_leaf_p256_pin);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 1, clientv_leaf_rsa_pin);
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, second_pin, 2);
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 1, clientv_leaf_p256_pin);
    // The first of two pins that hold one key is the one reported.
    static uint8_t twice[2 * CH_SPKI_PIN_LEN];
    memcpy(twice, clientv_leaf_rsa_pin, CH_SPKI_PIN_LEN);
    memcpy(twice + CH_SPKI_PIN_LEN, clientv_leaf_rsa_pin, CH_SPKI_PIN_LEN);
    s = under_pins(CH_CLIENT_CA_RSA_PSS, twice, 2);
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 0, clientv_leaf_rsa_pin);

    // A certificate for a server, which holds the pinned key: a pin checks
    // the key alone. What follows the leaf in the list is not read.
    static const uint8_t not_a_certificate[4] = {0x30, 0x02, 0x05, 0x00};
    s = under_pins(CH_CLIENT_CA_ECDSA_P256, clientv_leaf_p256_pin, 1);
    s.certs[0] = (script_cert){clientv_leaf_server_p256, sizeof clientv_leaf_server_p256};
    s.certs[1] = (script_cert){not_a_certificate, sizeof not_a_certificate};
    s.certs[2] = (script_cert){clientv_int_rsa, sizeof clientv_int_rsa};
    s.cert_count = 3;
    CHECK(run_case(&s, mode) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 0, clientv_leaf_p256_pin);
}

// A server that names a CA key and pins takes a client either way, and
// compares the pins first.
static void test_ca_key_and_pins(void) {
    // The CA key's algorithm is P-256, and the pin names the RSA key.
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.pins = clientv_leaf_rsa_pin;
    s.pin_count = 1;
    CHECK(run_case(&s, CH_CLIENT_AUTH_REQUIRED) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_CA_KEY, 0, clientv_leaf_p256_pin);
    script rsa = presenting(CH_CLIENT_CA_RSA_PSS);
    rsa.ca_key = s.ca_key;
    rsa.ca_key_len = s.ca_key_len;
    rsa.ca_algorithm = s.ca_algorithm;
    rsa.pins = s.pins;
    rsa.pin_count = s.pin_count;
    CHECK(run_case(&rsa, CH_CLIENT_AUTH_REQUIRED) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 0, clientv_leaf_rsa_pin);
    // A leaf that verifies under the CA key and that a pin names.
    s.pins = second_pin;
    s.pin_count = 2;
    CHECK(run_case(&s, CH_CLIENT_AUTH_REQUIRED) == CH_OK);
    REPORTED(CH_CLIENT_MATCHED_PIN, 1, clientv_leaf_p256_pin);
    // No pin names the key, and the CA verifier refuses the certificate.
    s.pins = clientv_leaf_rsa_pin;
    s.pin_count = 1;
    s.certs[0] = (script_cert){clientv_leaf_server_p256, sizeof clientv_leaf_server_p256};
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
}

// A client with no certificate: a server that asks and does not require
// takes it, reports no client and issues a ticket. One that requires
// ends the handshake with certificate_required. The second client is this
// tree's own, which answers a request with an empty Certificate.
static void test_none_presented(void) {
    script s = under_ca_key(CH_CLIENT_CA_ECDSA_P256);
    s.cert_count = 0;
    s.send_verify = 0;
    ch_client_auth_info who;
    for (int own = 0; own <= 1; own++) {
        s.own_answer = own;
        s.send_certificate = !own;
        memset(&who, 0xa5, sizeof who);
        CHECK(run_case(&s, CH_CLIENT_AUTH_OPTIONAL) == CH_OK && server.state == CH_ST_CONNECTED);
        CHECK(ch_client_auth(tls_public(&server), &who) == CH_EINVAL);
        CHECK(who.spki_sha256[0] == 0xa5 && who.matched == 0xa5);
        CHECK(server_wrote_after_flight() == 1);
        REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_CERTIFICATE_REQUIRED);
    }
    s = under_pins(CH_CLIENT_CA_RSA_PSS, both_pins, 2);
    s.cert_count = 0;
    s.send_verify = 0;
    CHECK(run_case(&s, CH_CLIENT_AUTH_OPTIONAL) == CH_OK && server_wrote_after_flight() == 1);
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_CERTIFICATE_REQUIRED);
}

#include "srv_client_device_refusal_tests.h"

#include "srv_client_device_config_tests.h"

int main(void) {
    CHECK(client_keys_ready());
    pins_ready();
    test_request_bytes();
    test_ca_key(CH_CLIENT_CA_ECDSA_P256, CH_CLIENT_AUTH_OPTIONAL);
    test_ca_key(CH_CLIENT_CA_ECDSA_P256, CH_CLIENT_AUTH_REQUIRED);
    test_ca_key(CH_CLIENT_CA_RSA_PSS, CH_CLIENT_AUTH_REQUIRED);
    test_pins(CH_CLIENT_AUTH_OPTIONAL);
    test_pins(CH_CLIENT_AUTH_REQUIRED);
    test_ca_key_and_pins();
    test_none_presented();
    test_chain_refusals();
    test_chain_framing();
    test_pin_refusals();
    test_certificate_verify();
    test_certificate_messages();
    test_configurations();
    if (failures == 0) {
        (void)printf("srv_client_device: a server asked for a certificate under a CA key, under"
                     " pins and under both, took each client's chain and signature, reported what"
                     " matched, and refused each client it must refuse\n");
    }
    return failures != 0;
}
