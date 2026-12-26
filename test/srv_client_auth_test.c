// A server that asks its client for a certificate (srv_client_auth.c,
// docs/decisions.md 257), over the blocking transport of a ROLE=both
// TRUST=webpki object: ch_srv_accept against a client this file scripts.
//
// This tree's client presents no certificate yet, so the client here is
// the client's own flight handlers up to the server's Finished, and then
// messages this file builds: a Certificate that carries the r2 corpus
// chain, a CertificateVerify signed with that chain's leaf key, and the
// Finished. A script names what the client sends, so each case sends one
// thing the server must take or refuse.
//
// The client's application secrets are not the server's here:
// hsf_complete derives them from the transcript it meets, which holds the
// client's two messages, where RFC 9846 §7.1 takes the transcript through
// the server's Finished. The Finished itself is right, and no case moves
// application data.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_auth.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_record.h"
#include "p256_sign.h"
#include "rand.h"
#include "record.h"
#include "session_convert.h"
#include "session_report.h"
#include "srv.h"
#include "srv_message.h"
#include "tls.h"
#include "transcript.h"

#include "test_clock.h"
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

#include "webpki_r2_chain.h"

#include "srv_client_auth_script.h"

// The CertificateRequest this server sends on the host arm, byte for
// byte: an empty context and signature_algorithms over the five schemes.
// The builder writes the caller's schemes in the caller's order, from 1
// to SRV_CERTIFICATE_REQUEST_SCHEMES_MAX of them.
static void test_request_bytes(void) {
    static const uint8_t want[SRV_CERTIFICATE_REQUEST_MAX] = {
        0x0d, 0x00, 0x00, 0x13, 0x00, 0x00, 0x10, 0x00, 0x0d, 0x00, 0x0c, 0x00,
        0x0a, 0x08, 0x04, 0x04, 0x03, 0x05, 0x03, 0x04, 0x01, 0x05, 0x01};
    static const uint16_t five[6] = {0x0804, 0x0403, 0x0503, 0x0401, 0x0501, 0x0806};
    static const uint8_t want_one[SRV_CERTIFICATE_REQUEST_LEN(1)] = {
        0x0d, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04};
    // Space for six schemes, so the count alone refuses the sixth.
    uint8_t got[SRV_CERTIFICATE_REQUEST_LEN(6)];
    CHECK(srv_build_certificate_request(got, sizeof got, five, 5) == sizeof want);
    CHECK(memcmp(got, want, sizeof want) == 0);
    CHECK(srv_build_certificate_request(got, sizeof want, five, 5) == sizeof want);
    CHECK(srv_build_certificate_request(got, sizeof want - 1, five, 5) == 0);
    CHECK(srv_build_certificate_request(got, sizeof got, five, 1) == sizeof want_one);
    CHECK(memcmp(got, want_one, sizeof want_one) == 0);
    CHECK(srv_build_certificate_request(got, sizeof want_one - 1, five, 1) == 0);
    // No scheme, and one more than the request holds.
    CHECK(srv_build_certificate_request(got, sizeof got, five, 0) == 0);
    CHECK(srv_build_certificate_request(got, sizeof got, five, 6) == 0);
    // The server sent those bytes, and none where it asks for nothing.
    script s = presenting();
    CHECK(run_case(&s, CH_CLIENT_AUTH_OPTIONAL) == CH_OK);
    CHECK(request_len == sizeof want && memcmp(request, want, sizeof want) == 0);
}

// A client that presents the r2 chain and signs with its key: the server
// reports the anchor and the key's hash, hands over the path, and issues
// no ticket.
static void test_presented(uint8_t mode) {
    script s = presenting();
    CHECK(run_case(&s, mode) == CH_OK && server.state == CH_ST_CONNECTED);
    ch_client_auth_info who;
    memset(&who, 0xa5, sizeof who);
    CHECK(ch_client_auth(tls_public(&server), &who) == CH_OK);
    CHECK(who.anchor_index == 1);
    // An anchor matched, so the report names no pin (session_report.h).
    CHECK(who.matched == CH_CLIENT_MATCHED_ANCHOR && who.pin_index == 0);
    uint8_t want[SHA256_LEN];
    r2_leaf_key_hash(want);
    CHECK(memcmp(who.spki_sha256, want, sizeof want) == 0);
    const uint8_t *der = NULL;
    size_t der_len = 0;
    CHECK(ch_peer_certificate(tls_public(&server), 0, &der, &der_len) == CH_OK);
    CHECK(der_len == r2_chain[0].len && memcmp(der, r2_chain[0].der, der_len) == 0);
    CHECK(ch_peer_certificate(tls_public(&server), 1, &der, &der_len) == CH_OK);
    CHECK(der_len == r2_chain[1].len && memcmp(der, r2_chain[1].der, der_len) == 0);
    CHECK(ch_peer_certificate(tls_public(&server), 2, &der, &der_len) == CH_EINVAL);
    CHECK(ch_client_auth(tls_public(&server), NULL) == CH_EINVAL);
    // The r2 leaf's key is P-256 (docs/decisions.md 282).
    CHECK(ch_peer_scheme(tls_public(&server)) == CH_SCHEME_ECDSA_SECP256R1_SHA256);
    // The session authenticated a client, so it issued no ticket.
    CHECK(server_wrote_after_flight() == 0);
}

// A client with no certificate: a server that asks and does not require
// takes it, reports no client and issues a ticket. One that requires
// ends the handshake with certificate_required.
static void test_none_presented(void) {
    script s = presenting();
    s.list_len = 0;
    s.send_verify = 0;
    CHECK(run_case(&s, CH_CLIENT_AUTH_OPTIONAL) == CH_OK && server.state == CH_ST_CONNECTED);
    ch_client_auth_info who;
    memset(&who, 0xa5, sizeof who);
    CHECK(ch_client_auth(tls_public(&server), &who) == CH_EINVAL);
    CHECK(who.spki_sha256[0] == 0xa5);
    const uint8_t *der = NULL;
    size_t der_len = 0;
    CHECK(ch_peer_certificate(tls_public(&server), 0, &der, &der_len) == CH_EINVAL);
    CHECK(ch_peer_scheme(tls_public(&server)) == 0);
    CHECK(server_wrote_after_flight() == 1);
    // The buffer held the last client's path, and this client presented
    // none: the server's buffer then holds no certificate.
    script before = presenting();
    CHECK(run_case(&before, CH_CLIENT_AUTH_OPTIONAL) == CH_OK);
    CHECK(ch_peer_certificate(tls_public(&server), 0, &der, &der_len) == CH_OK);
    s.keep_buffer = 1;
    CHECK(run_case(&s, CH_CLIENT_AUTH_OPTIONAL) == CH_OK);
    CHECK(ch_peer_certificate(tls_public(&server), 0, &der, &der_len) == CH_EINVAL);
    s.keep_buffer = 0;

    CHECK(run_case(&s, CH_CLIENT_AUTH_REQUIRED) == CH_EAUTH && server.state == CH_ST_FAILED);
    CHECK(ch_alert_sent(tls_public(&server)) == ALERT_CERTIFICATE_REQUIRED);
    CHECK(ch_client_auth(tls_public(&server), &who) == CH_EINVAL);
}

// One refusal: the script, what the server answers and the alert it sends.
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

// The client's CertificateVerify: a signature that does not verify, a
// scheme the leaf's key cannot produce, one this server did not list, and
// none at all.
static void test_certificate_verify(void) {
    script s = presenting();
    s.flip_signature = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    CHECK(ch_peer_scheme(tls_public(&server)) == 0);
    s = presenting();
    s.scheme = SIGALG_RSA_PSS_RSAE_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_ILLEGAL_PARAMETER);
    CHECK(ch_peer_scheme(tls_public(&server)) == 0);
    s.scheme = SIGALG_RSA_PKCS1_SHA256;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_HANDSHAKE_FAILURE);
    // A Finished where the CertificateVerify belongs: the client showed a
    // certificate and did not prove it holds the key.
    s = presenting();
    s.send_verify = 0;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    // The signature covers the transcript: one made over another content
    // fails, here the content of the server's direction.
    s = presenting();
    s.server_context = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    // A chain and a signature that verify, and a Finished that does not:
    // the session is not connected, so it reports no client.
    s = presenting();
    s.flip_finished = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_DECRYPT_ERROR);
    CHECK(server.client_certified == 1);
    CHECK(ch_peer_scheme(tls_public(&server)) == CH_SCHEME_ECDSA_SECP256R1_SHA256);
}

// The client's Certificate: absent, with a context, and with a chain the
// walk refuses for its anchor, its dates or its purpose.
static void test_certificate(void) {
    script s = presenting();
    s.send_certificate = 0;
    s.send_verify = 0;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
    s = presenting();
    s.context_len = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_ILLEGAL_PARAMETER);
    s = presenting();
    s.list_extra = 1;
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EPROTO, ALERT_DECODE_ERROR);
    // Another root's anchors, a clock past the leaf's notAfter, and a leaf
    // whose purposes lack id-kp-clientAuth.
    s = presenting();
    s.other_anchors = 1;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_UNKNOWN_CA);
    s = presenting();
    s.clock_add = (uint64_t)400 * 86400;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_CERTIFICATE_EXPIRED);
    s = presenting();
    s.drop_client_purpose = 1;
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EPROTO, ALERT_UNSUPPORTED_CERTIFICATE);
    // A server that asks for nothing takes no Certificate.
    s = presenting();
    REFUSED(&s, CH_CLIENT_AUTH_NONE, CH_EPROTO, ALERT_UNEXPECTED_MESSAGE);
}

// The configurations every init call refuses, and the ones beside them
// that it takes.
static void test_configurations(void) {
    ch_cfg cfg;
    static ch_tls_priv refused_session;
    server_config(&cfg, CH_CLIENT_AUTH_OPTIONAL, 0);
    cfg.recv = read_to_server;
    memset(&to_server, 0, sizeof to_server);
#define REFUSES(change)                                                                            \
    do {                                                                                           \
        ch_cfg changed = cfg;                                                                      \
        change;                                                                                    \
        CHECK(ch_srv_accept(tls_public(&refused_session), &changed) == CH_EINVAL);                 \
    } while (0)
    REFUSES(changed.srv.client_auth = 3);
    REFUSES(changed.srv.client_anchors = NULL);
    REFUSES(changed.srv.client_anchor_count = 0);
    REFUSES(changed.now_seconds = NULL);
    REFUSES(test_clock_set(&changed, test_server_seconds(), 0));
    REFUSES(changed.peer_chain_cap = changed.buf_len - 1);
    REFUSES(changed.peer_chain = NULL);
    REFUSES(client_anchor_set[0].name_len = 0);
    server_config(&cfg, CH_CLIENT_AUTH_OPTIONAL, 0);
    cfg.recv = read_to_server;
    REFUSES(client_anchor_set[1].spki = NULL);
    server_config(&cfg, CH_CLIENT_AUTH_OPTIONAL, 0);
    cfg.recv = read_to_server;
    // A certificate's length without its pointer (webpki_cfg.h).
    REFUSES(client_anchor_set[1].certificate_len = 1);
    server_config(&cfg, CH_CLIENT_AUTH_OPTIONAL, 0);
    cfg.recv = read_to_server;
    // A client's chain keeps its rules: no anchor of the server holds a
    // flag (docs/decisions.md 296).
    REFUSES(client_anchor_set[1].flags = CH_ANCHOR_RFC5280);
    // A server that asks for nothing sets no anchor and no buffer.
    server_config(&cfg, CH_CLIENT_AUTH_NONE, 0);
    cfg.recv = read_to_server;
    REFUSES(changed.srv.client_anchors = client_anchor_set);
    REFUSES(changed.srv.client_anchor_count = 1);
    REFUSES(changed.peer_chain = buffer);
    REFUSES(changed.peer_chain_cap = sizeof buffer);
#undef REFUSES
    // Each configuration above differs in one field from one the server
    // takes: with nothing to read it fails as a connection that ended.
    CHECK(ch_srv_accept(tls_public(&refused_session), &cfg) != CH_EINVAL);
    server_config(&cfg, CH_CLIENT_AUTH_REQUIRED, 0);
    cfg.recv = read_to_server;
    cfg.peer_chain = NULL;
    cfg.peer_chain_cap = 0;
    CHECK(ch_srv_accept(tls_public(&refused_session), &cfg) != CH_EINVAL);
}

#include "srv_client_auth_crl_tests.h"

int main(void) {
    CHECK(r2_identity_ready());
    test_request_bytes();
    test_presented(CH_CLIENT_AUTH_OPTIONAL);
    test_presented(CH_CLIENT_AUTH_REQUIRED);
    test_none_presented();
    test_certificate_verify();
    test_certificate();
    test_configurations();
    test_crl_verdicts();
    test_crl_configurations();
    if (failures == 0) {
        (void)printf("srv_client_auth: a server asked for a certificate, took a client's chain and"
                     " signature, reported the client, and refused each client it must refuse\n");
    }
    return failures != 0;
}
