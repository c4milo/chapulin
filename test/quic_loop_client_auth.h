// A QUIC server that asks its client for a certificate (docs/decisions.md
// 254). Included by test/quic_loop_test.c, whose sessions, configurations
// and CRYPTO sink it uses, after test/quic_loop_webpki.h.
//
// This tree's client presents no certificate yet, so two clients run
// here. The first is the real one, which refuses the request: its case
// ends where the server waits for a Certificate. The second is scripted.
// A QUIC stack hands the server each handshake message as plain CRYPTO
// bytes, so the script needs no record key. It builds the client's
// Certificate over the r2 corpus chain, signs the CertificateVerify with
// that chain's leaf key, and computes the Finished. It reads each
// transcript hash and the client's handshake secret from the server's own
// session, which holds the values a correct client holds at that point.
// test/srv_client_auth_test.c is the test whose client keeps its own.
#ifndef CH_TEST_QUIC_LOOP_CLIENT_AUTH_H
#define CH_TEST_QUIC_LOOP_CLIENT_AUTH_H

#include "handshake_auth.h"
#include "keysched.h"
#include "p256_sign.h"
#include "session_report.h"

#define QUIC_CLIENT_MESSAGE_MAX 2048

static ch_trust_anchor quic_client_anchors[1];
static uint8_t quic_client_room[sizeof server_buf];

// The server of quic_loop_webpki.h, which asks its clients for a
// certificate under mode. Its clock reads the instant the r2 chain is
// valid at, because the walk judges the client's chain there.
static void asking_server(ch_cfg *scfg, uint8_t mode) {
    const webpki_corpus_anchor *root = &webpki_corpus_anchors_root_p384[0];
    webpki_server(scfg, ticket_key);
    test_clock_set(scfg, test_server_seconds(), r2_row()->now_seconds);
    quic_client_anchors[0] =
        (ch_trust_anchor){root->name, root->name_len, root->spki, root->spki_len};
    scfg->srv.client_auth = mode;
    scfg->srv.client_anchors = quic_client_anchors;
    scfg->srv.client_anchor_count = 1;
    scfg->peer_chain = quic_client_room;
    scfg->peer_chain_cap = sizeof quic_client_room;
}

// The real client's hello, and the server's flight after it. Returns 1
// when the server took the hello.
static int open_handshake(const ch_cfg *ccfg, const ch_cfg *scfg) {
    static uint8_t buf[4096];
    size_t n = 0;
    memset(&from_server, 0, sizeof from_server);
    return ch_quic_init(quic_public(&client), ccfg) == CH_OK &&
           ch_srv_quic_init(quic_public(&server), scfg) == CH_OK &&
           ch_quic_crypto_out(quic_public(&client), CH_LEVEL_INITIAL, buf, sizeof buf, &n) ==
               CH_OK &&
           ch_srv_quic_crypto_in(quic_public(&server), CH_LEVEL_INITIAL, buf, n) == CH_OK;
}

static int to_asking_server(const uint8_t *msg, size_t n) {
    return ch_srv_quic_crypto_in(quic_public(&server), CH_LEVEL_HANDSHAKE, msg, n);
}

// The client's Certificate (RFC 9846 §4.5.1): an empty context, then the
// first list_len bytes of the r2 list, which is all of it or none.
static int send_client_certificate(size_t list_len) {
    static uint8_t msg[QUIC_CLIENT_MESSAGE_MAX];
    wbuf w;
    wb_init(&w, msg, sizeof msg);
    wb_u8(&w, HS_CERTIFICATE);
    size_t body = wb_mark(&w, 3);
    wb_u8(&w, 0);
    size_t list = wb_mark(&w, 3);
    // The list follows the handshake header, the context and its own
    // length in the corpus message: 8 bytes.
    wb_bytes(&w, webpki_corpus_message_r2 + 8, list_len);
    wb_patch24(&w, list);
    wb_patch24(&w, body);
    CHECK(!w.err);
    return to_asking_server(msg, w.len);
}

// The client's CertificateVerify (RFC 9846 §4.5.2): the r2 leaf key's
// signature over the transcript through the client's Certificate.
static int send_client_certificate_verify(void) {
    uint8_t hash[HKDF_HASH_MAX];
    uint8_t digest[SHA384_LEN];
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    uint8_t msg[8 + P256_SIG_MAX];
    (void)hsr_transcript_hash(&server.hs, server.t.hash_len, hash);
    hsa_hash_client_signed_content(SIGALG_ECDSA_P256_SHA256, hash, server.t.hash_len, digest);
    CHECK(p256_sign(TEST_WIDEMUL, webpki_corpus_server_priv, digest, sig, sizeof sig, &sig_len) ==
          1);
    wbuf w;
    wb_init(&w, msg, sizeof msg);
    wb_u8(&w, HS_CERTIFICATE_VERIFY);
    size_t body = wb_mark(&w, 3);
    wb_u16(&w, SIGALG_ECDSA_P256_SHA256);
    wb_u16(&w, (uint16_t)sig_len);
    wb_bytes(&w, sig, sig_len);
    wb_patch24(&w, body);
    CHECK(!w.err);
    return to_asking_server(msg, w.len);
}

// The client's Finished (RFC 9846 §4.5.3) over the transcript the server
// holds, under the client's handshake secret.
static int send_client_finished(void) {
    size_t hash_len = server.t.hash_len;
    uint8_t hash[HKDF_HASH_MAX];
    uint8_t msg[4 + HKDF_HASH_MAX];
    (void)hsr_transcript_hash(&server.hs, hash_len, hash);
    msg[0] = HS_FINISHED;
    msg[1] = 0;
    msg[2] = 0;
    msg[3] = (uint8_t)hash_len;
    ks_verify_data(hash_len, server.hs.c_hs, hash, msg + 4);
    return to_asking_server(msg, 4 + hash_len);
}

static size_t r2_list_bytes(void) {
    return sizeof webpki_corpus_message_r2 - 8;
}

// The server died with alert as its QUIC error (RFC 9001 §4.8) and
// reports no client.
static void check_server_refused(uint8_t alert) {
    ch_client_auth_info who;
    CHECK(ch_quic_state(quic_public(&server)) == CH_ST_FAILED);
    CHECK(ch_quic_error_code(quic_public(&server)) == 0x0100U + alert);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_EINVAL);
}

// A client that presents the r2 chain and proves its key: each step of
// the driver, the report, and no ticket.
static void test_quic_client_presents(uint8_t mode) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;
    const uint8_t *der = NULL;
    size_t der_len = 0;
    asking_server(&scfg, mode);
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    CHECK(open_handshake(&ccfg, &scfg));
    CHECK(server.step == SQ_STEP_AWAIT_CLIENT_CERTIFICATE);
    CHECK(send_client_certificate(r2_list_bytes()) == CH_OK);
    CHECK(server.step == SQ_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_EINVAL);
    CHECK(send_client_certificate_verify() == CH_OK);
    CHECK(server.step == SQ_STEP_AWAIT_CLIENT_FINISHED);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_EINVAL);
    CHECK(send_client_finished() == CH_OK);
    CHECK(ch_quic_state(quic_public(&server)) == CH_ST_CONNECTED);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_OK);
    CHECK(who.anchor_index == 0);
    CHECK(ch_peer_certificate(ch_quic_tls(quic_public(&server)), 0, &der, &der_len) == CH_OK);
    CHECK(der_len == r2_chain[0].len && memcmp(der, r2_chain[0].der, der_len) == 0);
    // No NewSessionTicket after a client certificate.
    CHECK(from_server.len[CH_LEVEL_APPLICATION] == 0);
}

static void test_quic_client_auth(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;

    // The real client refuses the request, and the server waits for a
    // Certificate that does not come.
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    CHECK(!run_quic(&ccfg, &scfg));
    CHECK(server.step == SQ_STEP_AWAIT_CLIENT_CERTIFICATE);
    CHECK(ch_quic_state(quic_public(&client)) == CH_ST_FAILED);
    CHECK(ch_quic_error_code(quic_public(&client)) == 0x0100U + ALERT_HANDSHAKE_FAILURE);
    CHECK(ch_quic_state(quic_public(&server)) != CH_ST_CONNECTED);

    test_quic_client_presents(CH_CLIENT_AUTH_REQUIRED);
    test_quic_client_presents(CH_CLIENT_AUTH_OPTIONAL);

    // An empty list. A server that asks and does not require goes on to
    // the Finished, reports no client, and issues its ticket.
    asking_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    CHECK(open_handshake(&ccfg, &scfg));
    CHECK(send_client_certificate(0) == CH_OK);
    CHECK(server.step == SQ_STEP_AWAIT_CLIENT_FINISHED);
    CHECK(send_client_finished() == CH_OK);
    CHECK(ch_quic_state(quic_public(&server)) == CH_ST_CONNECTED);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_EINVAL);
    CHECK(from_server.len[CH_LEVEL_APPLICATION] != 0);
    // A server that requires one ends the connection.
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    CHECK(open_handshake(&ccfg, &scfg));
    CHECK(send_client_certificate(0) == CH_EAUTH);
    check_server_refused(ALERT_CERTIFICATE_REQUIRED);

    // A Finished where the Certificate belongs, and one where the
    // CertificateVerify belongs: the client proved nothing.
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    CHECK(open_handshake(&ccfg, &scfg));
    CHECK(send_client_finished() == CH_EPROTO);
    check_server_refused(ALERT_UNEXPECTED_MESSAGE);
    asking_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    CHECK(open_handshake(&ccfg, &scfg));
    CHECK(send_client_certificate(r2_list_bytes()) == CH_OK);
    CHECK(send_client_finished() == CH_EPROTO);
    check_server_refused(ALERT_UNEXPECTED_MESSAGE);

    // No clock, no question, as over TCP.
    asking_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    scfg.now_seconds = NULL;
    CHECK(ch_srv_quic_init(quic_public(&server), &scfg) == CH_EINVAL);
}

#endif
