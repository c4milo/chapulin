// A QUIC server that asks its client for a certificate (docs/decisions.md
// 257). Included by test/quic_loop_test.c, whose sessions, configurations
// and CRYPTO sink it uses, after test/quic_loop_webpki.h.
//
// Two clients run here. The first is the real one, which answers the
// request with an empty Certificate (RFC 9846 §4.5.1) when it has no
// slot, and presents the r2 chain through client_crypto_sink when it has
// one. The second is scripted, so a row can stop the flight at each step.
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
        (ch_trust_anchor){root->name, root->name_len, root->spki, root->spki_len, NULL, 0};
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

// A second CertificateRequest where the server's Certificate belongs. The
// server's Handshake bytes are its messages in the clear (RFC 9001
// §4.1.3), so the test copies the request it finds after the
// EncryptedExtensions over the Certificate that follows it, and hands the
// client that flight. The client takes one request and refuses the second
// with unexpected_message. A client that took the second would read the
// CertificateVerify next with no Certificate behind it. Only the
// non-blocking drivers can meet this: the blocking one reads a Certificate
// after a request.
static void test_quic_second_request(void) {
    static uint8_t flight[sizeof from_server.bytes[0]];
    ch_cfg scfg;
    ch_cfg ccfg;
    asking_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    const uint8_t *hs = from_server.bytes[CH_LEVEL_HANDSHAKE];
    int opened = open_handshake(&ccfg, &scfg);
    size_t hs_len = from_server.len[CH_LEVEL_HANDSHAKE];
    size_t ee_len = hs_len > 4 ? 4 + ((size_t)hs[1] << 16 | (size_t)hs[2] << 8 | hs[3]) : hs_len;
    size_t cr_len =
        ee_len + 4 < hs_len
            ? 4 + ((size_t)hs[ee_len + 1] << 16 | (size_t)hs[ee_len + 2] << 8 | hs[ee_len + 3])
            : 0;
    int found = opened && hs[0] == HS_ENCRYPTED_EXTENSIONS && cr_len > 0 &&
                hs[ee_len] == HS_CERTIFICATE_REQUEST && hs_len + cr_len <= sizeof flight;
    CHECK(found);
    if (!found) {
        return;
    }
    // The Certificate after the request, which the copy replaces.
    size_t cert_at = ee_len + cr_len;
    size_t cert_len =
        4 + ((size_t)hs[cert_at + 1] << 16 | (size_t)hs[cert_at + 2] << 8 | hs[cert_at + 3]);
    CHECK(hs[cert_at] == HS_CERTIFICATE && cert_at + cert_len <= hs_len);
    memcpy(flight, hs, cert_at);
    memcpy(flight + cert_at, hs + ee_len, cr_len);
    memcpy(flight + cert_at + cr_len, hs + cert_at + cert_len, hs_len - cert_at - cert_len);
    size_t flight_len = hs_len - cert_len + cr_len;
    CHECK(ch_quic_crypto_in(quic_public(&client), CH_LEVEL_INITIAL,
                            from_server.bytes[CH_LEVEL_INITIAL],
                            from_server.len[CH_LEVEL_INITIAL]) == CH_OK);
    CHECK(ch_quic_crypto_in(quic_public(&client), CH_LEVEL_HANDSHAKE, flight, flight_len) ==
          CH_EPROTO);
    CHECK(ch_quic_error_code(quic_public(&client)) == 0x0100U + ALERT_UNEXPECTED_MESSAGE);
}

// The sink of the real client's Certificate and CertificateVerify
// (webpki_cfg.h, docs/decisions.md 257).
static struct {
    uint8_t bytes[4096];
    size_t len;
    int refuse;
} client_pushed;

static int client_crypto_sink(void *io, uint8_t level, const uint8_t *p, size_t n) {
    (void)io;
    if (client_pushed.refuse || level != CH_LEVEL_HANDSHAKE ||
        client_pushed.len + n > sizeof client_pushed.bytes) {
        return -1;
    }
    memcpy(client_pushed.bytes + client_pushed.len, p, n);
    client_pushed.len += n;
    return 0;
}

// The real client with the r2 chain and its leaf key in its ECDSA slot.
static void presenting_client(ch_cfg *ccfg) {
    webpki_client(ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    CHECK(r2_identity(&ccfg->client_ecdsa_p256));
    ccfg->on_crypto_out = client_crypto_sink;
}

// A handshake whose client presents: after the server's flight, the
// server takes what the client pushed and then what ch_quic_crypto_out
// hands over, both at the Handshake level, in that order. Returns 1 when
// both ends connected.
static int run_presenting(const ch_cfg *ccfg, const ch_cfg *scfg) {
    static uint8_t buf[4096];
    size_t n = 0;
    client_pushed.len = 0;
    if (!open_handshake(ccfg, scfg) ||
        ch_quic_crypto_in(quic_public(&client), CH_LEVEL_INITIAL,
                          from_server.bytes[CH_LEVEL_INITIAL],
                          from_server.len[CH_LEVEL_INITIAL]) != CH_OK ||
        ch_quic_crypto_in(quic_public(&client), CH_LEVEL_HANDSHAKE,
                          from_server.bytes[CH_LEVEL_HANDSHAKE],
                          from_server.len[CH_LEVEL_HANDSHAKE]) != CH_OK) {
        return 0;
    }
    if (to_asking_server(client_pushed.bytes, client_pushed.len) != CH_OK ||
        ch_quic_crypto_out(quic_public(&client), CH_LEVEL_HANDSHAKE, buf, sizeof buf, &n) !=
            CH_OK ||
        to_asking_server(buf, n) != CH_OK) {
        return 0;
    }
    return ch_quic_state(quic_public(&client)) == CH_ST_CONNECTED &&
           ch_quic_state(quic_public(&server)) == CH_ST_CONNECTED;
}

// The real client presents the r2 chain and signs, through its sink, and
// a sink that refuses fails it with internal_error as its QUIC error.
static void test_quic_real_client_presents(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    presenting_client(&ccfg);
    CHECK(run_presenting(&ccfg, &scfg));
    CHECK(client_pushed.len > 0 && client_pushed.bytes[0] == HS_CERTIFICATE);
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_OK);
    CHECK(who.anchor_index == 0 && from_server.len[CH_LEVEL_APPLICATION] == 0);
    // Each end signed with an r2 leaf's P-256 key, so each reports that
    // scheme of the other (docs/decisions.md 282).
    CHECK(ch_peer_scheme(ch_quic_tls(quic_public(&server))) == CH_SCHEME_ECDSA_SECP256R1_SHA256);
    CHECK(ch_peer_scheme(ch_quic_tls(quic_public(&client))) == CH_SCHEME_ECDSA_SECP256R1_SHA256);

    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    presenting_client(&ccfg);
    client_pushed.refuse = 1;
    CHECK(!run_presenting(&ccfg, &scfg));
    CHECK(ch_quic_state(quic_public(&client)) == CH_ST_FAILED);
    CHECK(ch_quic_error_code(quic_public(&client)) == 0x0100U + ALERT_INTERNAL_ERROR);
    client_pushed.refuse = 0;
}

// The sink rule (webpki_cfg.h): a provisioned slot needs on_crypto_out,
// on_crypto_out needs a provisioned slot, and a server takes neither.
static void test_quic_client_sink_rule(void) {
    ch_cfg cfg;
    presenting_client(&cfg);
    cfg.on_crypto_out = NULL;
    CHECK(ch_quic_init(quic_public(&client), &cfg) == CH_EINVAL);
    webpki_client(&cfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    cfg.on_crypto_out = client_crypto_sink;
    CHECK(ch_quic_init(quic_public(&client), &cfg) == CH_EINVAL);
    webpki_server(&cfg, ticket_key);
    cfg.on_crypto_out = client_crypto_sink;
    CHECK(ch_srv_quic_init(quic_public(&server), &cfg) == CH_EINVAL);
    webpki_server(&cfg, ticket_key);
    CHECK(r2_identity(&cfg.client_ecdsa_p256));
    CHECK(ch_srv_quic_init(quic_public(&server), &cfg) == CH_EINVAL);
}

// The device arm of the same question, against the same client.
#include "quic_loop_client_device.h"

static void test_quic_client_auth(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    ch_client_auth_info who;
    test_quic_client_device();

    // The real client has no certificate and answers the request with an
    // empty Certificate before its Finished. A server that requires one
    // ends the connection with certificate_required (RFC 9846 §4.5.1).
    asking_server(&scfg, CH_CLIENT_AUTH_REQUIRED);
    webpki_client(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    CHECK(!run_quic(&ccfg, &scfg));
    CHECK(ch_quic_state(quic_public(&client)) == CH_ST_CONNECTED);
    check_server_refused(ALERT_CERTIFICATE_REQUIRED);
    // One that does not require it completes, reports no client, and
    // issues its ticket, which the client takes.
    asking_server(&scfg, CH_CLIENT_AUTH_OPTIONAL);
    CHECK(run_quic(&ccfg, &scfg));
    CHECK(ch_client_auth(ch_quic_tls(quic_public(&server)), &who) == CH_EINVAL);
    take_ticket();
    test_quic_second_request();

    test_quic_client_presents(CH_CLIENT_AUTH_REQUIRED);
    test_quic_client_presents(CH_CLIENT_AUTH_OPTIONAL);
    test_quic_real_client_presents();
    test_quic_client_sink_rule();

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
