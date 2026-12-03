// This tree's TRUST=webpki tcp-nonblocking client against this tree's
// tcp-nonblocking server in one process, over the object that carries both:
// ROLE=both TRANSPORT=tcp-nonblocking TRUST=webpki. The server presents the r2
// corpus chain and signs with its leaf key (test/webpki_r2_chain.h), so
// the client runs the whole chain walk against a real server flight.
//
// It exists for the resumption offer of docs/decisions.md 55. A resuming
// webpki hello offers the certificate path beside the ticket, so the
// server may take either one:
//   - with the key that sealed the ticket it resumes: no Certificate, and
//     both ends report psk_selected;
//   - with another ticket key it cannot open the ticket, declines it, and
//     the same connection completes as a full handshake whose chain the
//     client checks as a fresh handshake does, the hostname and the
//     anchor included.
// This server answers a hello that offers no scheme and whose ticket it
// passes over with missing_extension, so a client that dropped the
// schemes from its resuming hello fails the decline rows here.
// test/webpki_loop_tickets.h holds two more ticket rows.
//
// It also runs SPKI pins alone against that chain (docs/decisions.md 65):
// a pin on the leaf's key passes with no hostname, anchor or clock, its
// ticket resumes under that pin alone, and a pin on the intermediate's
// key is refused with bad_certificate. Pins alone also take the chain
// whose leaf the walk refuses for its size, and that leaf's key verifies
// CertificateVerify. In every build it feeds the server a ClientHello
// that lists the three suites in each order (test/webpki_loop_order.h).
//
// Built at TX_RECORD=16384 as bin/webpki_loop_tx_record, it also sends
// application records of CH_TX_PT bytes each way
// (test/webpki_loop_tx_record.h, docs/decisions.md 71). Built with
// -DCH_SUITE_AES_GCM as bin/webpki_loop_aes and bin/webpki_loop_aes_extern,
// it runs each suite end to end (test/webpki_loop_suites.h), and each end
// writes across its AES-GCM write key's ceiling (test/key_limit_cases.h,
// docs/decisions.md 78). bin/webpki_loop_aes is a host object, so every
// row runs with both ends stating the AES instructions, and
// test/webpki_loop_runtime.h sets each end's ch_cfg.cpu with and without
// that bit (docs/decisions.md 81 and 89).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_message.h"
#include "rand.h"
#include "record.h"
#include "session_convert.h"
#include "srv_tcp_nonblocking.h"
#include "srv_ticket.h"
#include "tcp_nonblocking.h"
#include "tls.h"
#include "webpki_ticket.h"

#include "test_clock.h"
#include "test_cpu.h"
#include "test_read.h"
#include "test_ticket.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// A counter, not entropy: both ends draw from it, so the two key shares
// differ and a failure replays exactly.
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

#include "p256_sign_vectors.h"
#include "webpki_r2_chain.h"

static const uint8_t cookie_key[SHA256_LEN] = {7};
static const uint8_t ticket_key[CH_SRV_TICKET_KEY_LEN] = {
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80};
static const uint8_t other_ticket_key[CH_SRV_TICKET_KEY_LEN] = {
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};

// The server's clock when it issues and judges tickets.
#define LOOP_NOW 1700000000U

// The server's buffer holds the client's hello, which carries the 1216-byte hybrid share and the
// ticket, and this build's floor is larger than that hello.
_Static_assert(CH_MIN_RXBUF >= REC_HDR + CH_HELLO_MAX, "the server buffer holds any hello");
static uint8_t srv_buf[CH_MIN_RXBUF];
static uint8_t cli_buf[CH_MIN_RXBUF];

#ifdef CH_CPU_RUNTIME
// Each end's ch_cfg.cpu in a host binary: TEST_CPU unless a row of
// test/webpki_loop_runtime.h says otherwise.
static uint32_t server_cpu = TEST_CPU;
static uint32_t client_cpu = TEST_CPU;
#endif

// What the server pushed and the client has not read, and how many
// records since the handshake started. The largest handshake here, pins
// alone over the leaf_over_cert_max chain, pushes 17 records, under 8 KiB
// in all with the ticket.
static struct {
    uint8_t bytes[16384];
    size_t len;
    size_t off;
} to_client;
static size_t records_pushed;

static int sink(void *io, const uint8_t *p, size_t n) {
    (void)io;
    if (to_client.len + n > sizeof to_client.bytes) {
        return -1;
    }
    memcpy(to_client.bytes + to_client.len, p, n);
    to_client.len += n;
    records_pushed++;
    return 0;
}

// The recv test_read reads through once connected (test/test_read.h): the
// records the server pushed, the ticket among them, and then none.
static int held_recv(void *io, uint8_t *p, size_t n) {
    (void)io;
    size_t left = to_client.len - to_client.off;
    size_t take = n < left ? n : left;
    memcpy(p, to_client.bytes + to_client.off, take);
    to_client.off += take;
    return (int)take;
}

// The one ticket the client keeps, as a caller stores it.
static struct {
    uint8_t identity[CH_TICKET_ID_MAX];
    size_t identity_len;
    uint8_t psk[HKDF_HASH_MAX];
    size_t psk_len;
    uint32_t age_add;
    uint32_t lifetime_s;
    uint8_t binding[SHA256_LEN];
    size_t count;
} kept;

// The ticket a client presents. present_with writes kept into it, aged five seconds.
static ch_saved_ticket presented;
static void present_with(ch_cfg *cfg, const uint8_t binding[SHA256_LEN]) {
    test_ticket_fill(&presented, kept.psk, kept.psk_len, kept.identity, kept.identity_len,
                     kept.lifetime_s);
    presented.ticket.age_add = kept.age_add;
    memcpy(presented.ticket.binding, binding, SHA256_LEN);
    cfg->ticket = &presented;
    cfg->ticket_age_ms = 5000;
}

static void keep_ticket(void *io, const ch_ticket *ticket) {
    (void)io;
    CHECK(ticket->identity_len <= sizeof kept.identity);
    memcpy(kept.identity, ticket->identity, ticket->identity_len);
    kept.identity_len = ticket->identity_len;
    CHECK(ticket->psk_len <= sizeof kept.psk);
    memcpy(kept.psk, ticket->psk, ticket->psk_len);
    kept.psk_len = ticket->psk_len;
    kept.age_add = ticket->age_add;
    kept.lifetime_s = ticket->lifetime_s;
    memcpy(kept.binding, ticket->binding, SHA256_LEN);
    kept.count++;
}

static void server_config(ch_cfg *cfg, const uint8_t *key) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = srv_buf;
    cfg->buf_len = sizeof srv_buf;
    cfg->srv.cookie_key = cookie_key;
    cfg->srv.on_record_out = sink;
    cfg->srv.ticket_key = key;
    test_clock_set(cfg, test_server_seconds(), LOOP_NOW);
    CHECK(r2_identity(&cfg->srv.ecdsa_p256));
#ifdef CH_CPU_RUNTIME
    cfg->cpu = server_cpu;
#endif
}

// The client that verifies the r2 chain under root for hostname, presenting
// the kept ticket, bound to that configuration, when present is set.
static void client_config(ch_cfg *cfg, const webpki_corpus_anchor *root, const char *hostname,
                          int present) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = cli_buf;
    cfg->buf_len = sizeof cli_buf;
    cfg->on_ticket = keep_ticket;
    r2_trust(cfg, root, hostname);
#ifdef CH_CPU_RUNTIME
    cfg->cpu = client_cpu;
#endif
    if (!present) {
        return;
    }
    // The binding on_ticket handed over names s3.example.test and
    // root_p384. A row that presents the ticket under another name or
    // anchor binds it again, as a caller that stored it there would have.
    uint8_t config_hash[SHA256_LEN];
    webpki_ticket_config_hash(0, cfg, config_hash);
    webpki_ticket_binding(0, kept.psk, kept.psk_len, config_hash, kept.binding);
    present_with(cfg, kept.binding);
}

// Presents the kept ticket with the binding on_ticket gave it.
static void present_kept(ch_cfg *cfg) {
    present_with(cfg, kept.binding);
}

static ch_tcp_priv client;
static ch_tcp_priv server;
#include "webpki_loop_client_sink.h"

// Moves what the client pushed and then what it staged into the server.
// Returns 0 on a refusal.
static int client_to_server(void) {
    uint8_t wire[REC_HDR + CH_TX_STAGE + 64];
    size_t n = 0;
    if (!client_pushed_to_server()) {
        return 0;
    }
    CHECK(ch_tcp_out(tcp_public(&client), wire, sizeof wire, &n) == CH_OK);
    if (n == 0) {
        return 1;
    }
    size_t consumed = 0;
    return ch_srv_tcp_in(tcp_public(&server), wire, n, &consumed) == CH_OK && consumed == n;
}

// Moves what the server pushed into the client. Returns 0 on a refusal.
static int server_to_client(void) {
    size_t left = to_client.len - to_client.off;
    if (left == 0) {
        return 1;
    }
    size_t consumed = 0;
    int rc = ch_tcp_in(tcp_public(&client), to_client.bytes + to_client.off, left, &consumed);
    to_client.off += consumed;
    return rc == CH_OK;
}

// One handshake between fresh sessions, then the ticket the server sent
// after it, through test_read. The client is connected once ch_tcp_out
// has handed its Finished over, and what the server pushes after that is
// post-handshake, for test_read. Returns 1 when both ends connected.
static int run(const ch_cfg *ccfg, const ch_cfg *scfg) {
    test_read_reset(); // new sessions in the same storage (test/test_read.h)
    memset(&to_client, 0, sizeof to_client);
    records_pushed = 0;
    CHECK(ch_srv_tcp_init(tcp_public(&server), scfg) == CH_OK);
    CHECK(ch_tcp_init(tcp_public(&client), ccfg) == CH_OK);
    for (int round = 0; round < 4; round++) {
        if (!client_to_server()) {
            return 0;
        }
        if (ch_tcp_state(tcp_public(&client)) == CH_ST_CONNECTED) {
            break;
        }
        if (!server_to_client()) {
            return 0;
        }
    }
    if (ch_tcp_state(tcp_public(&client)) != CH_ST_CONNECTED ||
        ch_tcp_state(tcp_public(&server)) != CH_ST_CONNECTED) {
        return 0;
    }
    uint8_t got[16];
    client.t.cfg.recv = held_recv;
    CHECK(test_read(ch_tcp_tls(tcp_public(&client)), got, sizeof got) == CH_TCP_AGAIN);
    return 1;
}

// A server holding key, which did not seal the kept ticket, declines it,
// and a client whose trust the r2 chain fails refuses the Certificate
// with the walk's alert and ends dead.
static void check_declined_chain_refused(const uint8_t *key, const webpki_corpus_anchor *root,
                                         const char *hostname, uint8_t alert) {
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, key);
    client_config(&ccfg, root, hostname, 1);
    CHECK(!run(&ccfg, &scfg));
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&client))) == alert);
    CHECK(client.t.psk_selected == 0);
}

// The one pin a pins-alone client carries.
static uint8_t loop_pin[1][SHA256_LEN];

// The pin of entry index of the r2 chain the server presents, the leaf at
// 0 and the intermediate at 1. server_config must have split the chain.
static int r2_pin(size_t index) {
    webpki_cert parsed;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    if (webpki_parse_certificate(r2_chain[index].der, r2_chain[index].len, index != 0, &parsed,
                                 &alert) != CH_OK) {
        return 0;
    }
    sha256_of(parsed.spki_tlv, parsed.spki_tlv_len, loop_pin[0]);
    return 1;
}

// A client with loop_pin alone: no hostname, anchor or clock, presenting
// the kept ticket, with the binding on_ticket gave it, when present is set.
static void pins_alone_config(ch_cfg *cfg, int present) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = cli_buf;
    cfg->buf_len = sizeof cli_buf;
    cfg->on_ticket = keep_ticket;
    cfg->spki_pins = (const uint8_t *)loop_pin;
    cfg->spki_pin_count = 1;
#ifdef CH_CPU_RUNTIME
    cfg->cpu = client_cpu;
#endif
    if (present) {
        present_kept(cfg);
    }
}

// Pins alone against the r2 chain: the leaf's pin passes and binds its
// ticket, which resumes under that pin and no other, and the
// intermediate's pin is refused, because only the leaf's key counts.
static void test_pins_alone(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, ticket_key);
    CHECK(r2_pin(0));
    pins_alone_config(&ccfg, 0);
    size_t count = kept.count;
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 0 && client.t.server_cert_type == CH_CERT_TYPE_X509);
    CHECK(kept.count == count + 1);
    uint8_t hash[SHA256_LEN];
    uint8_t binding[SHA256_LEN];
    webpki_ticket_config_hash(0, &ccfg, hash);
    webpki_ticket_binding(0, kept.psk, kept.psk_len, hash, binding);
    CHECK(memcmp(binding, kept.binding, SHA256_LEN) == 0);
    pins_alone_config(&ccfg, 1);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 1 && server.t.psk_selected == 1 && records_pushed == 4);
    CHECK(r2_pin(1));
    pins_alone_config(&ccfg, 1);
    static ch_tcp probe;
    CHECK(ch_tcp_init(&probe, &ccfg) == CH_EINVAL);
    pins_alone_config(&ccfg, 0);
    CHECK(!run(&ccfg, &scfg));
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&client))) == ALERT_BAD_CERTIFICATE);
}

// The client's buffer holds the leaf_over_cert_max Certificate whole,
// beside the header, inner content type and tag of the record that
// completes it, so pins alone take that chain at this build's floor.
_Static_assert(sizeof webpki_corpus_message_leaf_over_cert_max + REC_OVERHEAD <= sizeof cli_buf,
               "the client buffer holds the large-leaf Certificate");

// Pins alone against the leaf_over_cert_max chain, whose 5,558-byte leaf the walk refuses for its
// size. A pin on the leaf's key passes, and the client reassembles the 6,106-byte Certificate from
// twelve records of at most 512 bytes. The server signs CertificateVerify with the leaf's key; a
// server that presents the same chain and signs with another key is refused with decrypt_error, so
// the leaf's key is what verifies it.
static void test_pins_alone_large_leaf(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, ticket_key);
    CHECK(r2_large_identity(&scfg.srv.ecdsa_p256));
    CHECK(r2_large_pin(loop_pin[0]));
    pins_alone_config(&ccfg, 0);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 0 && client.t.server_cert_type == CH_CERT_TYPE_X509);
    CHECK(server.t.sigalg == SIGALG_ECDSA_P256_SHA256 && records_pushed == 17);
    scfg.srv.ecdsa_p256.priv = p256_sign_vectors[0].priv;
    scfg.srv.ecdsa_p256.pub = p256_sign_vectors[0].pub;
    CHECK(!run(&ccfg, &scfg));
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_FAILED &&
          ch_alert_sent(ch_tcp_tls(tcp_public(&client))) == ALERT_DECRYPT_ERROR);
}

#include "webpki_client_chain_tests.h"
#include "webpki_loop_alpn.h"
#include "webpki_loop_client_auth.h"
#include "webpki_loop_order.h"
#include "webpki_loop_peer_chain.h"
#include "webpki_loop_runtime.h"
#include "webpki_loop_suites.h"
#include "webpki_loop_tickets.h"
#include "webpki_loop_tx_record.h"

int main(int argc, char **argv) {
    ch_cfg scfg;
    ch_cfg ccfg;
#if defined(CH_CPU_RUNTIME) && defined(CH_SUITE_AES_GCM)
    if (argc > 1 && strcmp(argv[1], "absent") == 0) {
        return check_runtime_absent();
    }
    if (argc == 4 && strcmp(argv[1], "cpu") == 0) {
        return check_runtime_values(argv[2], argv[3]);
    }
#endif
    (void)argc;
    (void)argv;

    // The full handshake: ServerHello, EncryptedExtensions, the 1037-byte
    // Certificate in three records of at most CH_TX_PT bytes,
    // CertificateVerify and Finished, then the ticket.
    server_config(&scfg, ticket_key);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 0 && server.t.psk_selected == 0);
    CHECK(server.t.sigalg == SIGALG_ECDSA_P256_SHA256 && records_pushed == 8);
    CHECK(kept.count == 1);

    // The ticket resumes: ServerHello, EncryptedExtensions and Finished,
    // then a fresh ticket. The hello carried the certificate path beside
    // the ticket, and the server that selected the ticket names no scheme.
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 1);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 1 && server.t.psk_selected == 1);
    CHECK(server.t.sigalg == 0 && records_pushed == 4);
    CHECK(kept.count == 2);

    // The ticket the resumed session received resumes in turn, with the
    // binding on_ticket gave it: a session that presents a ticket and
    // takes tickets hashes its configuration as a full handshake does
    // (docs/decisions.md 132).
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    present_kept(&ccfg);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 1 && server.t.psk_selected == 1);
    CHECK(kept.count == 3);

    // A server with another ticket key declines it, and the connection
    // completes as a full handshake.
    server_config(&scfg, other_ticket_key);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 1);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 0 && server.t.psk_selected == 0);
    CHECK(server.t.sigalg == SIGALG_ECDSA_P256_SHA256 && records_pushed == 8);
    CHECK(client.t.server_cert_type == CH_CERT_TYPE_X509);
    CHECK(kept.count == 4);
    check_declined_ticket_resumes(&scfg);

    // A decline checks the chain as a fresh handshake does. The kept
    // ticket is the one the server holding other_ticket_key sealed, so
    // the server holding ticket_key is the one that declines it now.
    check_declined_chain_refused(ticket_key, webpki_corpus_anchors_root_p384, "other.example.test",
                                 ALERT_BAD_CERTIFICATE);
    check_declined_chain_refused(ticket_key, webpki_corpus_anchors_impostor_p384, "s3.example.test",
                                 ALERT_UNKNOWN_CA);
    check_late_on_ticket();
    test_pins_alone();
    test_pins_alone_large_leaf();
    check_offer_orders();
    check_alpn_choice();
    check_peer_chain();
    test_client_chain();
    check_client_auth();
#ifdef CH_SUITE_AES_GCM
    check_suites();
#endif
#if defined(CH_CPU_RUNTIME) && defined(CH_SUITE_AES_GCM)
    check_runtime();
#endif
#if CH_TX_PT > 512
    check_tx_records();
#endif

    if (failures == 0) {
        (void)printf("webpki_loop: a full handshake over the r2 chain, a resumed ticket with no"
                     " certificate, and a declined ticket completed as a full handshake that"
                     " checked the hostname and the anchor\n");
#ifdef CH_SUITE_AES_GCM
        (void)printf("webpki_loop: under AES-128-GCM and AES-256-GCM each end sent one KeyUpdate"
                     " at its write key's last sequence number and the other read on across it\n");
#endif
#if CH_TX_PT > 512
        (void)printf("webpki_loop: at CH_TX_PT %d, a write of CH_TX_PT bytes went out as one record"
                     " and one byte more as two, %d bytes moved each way, and a smaller"
                     " record_size_limit set the size of the server's records\n",
                     CH_TX_PT, TX_TRANSFER);
#endif
        return 0;
    }
    (void)fprintf(stderr, "webpki_loop: %d failures\n", failures);
    return 1;
}
