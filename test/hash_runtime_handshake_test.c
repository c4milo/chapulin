// bin/hash_runtime_handshake_test: which SHA-256, which SHA-512 and which
// SHA-3 whole handshakes run under each ch_cfg.cpu value (docs/decisions.md
// 334 and 339). A
// hash that a session computes follows the session's value. A row of
// bin/hash_runtime_test holds one call to that rule, and so does a host
// harness, but a caller that hands such a call another value shows in
// neither. This binary holds every hash call of a handshake, the callers
// included.
//
// This tree's tcp-nonblocking client runs against its tcp-nonblocking
// server in the ROLE=both TRANSPORT=tcp-nonblocking TRUST=webpki
// SUITE=aesgcm host object, as in bin/webpki_loop_aes. The binary links
// test/hash_runtime_count.c and test/hash_runtime_compress_count.c in place
// of the SHA-2 files, and test/hash_runtime_sha3_count.c in place of
// sha3.c and sha3_hw.c, as bin/hash_runtime_test does. So each call counts
// on the path it took, and runs sha256.c's, sha512.c's or sha3.c's code.
// Both ends run the X25519MLKEM768 hybrid, so each row makes ML-KEM-768's
// SHA-3 and SHAKE calls. The server
// presents the r2 corpus chain (test/webpki_r2_chain.h). The rows:
//
//   - a full handshake, which walks the chain and verifies the server's
//     CertificateVerify, and the ticket after it;
//   - a resumption of that ticket, with its binders;
//   - a HelloRetryRequest: the server holds secp256r1 alone, so it mints a
//     cookie and opens it in the second hello;
//   - a server that requires a client certificate, and a client that
//     presents the r2 chain and signs its CertificateVerify;
//   - a client with one SPKI pin and no anchor, against the chain whose
//     leaf the walk refuses for its size, so the pin compare hashes the
//     leaf's key.
//
// Each row runs under each value that the AES bit, CH_CPU_CONSTANT_TIME_SHA256,
// the SHA-512 path's bit and the SHA-3 path's bits make beside CH_CPU_PROBED
// and CH_CPU_CONSTANT_TIME_MULTIPLY, at both ends. The SHA-512 path's bit is
// CH_CPU_CONSTANT_TIME_SHA512 on arm64 and CH_CPU_AVX2 on x86-64. The SHA-3
// path's bits are CH_CPU_CONSTANT_TIME_SHA3 on arm64, and CH_CPU_BMI1 with
// CH_CPU_BMI2_ADX on x86-64. The AES
// bit selects TLS_AES_256_GCM_SHA384, so a session's own hash is SHA-384,
// and its absence selects ChaCha20 over SHA-256. The rows require:
//
//   - every SHA-256 call on the instructions where the value holds the
//     SHA-256 bit, and every one on sha256.c anywhere else;
//   - no SHA-512 call on sha512.c where the value holds the path's bit, and
//     none on sha512_hw.c anywhere else;
//   - no call of sha512_compress.c's function (docs/decisions.md 127);
//   - every SHA-3 and SHAKE call on sha3_hw.c's names where the object holds
//     that path and the value holds the path's bits, and every one on
//     sha3.c's anywhere else.
//
// The stand-ins run no hash instruction. Three bits pick other code too:
// CH_CPU_AVX2 picks other kernels, CH_CPU_BMI2_ADX picks MULX and ADX, and
// on arm64 CH_CPU_CONSTANT_TIME_SHA3 and CH_CPU_CONSTANT_TIME_EOR3 pick the
// three Keccak states on FEAT_SHA3.
// A CPU without what such a value names skips the value. It fails where
// CH_REQUIRE_X86_KERNELS or CH_REQUIRE_HASH_INSTRUCTIONS is 1.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_message.h"
#include "hash_instructions_cpu.h"
#include "hash_runtime_count.h"
#include "session_convert.h"
#include "srv_tcp_nonblocking.h"
#include "srv_ticket.h"
#include "tcp_nonblocking.h"
#include "tls.h"

#include "test_clock.h"
#include "test_read.h"
#include "test_ticket.h"
#include "webpki_r2_chain.h"
#include "x86_kernels_cpu.h"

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

static const uint8_t cookie_key[SHA256_LEN] = {7};
static const uint8_t ticket_key[CH_SRV_TICKET_KEY_LEN] = {0x61, 0x62, 0x63, 0x64};
static const uint16_t p256_alone[] = {CH_GROUP_SECP256R1};

// The server's clock when it issues and judges tickets.
#define LOOP_NOW 1700000000U

static uint8_t srv_buf[CH_MIN_RXBUF];
static uint8_t cli_buf[CH_MIN_RXBUF];
static ch_tcp_priv client;
static ch_tcp_priv server;

// What each end pushed and the other has not read. The server pushes its
// flight and the ticket. The client pushes the records of its last flight
// before the one it stages, when it presents the r2 chain.
static struct {
    uint8_t bytes[16384];
    size_t len;
    size_t off;
} to_client;
static struct {
    uint8_t bytes[8192];
    size_t len;
} to_server;

static int server_sink(void *io, const uint8_t *p, size_t n) {
    (void)io;
    if (to_client.len + n > sizeof to_client.bytes) {
        return -1;
    }
    memcpy(to_client.bytes + to_client.len, p, n);
    to_client.len += n;
    return 0;
}

static int client_sink(void *io, const uint8_t *p, size_t n) {
    (void)io;
    if (to_server.len + n > sizeof to_server.bytes) {
        return -1;
    }
    memcpy(to_server.bytes + to_server.len, p, n);
    to_server.len += n;
    return 0;
}

// The recv test_read reads through once connected: the ticket the server
// pushed, and then nothing.
static int held_recv(void *io, uint8_t *p, size_t n) {
    (void)io;
    size_t left = to_client.len - to_client.off;
    size_t take = n < left ? n : left;
    memcpy(p, to_client.bytes + to_client.off, take);
    to_client.off += take;
    return (int)take;
}

// The last ticket the client received, which the resumption presents.
static ch_saved_ticket kept;
static size_t kept_count;

static void keep_ticket(void *io, const ch_ticket *ticket) {
    (void)io;
    CHECK(ticket->identity_len <= CH_TICKET_ID_MAX);
    test_ticket_fill(&kept, ticket->psk, ticket->psk_len, ticket->identity, ticket->identity_len,
                     ticket->lifetime_s);
    kept.ticket.age_add = ticket->age_add;
    memcpy(kept.ticket.binding, ticket->binding, SHA256_LEN);
    kept_count++;
}

static void server_config(ch_cfg *cfg, uint32_t cpu) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = srv_buf;
    cfg->buf_len = sizeof srv_buf;
    cfg->srv.cookie_key = cookie_key;
    cfg->srv.on_record_out = server_sink;
    cfg->srv.ticket_key = ticket_key;
    test_clock_set(cfg, test_server_seconds(), LOOP_NOW);
    CHECK(r2_identity(&cfg->srv.ecdsa_p256));
    cfg->cpu = cpu;
}

// The client that verifies the r2 chain for its hostname.
static void client_config(ch_cfg *cfg, uint32_t cpu) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = cli_buf;
    cfg->buf_len = sizeof cli_buf;
    cfg->on_ticket = keep_ticket;
    r2_trust(cfg, webpki_corpus_anchors_root_p384, "s3.example.test");
    cfg->cpu = cpu;
}

// Moves what the client pushed, then what it staged, into the server.
// Returns 0 on a refusal.
static int client_to_server(void) {
    size_t consumed = 0;
    if (to_server.len != 0 &&
        (ch_srv_tcp_in(tcp_public(&server), to_server.bytes, to_server.len, &consumed) != CH_OK ||
         consumed != to_server.len)) {
        return 0;
    }
    to_server.len = 0;
    uint8_t wire[REC_HDR + CH_TX_STAGE + 64];
    size_t n = 0;
    CHECK(ch_tcp_out(tcp_public(&client), wire, sizeof wire, &n) == CH_OK);
    if (n == 0) {
        return 1;
    }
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

static void counts_reset(void) {
    memset(&sha256_portable_calls, 0, sizeof sha256_portable_calls);
    memset(&sha256_hw_calls, 0, sizeof sha256_hw_calls);
    memset(&sha512_c_calls, 0, sizeof sha512_c_calls);
    memset(&sha512_hw_calls, 0, sizeof sha512_hw_calls);
    memset(&sha3_portable_calls, 0, sizeof sha3_portable_calls);
    memset(&sha3_hw_calls, 0, sizeof sha3_hw_calls);
    sha512_compress_calls = 0;
}

// One handshake between fresh sessions, and the ticket the server sent
// after it, through test_read. The counts start at the init calls. A
// retry takes one round more than a handshake. Returns 1 when both ends
// connected.
static int run(const ch_cfg *ccfg, const ch_cfg *scfg) {
    test_read_reset();
    memset(&to_client, 0, sizeof to_client);
    memset(&to_server, 0, sizeof to_server);
    counts_reset();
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

// The SHA-512 path's bit (sha512.h's sha512_on_instructions), and the
// SHA-3 path's bits (sha3.h's sha3_on_instructions). An arm64 object holds
// the SHA-3 path where clang compiled it (cpu_cfg.h).
#ifdef __x86_64__
#define SHA512_PATH_BIT CH_CPU_AVX2
#define SHA3_PATH_BITS (CH_CPU_BMI1 | CH_CPU_BMI2_ADX)
#define SHA3_PATH_HELD 1
#else
#define SHA512_PATH_BIT CH_CPU_CONSTANT_TIME_SHA512
#define SHA3_PATH_BITS CH_CPU_CONSTANT_TIME_SHA3
#ifdef CH_KECCAK_INSTRUCTIONS
#define SHA3_PATH_HELD 1
#else
#define SHA3_PATH_HELD 0
#endif
#endif

static unsigned long total(const hash_calls *c) {
    return c->updates + c->finals + c->whole_messages;
}

// Holds the calls of the last run to the paths cpu names.
static void check_paths(const char *row, uint32_t cpu) {
    unsigned long portable = total(&sha256_portable_calls);
    unsigned long sha256_on = total(&sha256_hw_calls);
    unsigned long sha512_c = total(&sha512_c_calls);
    unsigned long sha512_on = total(&sha512_hw_calls);
    unsigned long sha3_c = total(&sha3_portable_calls);
    unsigned long sha3_on = total(&sha3_hw_calls);
    int held = (cpu & CH_CPU_CONSTANT_TIME_SHA256) != 0 ? portable == 0 && sha256_on != 0
                                                        : sha256_on == 0 && portable != 0;
    held &= (cpu & SHA512_PATH_BIT) != 0 ? sha512_c == 0 : sha512_on == 0;
    held &= sha512_compress_calls == 0;
    int sha3_named = SHA3_PATH_HELD && (cpu & SHA3_PATH_BITS) == SHA3_PATH_BITS;
    held &= sha3_named ? sha3_c == 0 && sha3_on != 0 : sha3_on == 0 && sha3_c != 0;
    if (!held) {
        failures++;
        (void)fprintf(stderr,
                      "FAIL %s under 0x%x: SHA-256 %lu on sha256.c and %lu on the "
                      "instructions, SHA-512 %lu on sha512.c and %lu on sha512_hw.c, SHA-3 "
                      "%lu on sha3.c and %lu on sha3_hw.c\n",
                      row, (unsigned)cpu, portable, sha256_on, sha512_c, sha512_on, sha3_c,
                      sha3_on);
    }
}

// A full handshake, which walks the chain and keeps the ticket, then a
// resumption of that ticket. The AES bit selects the SHA-384 suite.
static void check_full_and_resumed(uint32_t cpu) {
    ch_cfg scfg;
    ch_cfg ccfg;
    uint16_t suite = (cpu & CH_CPU_CONSTANT_TIME_AES) != 0 ? 0x1302 : 0x1303;
    kept_count = 0;
    server_config(&scfg, cpu);
    client_config(&ccfg, cpu);
    CHECK(run(&ccfg, &scfg) && kept_count == 1 && client.t.psk_selected == 0);
    CHECK(client.t.suite == suite && server.t.suite == suite);
    check_paths("a full handshake", cpu);

    client_config(&ccfg, cpu);
    ccfg.ticket = &kept;
    ccfg.ticket_age_ms = 5000;
    CHECK(run(&ccfg, &scfg) && client.t.psk_selected == 1 && server.t.psk_selected == 1);
    check_paths("a resumption", cpu);
}

// A server that holds secp256r1 alone answers the first hello, which
// carries no P-256 share, with a HelloRetryRequest and its cookie.
static void check_retry(uint32_t cpu) {
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, cpu);
    scfg.srv.groups = p256_alone;
    scfg.srv.group_count = 1;
    client_config(&ccfg, cpu);
    CHECK(run(&ccfg, &scfg) && server.t.group == CH_GROUP_SECP256R1);
    check_paths("a HelloRetryRequest", cpu);
}

// A server that requires a client certificate, with the r2 chain's root as
// its one anchor and its clock at the instant the client walks the chain
// at, and a client that presents the r2 chain.
static void check_client_certificate(uint32_t cpu) {
    static ch_trust_anchor client_anchors[1];
    static uint8_t client_chain_len_max[sizeof srv_buf];
    const webpki_corpus_anchor *root = &webpki_corpus_anchors_root_p384[0];
    client_anchors[0] =
        (ch_trust_anchor){root->name, root->name_len, root->spki, root->spki_len, NULL, 0, 0};
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, cpu);
    scfg.srv.client_auth = CH_CLIENT_AUTH_REQUIRED;
    scfg.srv.client_anchors = client_anchors;
    scfg.srv.client_anchor_count = 1;
    scfg.peer_chain = client_chain_len_max;
    scfg.peer_chain_cap = sizeof client_chain_len_max;
    test_clock_set(&scfg, test_server_seconds(), r2_row()->now_seconds);
    client_config(&ccfg, cpu);
    CHECK(r2_identity(&ccfg.client_ecdsa_p256));
    ccfg.on_record_out = client_sink;
    ch_client_auth_info who;
    CHECK(run(&ccfg, &scfg) && ch_client_auth(ch_tcp_tls(tcp_public(&server)), &who) == CH_OK);
    check_paths("a client certificate", cpu);
}

// A client with one SPKI pin and no anchor, against the leaf_over_cert_max
// chain, whose leaf the walk refuses for its size: the pin compare hashes
// the leaf's key.
static void check_pins_alone(uint32_t cpu) {
    static uint8_t pin[1][SHA256_LEN];
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, cpu);
    CHECK(r2_large_identity(&scfg.srv.ecdsa_p256) && r2_large_pin(pin[0]));
    memset(&ccfg, 0, sizeof ccfg);
    ccfg.buf = cli_buf;
    ccfg.buf_len = sizeof cli_buf;
    ccfg.spki_pins = (const uint8_t *)pin;
    ccfg.spki_pin_count = 1;
    ccfg.cpu = cpu;
    CHECK(run(&ccfg, &scfg) && client.t.server_cert_type == CH_CERT_TYPE_X509);
    check_paths("pins alone", cpu);
}

int main(void) {
    unsigned values = 0;
    unsigned skipped = 0;
    for (uint32_t bits = 0; bits < 16; bits++) {
        uint32_t cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
        cpu |= (bits & 1) != 0 ? CH_CPU_CONSTANT_TIME_AES : 0;
        cpu |= (bits & 2) != 0 ? CH_CPU_CONSTANT_TIME_SHA256 : 0;
        cpu |= (bits & 4) != 0 ? SHA512_PATH_BIT : 0;
        cpu |= (bits & 8) != 0 ? SHA3_PATH_BITS : 0;
#ifdef __x86_64__
        if ((cpu & CH_CPU_AVX2) != 0 && !x86_cpu_has_avx2()) {
            CHECK(!x86_kernels_required());
            skipped++;
            continue;
        }
        if ((cpu & CH_CPU_BMI2_ADX) != 0 && !(x86_cpu_has_bmi1_bmi2() && x86_cpu_has_bmi2_adx())) {
            CHECK(!x86_kernels_required());
            skipped++;
            continue;
        }
#else
        if (SHA3_PATH_HELD && (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0 &&
            !cpu_has_sha3_instructions()) {
            CHECK(!hash_instructions_required());
            skipped++;
            continue;
        }
#endif
        check_full_and_resumed(cpu);
        check_retry(cpu);
        check_client_certificate(cpu);
        check_pins_alone(cpu);
        values++;
    }
    if (failures == 0) {
        (void)printf(
            "hash runtime handshake: under %u ch_cfg.cpu values (%u skipped for the CPU), "
            "a full handshake, a resumption, a HelloRetryRequest, a client certificate "
            "and pins alone ran every SHA-256 call of both ends on the path "
            "CH_CPU_CONSTANT_TIME_SHA256 "
            "names, every SHA-512 call on the path its own bit names, and every SHA-3 call "
            "on the path its bits name\n",
            values, skipped);
    }
    return failures != 0;
}
