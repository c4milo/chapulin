// The TRUST=webpki session code the chain walk runs inside, over a mock
// transport: ch_connect's config rules at their boundaries, the
// ClientHello's server_name and signature_algorithms bytes, the largest
// hello against CH_HELLO_MAX, and a handshake whose one certificate
// entry is eight bytes of text, which the walk refuses with
// bad_certificate. A flight the walk accepts is bin/webpki_auth_test's,
// which drives hsa_server_auth over a corpus chain instead of a mock
// server, because a mock cannot sign a CertificateVerify over a
// transcript that carries this client's random ClientHello. The
// Makefile builds this file with -DCH_TRUST_WEBPKI over the sources
// that object packages, which offer both key exchange groups
// (docs/decisions.md entry 53).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "keysched.h"
#include "record.h"
#include "session_convert.h"
#include "test_clock.h"
#include "test_cpu.h"
#include "test_random.h"
#include "tls.h"
#include "webpki.h"
#include "x25519.h"

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#include "hello_exts.h"

// The mock server. send captures the first ClientHello, the retry
// hello and every alert the client sends; recv answers the hello with a
// ServerHello, then EncryptedExtensions and a one-entry Certificate
// under the server handshake keys, and fails once those bytes are read.
// Unless answer is set, recv fails at once, which is how the config
// tests see a config that passed validation: CH_EIO, not CH_EINVAL.
//
// With retry set, recv answers the first hello with a HelloRetryRequest
// instead, carrying a key_share naming retry_group when that is not 0
// and a cookie when retry_cookie is set, and answers the retry hello
// with the flight above. The ServerHello selects the group of the first
// share the hello it answers carried, which is the hybrid, or secp256r1
// after a retry that named it, or sh_group when that is not 0: x25519
// for a server without the hybrid, or a selection the client must
// refuse. p256_mode says how a secp256r1 share is written
// (test/webpki_mock_kex.h), valid or one of the shapes the client must
// refuse.
// suite and retry_suite, when not 0, are the cipher suites the
// ServerHello and the retry carry in place of ChaCha20, and the mock
// keys its records with the ServerHello's.
typedef struct {
    uint8_t hello[CH_TX_STAGE];
    size_t hello_len;
    int retry;
    uint16_t retry_group;
    int retry_cookie;
    uint16_t sh_group;
    int p256_mode;
    uint16_t suite;
    uint16_t retry_suite;
    uint8_t hrr[96];
    size_t hrr_len;
    uint8_t retry_hello[CH_TX_STAGE];
    size_t retry_hello_len;
    uint8_t retry_record_version; // the low byte of the retry record's legacy_record_version
    int sends;
    int answer; // recv answers the hello; 0 fails recv at once
    int rendered;
    int sni_data; // EncryptedExtensions carries a server_name with one byte of data
    // The ProtocolName an EncryptedExtensions ALPN extension selects,
    // or NULL for a message that carries no ALPN extension.
    const uint8_t *alpn_pick;
    size_t alpn_pick_len;
    uint8_t queue[4096];
    size_t queue_len;
    size_t queue_off;
    rec_dir wr; // server -> client, under s_hs
    rec_dir rd; // client -> server, under c_hs
    int keys;
    uint8_t alert; // description byte of the last alert the client sent
} mock_server;

static const uint8_t server_scalar[X25519_LEN] = {0x07, 0x5e};

// The suite a mock message carries: the row's, or ChaCha20 when the row
// set none.
static uint16_t mock_suite(uint16_t suite) {
    return suite != 0 ? suite : SUITE_CHACHA20_POLY1305_SHA256;
}

// The suite the mock keys with: the one its message carries when the
// build holds it, and ChaCha20 for a row that sends a suite the client
// must refuse, which it does before any key exists.
static uint16_t mock_keyed_suite(uint16_t suite) {
    return suite_hash_len(mock_suite(suite)) != 0 ? mock_suite(suite)
                                                  : SUITE_CHACHA20_POLY1305_SHA256;
}

static int mock_send(void *io, const uint8_t *p, size_t n) {
    mock_server *s = io;
    s->sends++;
    if (s->hello_len == 0 && n > REC_HDR && p[0] == REC_HANDSHAKE && n - REC_HDR <= CH_TX_STAGE) {
        memcpy(s->hello, p + REC_HDR, n - REC_HDR);
        s->hello_len = n - REC_HDR;
        return (int)n;
    }
    if (s->hrr_len > 0 && s->retry_hello_len == 0 && n > REC_HDR && p[0] == REC_HANDSHAKE &&
        n - REC_HDR <= CH_TX_STAGE) {
        memcpy(s->retry_hello, p + REC_HDR, n - REC_HDR);
        s->retry_hello_len = n - REC_HDR;
        s->retry_record_version = p[2];
        return (int)n;
    }
    if (n == REC_HDR + 2 && p[0] == REC_ALERT) {
        s->alert = p[REC_HDR + 1];
        return (int)n;
    }
    uint8_t pt[64];
    size_t pt_len = 0;
    uint8_t type = 0;
    if (s->keys && rec_open(&s->rd, p, n, pt, sizeof pt, &pt_len, &type) == 0 &&
        type == REC_ALERT && pt_len == 2) {
        s->alert = pt[1];
    }
    return (int)n;
}

static void push_clear(mock_server *s, const uint8_t *msg, size_t n) {
    wbuf w;
    wb_init(&w, s->queue + s->queue_len, sizeof s->queue - s->queue_len);
    wb_u8(&w, REC_HANDSHAKE);
    wb_u16(&w, 0x0303);
    wb_u16(&w, (uint16_t)n);
    wb_bytes(&w, msg, n);
    CHECK(!w.err);
    s->queue_len += w.len;
}

static void push_sealed(mock_server *s, const uint8_t *msg, size_t n) {
    size_t out_len = 0;
    CHECK(rec_seal(&s->wr, REC_HANDSHAKE, msg, n, s->queue + s->queue_len,
                   sizeof s->queue - s->queue_len, &out_len) == 0);
    s->queue_len += out_len;
}

#include "webpki_mock_kex.h"

// The ServerHello and the key schedule to the handshake traffic secrets,
// over the key exchange test/webpki_mock_kex.h runs for the group the
// ServerHello selects.
static void render_server_hello(mock_server *s, ch_transcript *transcript, const uint8_t *hello,
                                size_t hello_len) {
    hello_share_entry first = {0};
    CHECK(hello_key_shares(hello, hello_len, &first, 1) >= 1);
    uint16_t group = s->sh_group != 0 ? s->sh_group : first.group;
    mock_kex k;
    mock_key_exchange(&k, group, s->p256_mode, hello, hello_len);
    uint8_t msg[128 + CH_HYBRID_SERVER_SHARE];
    wbuf w;
    wb_init(&w, msg, sizeof msg);
    wb_u8(&w, HS_SERVER_HELLO);
    size_t body = wb_mark(&w, 3);
    wb_u16(&w, 0x0303);
    for (int i = 0; i < 32; i++) {
        wb_u8(&w, 0x42);
    }
    wb_u8(&w, 0);
    wb_u16(&w, mock_suite(s->suite));
    wb_u8(&w, 0);
    size_t exts = wb_mark(&w, 2);
    wb_u16(&w, EXT_SUPPORTED_VERSIONS);
    wb_u16(&w, 2);
    wb_u16(&w, TLS13);
    wb_u16(&w, EXT_KEY_SHARE);
    wb_u16(&w, (uint16_t)(2 + 2 + k.share_len));
    wb_u16(&w, group);
    wb_u16(&w, (uint16_t)k.share_len);
    wb_bytes(&w, k.share, k.share_len);
    wb_patch16(&w, exts);
    wb_patch24(&w, body);
    CHECK(!w.err);

    // The key schedule runs the hash of the suite the ServerHello names,
    // SHA-384 for TLS_AES_256_GCM_SHA384.
    size_t hash_len = suite_hash_len(mock_keyed_suite(s->suite));
    transcript_update(transcript, hello, hello_len);
    transcript_update(transcript, msg, w.len);
    uint8_t hash[HKDF_HASH_MAX];
    transcript_hash_after(transcript, hash_len, NULL, 0, hash);
    static const uint8_t no_psk[HKDF_HASH_MAX] = {0};
    uint8_t early[HKDF_HASH_MAX];
    uint8_t binder[HKDF_HASH_MAX];
    uint8_t handshake_secret[HKDF_HASH_MAX];
    uint8_t c_hs[HKDF_HASH_MAX];
    uint8_t s_hs[HKDF_HASH_MAX];
    ks_early(hash_len, no_psk, hash_len, 0, early, binder);
    ks_handshake(hash_len, early, k.ecdhe, k.ecdhe_len, hash, handshake_secret, c_hs, s_hs);
    push_clear(s, msg, w.len);
    REC_DIR_INIT_SUITE(&s->wr, s_hs, mock_keyed_suite(s->suite));
    REC_DIR_INIT_SUITE(&s->rd, c_hs, mock_keyed_suite(s->suite));
    s->keys = 1;
}

// EncryptedExtensions: the empty server_name acknowledgement this build
// admits, and an ALPN selection when the case asked for one (RFC 7301
// §3.2). sni_data puts one byte of data in the acknowledgement, which
// the parser refuses as a body of the wrong length.
static void push_encrypted_exts(mock_server *s) {
    uint8_t msg[64];
    wbuf w;
    wb_init(&w, msg, sizeof msg);
    wb_u8(&w, HS_ENCRYPTED_EXTENSIONS);
    size_t body = wb_mark(&w, 3);
    size_t exts = wb_mark(&w, 2);
    wb_u16(&w, EXT_SERVER_NAME);
    wb_u16(&w, s->sni_data ? 1 : 0);
    if (s->sni_data) {
        wb_u8(&w, 'x');
    }
    if (s->alpn_pick != NULL) {
        wb_u16(&w, EXT_ALPN);
        wb_u16(&w, (uint16_t)(2 + 1 + s->alpn_pick_len));
        wb_u16(&w, (uint16_t)(1 + s->alpn_pick_len)); // ProtocolNameList length
        wb_u8(&w, (uint8_t)s->alpn_pick_len);
        wb_bytes(&w, s->alpn_pick, s->alpn_pick_len);
    }
    wb_patch16(&w, exts);
    wb_patch24(&w, body);
    CHECK(!w.err);
    push_sealed(s, msg, w.len);
}

// A HelloRetryRequest (RFC 9846 §4.2.4): the ServerHello layout with
// the fixed random, carrying supported_versions, a key_share naming
// retry_group when that is not 0, and a four-byte cookie when
// retry_cookie is set. The mock keeps its bytes for the transcript.
static void push_retry(mock_server *s) {
    wbuf w;
    wb_init(&w, s->hrr, sizeof s->hrr);
    wb_u8(&w, HS_SERVER_HELLO);
    size_t body = wb_mark(&w, 3);
    wb_u16(&w, 0x0303);
    wb_bytes(&w, hsp_hrr_magic, 32);
    wb_u8(&w, 0);
    wb_u16(&w, mock_suite(s->retry_suite));
    wb_u8(&w, 0);
    size_t exts = wb_mark(&w, 2);
    wb_u16(&w, EXT_SUPPORTED_VERSIONS);
    wb_u16(&w, 2);
    wb_u16(&w, TLS13);
    if (s->retry_group != 0) {
        wb_u16(&w, EXT_KEY_SHARE);
        wb_u16(&w, 2);
        wb_u16(&w, s->retry_group);
    }
    if (s->retry_cookie) {
        wb_u16(&w, EXT_COOKIE);
        wb_u16(&w, 2 + 4);
        wb_u16(&w, 4);
        wb_bytes(&w, (const uint8_t *)"cook", 4);
    }
    wb_patch16(&w, exts);
    wb_patch24(&w, body);
    CHECK(!w.err);
    s->hrr_len = w.len;
    push_clear(s, s->hrr, s->hrr_len);
}

// That message, and a Certificate whose one entry is eight bytes that
// are no certificate: the walk refuses them as malformed DER and the
// session fails closed. After a retry the transcript opens with RFC
// 9846 §4.1's message_hash over the first hello, then the retry, and
// the ServerHello answers the retry hello.
static void render_flight(mock_server *s) {
    ch_transcript transcript;
    transcript_init(&transcript);
    if (s->hrr_len > 0) {
        // The retry's suite names the hash of the synthetic message.
        size_t hash_len = suite_hash_len(mock_keyed_suite(s->retry_suite));
        uint8_t ch1[HKDF_HASH_MAX];
        transcript_hash_after(&transcript, hash_len, s->hello, s->hello_len, ch1);
        const uint8_t synth[4] = {HS_MESSAGE_HASH, 0, 0, (uint8_t)hash_len};
        transcript_update(&transcript, synth, sizeof synth);
        transcript_update(&transcript, ch1, hash_len);
        transcript_update(&transcript, s->hrr, s->hrr_len);
        render_server_hello(s, &transcript, s->retry_hello, s->retry_hello_len);
    } else {
        render_server_hello(s, &transcript, s->hello, s->hello_len);
    }
    push_encrypted_exts(s);
    static const uint8_t cert[] = {HS_CERTIFICATE,
                                   0,
                                   0,
                                   17,
                                   0,
                                   0,
                                   0,
                                   13,
                                   0,
                                   0,
                                   8,
                                   'c',
                                   'h',
                                   'a',
                                   'p',
                                   'u',
                                   'l',
                                   'i',
                                   'n',
                                   0,
                                   0};
    push_sealed(s, cert, sizeof cert);
}

static int mock_recv(void *io, uint8_t *p, size_t n) {
    mock_server *s = io;
    if (!s->answer || s->hello_len == 0) {
        return -1;
    }
    if (s->retry && s->hrr_len == 0) {
        push_retry(s);
    } else if (!s->rendered && (s->hrr_len == 0 || s->retry_hello_len > 0)) {
        s->rendered = 1;
        render_flight(s);
    }
    size_t left = s->queue_len - s->queue_off;
    if (left == 0) {
        return -1;
    }
    size_t take = n < left ? n : left;
    memcpy(p, s->queue + s->queue_off, take);
    s->queue_off += take;
    return (int)take;
}

// A valid TRUST=webpki config: two anchors, a hostname and a clock. It
// offers no ALPN protocol, which is legal and sends no extension; the
// ALPN rows set the two fields themselves.
static uint8_t rxbuf[CH_MIN_RXBUF];
static const uint8_t anchor_der[] = {0x30, 0x00};
// The anchors a row may configure. No cap bounds the count
// (docs/decisions.md 131). So a row may configure more than a system
// bundle's 150 roots, and more than the 255 that one byte counts.
#define TEST_ANCHORS 300
static ch_trust_anchor anchors[TEST_ANCHORS];
static const uint8_t host[] = {'s', '3', '.', 'e', 'x', 'a', 'm', 'p',
                               'l', 'e', '.', 't', 'e', 's', 't'};

// The ALPN offer the rows configure, one entry past the cap so a row
// can offer one too many. Entry 0 is "h2" and entry 1 is "http/1.1",
// the two names an HTTP client offers; the rest are distinct two-byte
// filler names, because ch_connect refuses a repeated name.
static const uint8_t alpn_h2[] = {'h', '2'};
static const uint8_t alpn_http11[] = {'h', 't', 't', 'p', '/', '1', '.', '1'};
static uint8_t alpn_filler[CH_ALPN_MAX][2];
static ch_alpn_protocol alpn[CH_ALPN_MAX + 1];

static void fill_alpn(void) {
    alpn[0] = (ch_alpn_protocol){alpn_h2, sizeof alpn_h2};
    alpn[1] = (ch_alpn_protocol){alpn_http11, sizeof alpn_http11};
    for (size_t i = 2; i < sizeof alpn / sizeof alpn[0]; i++) {
        alpn_filler[i - 2][0] = 'p';
        alpn_filler[i - 2][1] = (uint8_t)('0' + i);
        alpn[i] = (ch_alpn_protocol){alpn_filler[i - 2], 2};
    }
}

static ch_cfg valid_cfg(mock_server *s) {
    for (size_t i = 0; i < sizeof anchors / sizeof anchors[0]; i++) {
        anchors[i] = (ch_trust_anchor){
            anchor_der, sizeof anchor_der, anchor_der, sizeof anchor_der, NULL, 0, 0};
    }
    fill_alpn();
    memset(s, 0, sizeof *s);
#ifdef CH_CPU_RUNTIME
    // The mock's records run on the paths test_cpu names, as its key
    // exchange runs on the copy that value names
    // (test/webpki_session_widemul.h).
    TEST_CPU_DIR(s->wr);
    TEST_CPU_DIR(s->rd);
#endif
    ch_cfg cfg = {0};
    cfg.buf = rxbuf;
    cfg.buf_len = sizeof rxbuf;
    cfg.send = mock_send;
    cfg.recv = mock_recv;
    cfg.io = s;
    cfg.anchors = anchors;
    cfg.anchor_count = 2;
    cfg.hostname = host;
    cfg.hostname_len = sizeof host;
    test_clock_set(&cfg, test_client_seconds(), 1789000000U);
    TEST_CPU_CFG(cfg);
    return cfg;
}

// Runs ch_connect on cfg and reports whether it was refused before a
// byte left: CH_EINVAL with no send.
static int refused(const ch_cfg *cfg) {
    ch_tls_priv t;
    const mock_server *s = cfg->io;
    int rc = ch_connect(tls_public(&t), cfg);
    return rc == CH_EINVAL && s->sends == 0;
}

// Runs ch_connect on cfg and reports whether it passed the config check:
// the client sent its ClientHello, and recv's failure then returned
// CH_EIO.
static int sends_client_hello(const ch_cfg *cfg) {
    ch_tls_priv t;
    const mock_server *s = cfg->io;
    int rc = ch_connect(tls_public(&t), cfg);
    return rc == CH_EIO && s->hello_len > 0;
}

static ch_saved_ticket empty_ticket; // a ticket with no identity, PSK or lifetime

#include "rxbuf_floor_tests.h"
#include "session_report_tests.h"
#include "webpki_groups_cases.h"
#include "webpki_p256_cases.h"
#include "webpki_pins_cases.h"
#include "webpki_session_anchors.h"
#include "webpki_session_cases.h"
#include "webpki_session_cpu.h"
#include "webpki_session_widemul.h"
#include "webpki_suite_cases.h"

int main(void) {
    test_session_report();
    test_webpki_cfg_anchors();
    test_webpki_cfg_clock();
    test_webpki_cfg_hostname();
    test_webpki_cfg_other_modes();
    test_rxbuf_floor();
    test_webpki_cfg_alpn_count();
    test_webpki_cfg_alpn_names();
    test_webpki_hello();
    test_webpki_hello_alpn();
    test_webpki_hello_boundary();
    test_webpki_handshake_fails_closed();
    test_webpki_handshake_reports_alpn();
    test_webpki_pins();
    test_webpki_groups_hello();
    test_webpki_groups_hello_require_pq();
    test_webpki_selects_either_group();
    test_webpki_require_pq_refuses_x25519();
    test_webpki_cookie_retry();
    test_webpki_retry_names_a_group();
    test_webpki_x25519_wipes_the_seed();
    test_webpki_p256_retry_hello_size();
    test_webpki_p256_retry();
    test_webpki_p256_share_refusals();
    test_webpki_p256_group_rules();
    test_webpki_p256_wipes();
    test_webpki_suites_hello();
#ifdef CH_CLIENT_AES_SUITES
    test_webpki_suite_list();
    test_webpki_suite_parser();
    test_webpki_suite_list_takes_back();
    test_webpki_suite_aes();
    test_webpki_suite_refusals();
    test_webpki_suite_psk_hash();
#endif
#if defined(CH_CPU_RUNTIME) && defined(CH_SUITE_AES_GCM)
    test_webpki_runtime_answers();
    test_webpki_runtime_without_aes();
#endif
    test_webpki_multiply_bit();
    test_webpki_cpu_values();
    test_webpki_ticket_hash();
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("webpki_session_test: all checks passed\n");
    return 0;
}
