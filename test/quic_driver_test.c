// The TRANSPORT=quic-nonblocking driver through its public entries: the rules
// ch_quic_init adds to the trust mode's, the staged ClientHello, a
// ServerHello delivered as CRYPTO bytes, the level rules RFC 9001
// §4.1.3 states, and the version rules test/quic_version_tests.h holds. No QUIC server speaks here.
// The ServerHello is one this file builds, with a key share it draws itself, so the driver installs
// the Handshake level and stops: every later message is encrypted under
// keys only a server holds. docs/quic.md, "What is still open", carries
// the interop debt that leaves. The last case fails that session and
// seals the one CONNECTION_CLOSE each level has to send (docs/decisions.md 57).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_message.h"
#include "quic.h"
#include "quic_initial.h"
#include "quic_packet.h"
#include "session_convert.h"
#include "test_cpu.h"
#include "test_random.h"
#include "x25519.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

static uint8_t rxbuf[CH_MIN_RXBUF];
static const uint8_t params[4] = {0x04, 0x01, 0x40, 0x00}; // copied into the hello, never read
static const ch_alpn_protocol alpn = {(const uint8_t *)"h3", 2};
static uint8_t pin[256]; // an RSA-2048 modulus shape: 256 bytes, odd
static ch_quic_priv q;

// Every level and direction cfg.on_level_ready reported, at CH_QUIC_LEVEL_BIT.
static uint8_t ready;
static void level_ready(void *io, uint8_t level, uint8_t direction) {
    (void)io;
    ready |= CH_QUIC_LEVEL_BIT(level, direction);
}

static void configure(ch_cfg *cfg) {
    memset(cfg, 0, sizeof *cfg);
    pin[sizeof pin - 1] = 1;
    cfg->buf = rxbuf;
    cfg->buf_len = sizeof rxbuf;
    cfg->server_pubkey = pin;
    cfg->server_pubkey_len = sizeof pin;
    cfg->alpn_protocols = &alpn;
    cfg->alpn_count = 1;
    cfg->transport_params = params;
    cfg->transport_params_len = sizeof params;
    cfg->quic_original_version = CH_QUIC_VERSION_1;
    cfg->on_level_ready = level_ready;
}

// One ServerHello, header included: the given suite, an empty
// legacy_session_id_echo, supported_versions naming TLS 1.3 and a
// key_share for x25519 drawn here. Returns its length.
static size_t build_server_hello(uint8_t *out, size_t cap, uint16_t suite) {
    uint8_t scalar[X25519_LEN];
    uint8_t share[X25519_LEN];
    uint8_t random[32];
    ch_rand_bytes(scalar, sizeof scalar);
    ch_rand_bytes(random, sizeof random);
    x25519_base(share, scalar);
    wbuf w;
    wb_init(&w, out, cap);
    wb_u8(&w, HS_SERVER_HELLO);
    size_t body = wb_mark(&w, 3);
    wb_u16(&w, 0x0303);
    wb_bytes(&w, random, sizeof random);
    wb_u8(&w, 0);
    wb_u16(&w, suite);
    wb_u8(&w, 0);
    size_t exts = wb_mark(&w, 2);
    wb_u16(&w, EXT_SUPPORTED_VERSIONS);
    wb_u16(&w, 2);
    wb_u16(&w, TLS13);
    wb_u16(&w, EXT_KEY_SHARE);
    wb_u16(&w, 2 + 2 + X25519_LEN);
    wb_u16(&w, CH_GROUP_X25519);
    wb_u16(&w, X25519_LEN);
    wb_bytes(&w, share, sizeof share);
    wb_patch16(&w, exts);
    wb_patch24(&w, body);
    CHECK(!w.err);
    return w.len;
}

// The rules quic.h adds to the trust mode's, refused one at a time, and
// what a refused session answers afterwards, then one rule of the trust
// mode's own: the PSK identity bound.
static void test_config_refusals(void) {
    ch_cfg cfg;
    configure(&cfg);
    cfg.alpn_count = 0; // RFC 9001 §8.1 makes ALPN mandatory
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL &&
          ch_quic_state(quic_public(&q)) == CH_ST_FAILED);
    configure(&cfg);
    cfg.transport_params_len = 0; // §8.2 makes the extension mandatory
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL);
    configure(&cfg);
    cfg.on_level_ready = NULL;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL);
    configure(&cfg);
    cfg.buf_len = CH_MIN_RXBUF - 1;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL);
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, params, sizeof params) == CH_EPROTO);
    CHECK(ch_quic_error_code(quic_public(&q)) != 0);

    // The trust mode's PSK identity bound, tls.c's as well: an identity of
    // CH_TICKET_ID_MAX bytes stages its hello, and one byte more or none at
    // all is refused with nothing staged.
    static uint8_t identity[CH_TICKET_ID_MAX + 1];
    static const uint8_t psk[32] = {1};
    configure(&cfg);
    cfg.server_pubkey = NULL;
    cfg.server_pubkey_len = 0;
    cfg.psk = psk;
    cfg.psk_len = sizeof psk;
    cfg.psk_id = identity;
    cfg.psk_id_len = CH_TICKET_ID_MAX;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK && q.tx_len > 0);
    cfg.psk_id_len = CH_TICKET_ID_MAX + 1;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL && q.tx_len == 0);
    cfg.psk_id_len = 0;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL && q.tx_len == 0);

    // The external PSK's length floor, tls.c's too: CH_PSK_LEN_MIN bytes
    // stage the hello, and one byte fewer is refused with nothing staged.
    cfg.psk_id_len = 9;
    cfg.psk_len = CH_PSK_LEN_MIN;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK && q.tx_len > 0);
    cfg.psk_len = CH_PSK_LEN_MIN - 1;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_EINVAL && q.tx_len == 0);
}

// The hello goes out whole at Initial, the connection ID installs the
// Initial level, and a ServerHello over CRYPTO bytes installs Handshake.
static void test_driver(void) {
    ch_cfg cfg;
    uint8_t out[CH_TX_STAGE];
    uint8_t hdr[5] = {0xc0, 0, 0, 0, 1};
    uint8_t pt[8] = {0};
    uint8_t pkt[64];
    uint8_t sh[128];
    uint8_t dcid[CH_QUIC_DCID_MAX + 1] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    size_t n = 0;
    size_t pkt_len = 0;
    configure(&cfg);
    ready = 0;
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK &&
          ch_quic_state(quic_public(&q)) == CH_ST_START);
    // Input waits until the caller has taken the staged hello.
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, 1) == CH_EINVAL);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_HANDSHAKE, out, sizeof out, &n) == CH_OK &&
          n == 0);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, 8, &n) == CH_ECAP);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, sizeof out, &n) == CH_OK);
    CHECK(n > 4 && out[0] == HS_CLIENT_HELLO && (((size_t)out[2] << 8) | out[3]) == n - 4);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, sizeof out, &n) == CH_OK &&
          n == 0);
    // No packet is protected before its level's keys are installed.
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 1, 1, hdr, sizeof hdr,
                       pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, sizeof dcid) ==
          CH_EINVAL); // one past RFC 9000 §17.2
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, 8) == CH_OK);
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 1, 1, hdr, sizeof hdr,
                       pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(pkt_len == sizeof hdr + sizeof pt + GCM_TAG);
    // A packet sealed under the client's Initial key does not open under
    // the server's: the tag fails, and §5.5 leaves the session live.
    uint64_t pn = 0;
    size_t pt_len = 0;
    uint8_t key_set = 0;
    CHECK(ch_quic_open(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, pkt, pkt_len, 4, 0, 0,
                       &key_set, &pn, &pt_len) == CH_QUIC_DISCARD);
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_START);
    // The ServerHello in two pieces: the driver waits for a whole message.
    size_t sh_len = build_server_hello(sh, sizeof sh, SUITE_CHACHA20_POLY1305_SHA256);
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, 10) == CH_OK && ready == 0);
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh + 10, sh_len - 10) == CH_OK);
    CHECK(ready == (CH_QUIC_LEVEL_BIT(CH_LEVEL_HANDSHAKE, CH_KEY_READ) |
                    CH_QUIC_LEVEL_BIT(CH_LEVEL_HANDSHAKE, CH_KEY_WRITE)));
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_START);
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 1, 1, hdr,
                       sizeof hdr, pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_APPLICATION, CH_QUIC_VERSION_1, 1, 1, hdr,
                       sizeof hdr, pt, sizeof pt, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    // Bytes at a level this client has left: §4.1.3's PROTOCOL_VIOLATION.
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len) == CH_EPROTO);
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_FAILED &&
          ch_quic_error_code(quic_public(&q)) == 0x0a);
    CHECK(ch_quic_alert(quic_public(&q)) == ALERT_UNEXPECTED_MESSAGE);
    // quic_fail wrote the alert for alert.h's call too, and QUIC reads no
    // peer alert.
    CHECK(ch_alert_sent(ch_quic_tls(quic_public(&q))) == ALERT_UNEXPECTED_MESSAGE &&
          ch_alert_received(ch_quic_tls(quic_public(&q))) == 0);
    ch_quic_close(quic_public(&q));
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_CLOSED &&
          ch_quic_error_code(quic_public(&q)) == 0);
    CHECK(ch_alert_sent(ch_quic_tls(quic_public(&q))) == ALERT_UNEXPECTED_MESSAGE);
}

// A ServerHello naming a suite this client never offered kills the
// session, and RFC 9001 §4.8 carries the alert as 0x0100 plus its value.
static void test_server_hello_refused(void) {
    ch_cfg cfg;
    uint8_t out[CH_TX_STAGE];
    uint8_t sh[128];
    size_t n = 0;
    configure(&cfg);
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, sizeof out, &n) == CH_OK &&
          n > 0);
    size_t sh_len = build_server_hello(sh, sizeof sh, 0x1301); // TLS_AES_128_GCM_SHA256
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len) == CH_EPROTO);
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_FAILED &&
          ch_quic_alert(quic_public(&q)) == ALERT_ILLEGAL_PARAMETER);
    CHECK(ch_quic_error_code(quic_public(&q)) == 0x0100 + ALERT_ILLEGAL_PARAMETER);
    CHECK(ch_alert_sent(ch_quic_tls(quic_public(&q))) == ALERT_ILLEGAL_PARAMETER);
}

static int all_zero(const void *p, size_t n) {
    const uint8_t *b = p;
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= b[i];
    }
    return acc == 0;
}

// One CONNECTION_CLOSE frame of type 0x1c: the error code as a two-byte
// variable-length integer, CRYPTO as the frame type, and a reason phrase
// of reason_len bytes, which the boundary test sets so the packet is
// CH_QUIC_CLOSE_MAX bytes long. Returns its length.
static size_t close_frame(uint8_t *f, uint64_t code, size_t reason_len) {
    f[0] = 0x1c;
    f[1] = (uint8_t)(0x40 | (code >> 8));
    f[2] = (uint8_t)code;
    f[3] = 0x06;
    f[4] = (uint8_t)(0x40 | (reason_len >> 8));
    f[5] = (uint8_t)reason_len;
    memset(f + 6, 'r', reason_len);
    return 6 + reason_len;
}

// A client that fails after the ServerHello keeps its Initial and
// Handshake write keys and nothing else, seals one CONNECTION_CLOSE at
// each, and wipes each level's keys right after its one seal. The server
// side is the test itself: quic_initial_open under the server's label
// opens the Initial close, and a copy of the Handshake send keys taken
// before the failure opens the Handshake close.
static void test_close_after_failure(void) {
    static uint8_t frame[CH_QUIC_CLOSE_MAX];
    static uint8_t pkt[CH_QUIC_CLOSE_MAX + 1];
    ch_cfg cfg;
    uint8_t out[CH_TX_STAGE];
    uint8_t sh[128];
    uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    uint8_t hdr[6] = {0xc0, 0, 0, 0, 1, 7}; // pn 7 in the last byte, pn_len 1
    size_t n = 0;
    size_t pkt_len = 0;
    uint64_t pn = 0;
    size_t pt_len = 0;
    uint8_t key_set = 0;
    configure(&cfg);
    CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK);
    CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, sizeof out, &n) == CH_OK);
    CHECK(ch_quic_initial_keys(quic_public(&q), dcid, sizeof dcid) == CH_OK);
    size_t sh_len = build_server_hello(sh, sizeof sh, SUITE_CHACHA20_POLY1305_SHA256);
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len) == CH_OK);
    size_t frame_len = close_frame(frame, 0x0a, 0);
    // A live session sends no close.
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    quic_keys handshake_tx = q.handshake_tx;
    quic_hp_key handshake_hp_tx = q.handshake_hp_tx;

    // Bytes at a level this client has left: §4.1.3's PROTOCOL_VIOLATION.
    CHECK(ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len) == CH_EPROTO);
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_FAILED &&
          ch_quic_error_code(quic_public(&q)) == 0x0a);
    // Every read key is zero and every read bit clear; the two write keys
    // the client had are still there, and nothing else is.
    CHECK(all_zero(&q.handshake_rx, sizeof q.handshake_rx));
    CHECK(all_zero(&q.handshake_hp_rx, sizeof q.handshake_hp_rx));
    CHECK(all_zero(q.app_rx, sizeof q.app_rx) && all_zero(&q.app_hp_rx, sizeof q.app_hp_rx));
    CHECK(all_zero(q.t.rd_secret, sizeof q.t.rd_secret));
    CHECK(all_zero(q.t.wr_secret, sizeof q.t.wr_secret));
    CHECK(all_zero(&q.hs, sizeof q.hs));
    CHECK(q.levels_ready == (CH_QUIC_LEVEL_BIT(CH_LEVEL_INITIAL, CH_KEY_WRITE) |
                             CH_QUIC_LEVEL_BIT(CH_LEVEL_HANDSHAKE, CH_KEY_WRITE)));
    CHECK(memcmp(&q.handshake_tx, &handshake_tx, sizeof handshake_tx) == 0);
    CHECK(memcmp(&q.handshake_hp_tx, &handshake_hp_tx, sizeof handshake_hp_tx) == 0);
    CHECK(q.initial_dcid_len == sizeof dcid);

    // No packet opens and no ordinary seal runs on the failed session. The
    // Initial open is the one that matters: the connection ID it derives
    // from is still stored, for the close below.
    CHECK(ch_quic_seal(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 7, 1, hdr, sizeof hdr,
                       frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(quic_initial_seal(CH_QUIC_ENDPOINT_SERVER, CH_QUIC_VERSION_1, dcid, sizeof dcid, 7, 1,
                            hdr, sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(ch_quic_open(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, pkt, pkt_len,
                       sizeof hdr - 1, 0, 0, &key_set, &pn, &pt_len) == CH_EINVAL);

    // The Initial close, at CH_QUIC_CLOSE_MAX exactly: one byte more is
    // refused and keeps the keys. The packet is filled the way a client
    // fills its Initial to 1200 bytes (RFC 9000 §14.1): a short
    // CONNECTION_CLOSE frame, then PADDING frames, each one zero byte.
    size_t close_len = close_frame(frame, ch_quic_error_code(quic_public(&q)), 0);
    size_t padded_len = CH_QUIC_CLOSE_MAX - sizeof hdr - GCM_TAG;
    memset(frame + close_len, 0x00, padded_len + 1 - close_len);
    frame_len = padded_len + 1;
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(q.initial_dcid_len == sizeof dcid);
    frame_len = padded_len;
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(pkt_len == CH_QUIC_CLOSE_MAX);
    CHECK(q.initial_dcid_len == 0 && all_zero(q.initial_dcid, sizeof q.initial_dcid));
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_INITIAL, CH_QUIC_VERSION_1, 8, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(quic_initial_open(CH_QUIC_ENDPOINT_SERVER, CH_QUIC_VERSION_1, dcid, sizeof dcid, pkt,
                            pkt_len, sizeof hdr - 1, 0, &pn, &pt_len) == CH_OK);
    CHECK(pn == 7 && pt_len == frame_len && memcmp(pkt + sizeof hdr, frame, frame_len) == 0);

    // The Handshake close. A short buffer seals nothing and keeps the keys.
    frame_len = close_frame(frame, ch_quic_error_code(quic_public(&q)), 0);
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt,
                             sizeof hdr + frame_len + GCM_TAG - 1, &pkt_len) == CH_ECAP);
    CHECK(memcmp(&q.handshake_tx, &handshake_tx, sizeof handshake_tx) == 0);
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_OK);
    CHECK(all_zero(&q.handshake_tx, sizeof q.handshake_tx));
    CHECK(all_zero(&q.handshake_hp_tx, sizeof q.handshake_hp_tx));
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 8, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(quic_packet_open_handshake(TEST_SESSION_CPU, &handshake_tx, &handshake_hp_tx, pkt,
                                     pkt_len, sizeof hdr - 1, 0, &pn, &pt_len) == CH_OK);
    CHECK(pn == 7 && pt_len == frame_len && memcmp(pkt + sizeof hdr, frame, frame_len) == 0);

    // No 1-RTT keys existed, so no 1-RTT close is pending, and none is left.
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_APPLICATION, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
    CHECK(q.levels_ready == 0 && ch_quic_state(quic_public(&q)) == CH_ST_FAILED);
    CHECK(ch_quic_error_code(quic_public(&q)) == 0x0a);
    ch_quic_close(quic_public(&q));
    CHECK(ch_quic_seal_close(quic_public(&q), CH_LEVEL_HANDSHAKE, CH_QUIC_VERSION_1, 7, 1, hdr,
                             sizeof hdr, frame, frame_len, pkt, sizeof pkt, &pkt_len) == CH_EINVAL);
}

// RFC 9001 §4.1.3 (INV-39): the ServerHello's Initial delivery with one
// byte after it leaves Initial data unread when the Handshake keys
// arrive, which is PROTOCOL_VIOLATION. The same delivery without the
// byte installs the Handshake level.
static void test_server_hello_ends_level(void) {
    for (size_t extra = 0; extra <= 1; extra++) {
        ch_cfg cfg;
        uint8_t out[CH_TX_STAGE];
        uint8_t sh[129];
        size_t n = 0;
        configure(&cfg);
        CHECK(ch_quic_init(quic_public(&q), &cfg) == CH_OK);
        CHECK(ch_quic_crypto_out(quic_public(&q), CH_LEVEL_INITIAL, out, sizeof out, &n) == CH_OK &&
              n > 0);
        size_t sh_len = build_server_hello(sh, sizeof sh - 1, SUITE_CHACHA20_POLY1305_SHA256);
        sh[sh_len] = 0;
        int rc = ch_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, sh, sh_len + extra);
        if (extra == 0) {
            CHECK(rc == CH_OK && ch_quic_state(quic_public(&q)) == CH_ST_START);
        } else {
            CHECK(rc == CH_EPROTO && ch_quic_state(quic_public(&q)) == CH_ST_FAILED);
            CHECK(ch_quic_error_code(quic_public(&q)) == 0x0a &&
                  ch_quic_alert(quic_public(&q)) == ALERT_UNEXPECTED_MESSAGE);
        }
        ch_quic_close(quic_public(&q));
    }
}

// The version rules, which read configure, build_server_hello and CHECK
// above.
#include "quic_pn_tests.h"
#include "quic_version_tests.h"
#include "session_report_tests.h"

// ch_result_text (result.h) for the two codes a QUIC build adds: each has a text of its own,
// apart from the shared codes' texts and from the text of an unknown code.
static void test_result_text(void) {
    const char *discard = ch_result_text(CH_QUIC_DISCARD);
    const char *limit = ch_result_text(CH_QUIC_AEAD_LIMIT);
    CHECK(strcmp(discard, "the packet did not open; drop it") == 0);
    CHECK(strcmp(limit, "too many packets failed to open; close the connection") == 0);
    CHECK(strcmp(discard, ch_result_text(CH_EINVAL)) != 0);
    CHECK(strcmp(limit, ch_result_text(-100)) != 0);
}

int main(void) {
    test_result_text();
    test_session_report();
    test_config_refusals();
    test_driver();
    test_server_hello_refused();
    test_close_after_failure();
    test_server_hello_ends_level();
    test_versions();
    test_packet_numbers();
    if (failures == 0) {
        (void)printf("quic_driver: the driver stages, installs and refuses as quic.h states\n");
    }
    return failures != 0;
}
