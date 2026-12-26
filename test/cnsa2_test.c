// The PROFILE=cnsa2 client over a mock transport (docs/decisions.md 151):
// ch_connect's refusals of every authentication but an external PSK, the
// ClientHello's one suite, one group and SHA-384 binder, the largest hello
// against CH_HELLO_MAX, and the ServerHello refusals. A mock server then
// runs two whole handshakes: one under the external PSK and one that
// resumes the ticket it issued (test/cnsa2_mock.h). It keys every record
// with TLS_AES_256_GCM_SHA384. The Makefile builds this file under the
// profile's defines, once for each of TRUST=raw-rsa and TRUST=ca-rsa, and
// once for each of TRUST=raw-mldsa and TRUST=ca-mldsa, where the mock also
// authenticates by an ML-DSA-87 signature (test/cnsa2_mldsa_cases.h).
// There it also asks the client for a certificate, which the client signs
// with its ML-DSA-87 slot (test/cnsa2_mldsa_client_cases.h). The Makefile
// also builds it for TRUST=raw-mldsa and TRUST=ca-mldsa outside the
// profile, which run the ML-DSA-87 cases alone, over ChaCha20-Poly1305
// and the X25519MLKEM768 hybrid (docs/decisions.md 295).
// test/cnsa2_quic_test.c runs the same mock over QUIC, and test/e2e.sh
// runs the profile against OpenSSL.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_auth.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "keysched.h"
#include "mlkem.h"
#include "record.h"
#include "session_convert.h"
#include "sha256.h"
#include "test_random.h"
#include "test_read.h"
#include "test_widemul.h"
#include "test_write.h"
#include "tls.h"
#include "transcript.h"
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
#include "tcp_nonblocking.h"
#endif

#if !defined(CH_PROFILE_CNSA2) && !defined(CH_PIN_MLDSA)
#error "test/cnsa2_test.c needs -DCH_PROFILE_CNSA2 or -DCH_PIN_MLDSA"
#endif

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

#include "cnsa2_mock.h"
#include "cnsa2_mock_client.h"

// The queue holds a whole server flight. An ML-DSA-87 flight carries up to
// three certificates of CH_X509_MAX bytes, one more than the profile
// admits, and a 4627-byte signature.
#ifdef CH_PIN_MLDSA
#define MOCK_FLIGHT_MAX (3 * (CH_X509_MAX + 5) + 8 + 5000 + 2048)
#else
#define MOCK_FLIGHT_MAX (128 + MLKEM_CT_LEN)
#endif
#define MOCK_QUEUE_MAX (MOCK_FLIGHT_MAX + 4096)
// The most plaintext one record of the mock's flight carries.
#define MOCK_RECORD_PT 4096
// The client's last flight, which the mock reassembles: a Certificate of
// one ML-DSA-87 leaf, its CertificateVerify and the Finished, or the
// Finished alone.
#ifdef CH_PIN_MLDSA
#define MOCK_CLIENT_FLIGHT_MAX (CH_X509_MAX + 16 + 8 + 5000 + 4 + MOCK_HASH_LEN)
#else
#define MOCK_CLIENT_FLIGHT_MAX (4 + MOCK_HASH_LEN)
#endif
// The most plaintext one record of the client's carries: CH_TX_PT, which
// a device object never raises, and the inner type byte.
#define MOCK_CLIENT_RECORD_PT 1024

// The mock transport. send captures the ClientHello and opens every
// record after it; recv answers the hello with the ServerHello in the
// clear and EncryptedExtensions and Finished in one record under s_hs.
// The client Finished gets a NewSessionTicket, and each application data
// record is echoed. With answer clear, recv fails at once, which is how
// the config tests see a config that passed validation: CH_EIO, not
// CH_EINVAL.
typedef struct {
    cnsa2_mock m;
    int answer;
    int sends;
    int rendered;
    uint8_t echo[64];
    size_t echo_len;
    uint8_t queue[MOCK_QUEUE_MAX];
    size_t queue_len;
    size_t queue_off;
    uint8_t client_flight[MOCK_CLIENT_FLIGHT_MAX];
    size_t client_flight_len;
    rec_dir wr;
    rec_dir rd;
    int keys;
} mock_server;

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

static void push_sealed(mock_server *s, uint8_t type, const uint8_t *msg, size_t n) {
    size_t out_len = 0;
    CHECK(rec_seal(&s->wr, type, msg, n, s->queue + s->queue_len, sizeof s->queue - s->queue_len,
                   &out_len) == 0);
    s->queue_len += out_len;
}

// Seals each handshake message of the n bytes at msg in records of at
// most MOCK_RECORD_PT bytes, and no record holds the end of one message
// and the start of the next, as OpenSSL writes them.
static void push_messages(mock_server *s, const uint8_t *msg, size_t n) {
    rbuf r;
    rb_init(&r, msg, n);
    while (rb_left(&r) >= 4) {
        rbuf header = r;
        (void)rb_u8(&header);
        size_t len = 4 + rb_u24(&header);
        const uint8_t *m = rb_bytes(&r, len);
        CHECK(m != NULL);
        if (m == NULL) {
            return;
        }
        for (size_t off = 0; off < len; off += MOCK_RECORD_PT) {
            size_t take = len - off < MOCK_RECORD_PT ? len - off : MOCK_RECORD_PT;
            push_sealed(s, REC_HANDSHAKE, m + off, take);
        }
    }
}

static void render_flight(mock_server *s) {
    static uint8_t msg[MOCK_FLIGHT_MAX];
    push_clear(s, msg, mock_server_hello(&s->m, msg, sizeof msg));
    REC_DIR_INIT_SUITE(&s->wr, s->m.s_hs, MOCK_SUITE);
    REC_DIR_INIT_SUITE(&s->rd, s->m.c_hs, MOCK_SUITE);
    s->keys = 1;
    push_messages(s, msg, mock_server_flight(&s->m, NULL, 0, msg, sizeof msg));
    REC_DIR_INIT_SUITE(&s->wr, s->m.s_ap, MOCK_SUITE);
}

// Appends the n handshake bytes at pt to the client's last flight, and
// takes each whole message. The client Finished gets a NewSessionTicket,
// and the records after it open under the client's application secret.
static void take_handshake(mock_server *s, const uint8_t *pt, size_t n) {
    const size_t space = sizeof s->client_flight;
    CHECK(s->client_flight_len <= space && n <= space - s->client_flight_len);
    if (s->client_flight_len > space || n > space - s->client_flight_len) {
        return;
    }
    memcpy(s->client_flight + s->client_flight_len, pt, n);
    s->client_flight_len += n;
    rbuf r;
    rb_init(&r, s->client_flight, s->client_flight_len);
    size_t off = 0;
    while (rb_left(&r) >= 4) {
        // The type byte and the 3-byte length of the next message.
        rbuf head = r;
        (void)rb_u8(&head);
        size_t len = 4 + (size_t)rb_u24(&head);
        if (len > rb_left(&r)) {
            break;
        }
        const uint8_t *msg = rb_bytes(&r, len);
        off += len;
        if (mock_client_message(&s->m, msg, len)) {
            REC_DIR_INIT_SUITE(&s->rd, s->m.c_ap, MOCK_SUITE);
            uint8_t ticket[64];
            size_t ticket_len = mock_ticket(ticket, sizeof ticket);
            push_sealed(s, REC_HANDSHAKE, ticket, ticket_len);
        }
    }
    memmove(s->client_flight, s->client_flight + off, s->client_flight_len - off);
    s->client_flight_len -= off;
}

// Opens one record the client sent after its hello.
static void take_record(mock_server *s, const uint8_t *p, size_t n) {
    uint8_t pt[MOCK_CLIENT_RECORD_PT];
    size_t pt_len = 0;
    uint8_t type = 0;
    if (!s->keys || p[0] == REC_CCS || rec_open(&s->rd, p, n, pt, sizeof pt, &pt_len, &type) != 0) {
        return;
    }
    if (type == REC_HANDSHAKE && !s->m.client_finished_ok) {
        take_handshake(s, pt, pt_len);
    } else if (type == REC_APPDATA && pt_len <= sizeof s->echo) {
        memcpy(s->echo, pt, pt_len);
        s->echo_len = pt_len;
        push_sealed(s, REC_APPDATA, pt, pt_len);
    }
}

static int mock_send(void *io, const uint8_t *p, size_t n) {
    mock_server *s = io;
    s->sends++;
    if (s->m.hello_len == 0 && n > REC_HDR && p[0] == REC_HANDSHAKE && n - REC_HDR <= CH_TX_STAGE) {
        memcpy(s->m.hello, p + REC_HDR, n - REC_HDR);
        s->m.hello_len = n - REC_HDR;
        return (int)n;
    }
    const uint8_t *rec = p;
    size_t left = n;
    while (left >= REC_HDR) {
        size_t len = REC_HDR + (((size_t)rec[3] << 8) | rec[4]);
        if (len > left) {
            break;
        }
        take_record(s, rec, len);
        rec += len;
        left -= len;
    }
    return (int)n;
}

static int mock_recv(void *io, uint8_t *p, size_t n) {
    mock_server *s = io;
    if (!s->answer || s->m.hello_len == 0) {
        return -1;
    }
    if (!s->rendered) {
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

static uint8_t rxbuf[CH_MIN_RXBUF];
static ch_saved_ticket saved;
static int tickets;

static void on_ticket(void *io, const ch_ticket *ticket) {
    (void)io;
    tickets++;
    CHECK(ticket->psk_len == MOCK_HASH_LEN);
    CHECK(ch_ticket_save(&saved, ticket) == 0);
}

// A valid profile config: the external PSK and nothing else.
static ch_cfg valid_cfg(mock_server *s) {
    memset(s, 0, sizeof *s);
    ch_cfg cfg = {0};
    cfg.buf = rxbuf;
    cfg.buf_len = sizeof rxbuf;
#ifndef CH_TRANSPORT_TCP_NONBLOCKING
    // A tcp-nonblocking session sends through no send and reads through no
    // recv, and its init refuses either one (tcp_nonblocking.h).
    cfg.send = mock_send;
    cfg.recv = mock_recv;
#endif
    cfg.io = s;
    cfg.psk = external_psk;
    cfg.psk_len = sizeof external_psk;
    cfg.psk_id = external_id;
    cfg.psk_id_len = sizeof external_id;
    cfg.on_ticket = on_ticket;
    return cfg;
}

#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// The handshake through ch_tcp_init, ch_tcp_out and ch_tcp_in,
// with the mock's send and recv as the caller's socket. Returns what
// ch_connect would: CH_OK once connected, the refusal or failure code, or
// CH_EIO when the mock has nothing more to answer. The records after the
// handshake are test_read's and test_write's, which read them through the
// session's recv, mock_recv, and write them through its send, mock_send
// (test/test_read.h, test/test_write.h). The test sets mock_send on the
// session's copy of cfg after init and mock_recv once connected, and the
// configuration sets neither.
static ch_tcp_priv record;
static int test_connect(ch_tls_priv **t, const ch_cfg *cfg) {
    *t = &record.t;
    test_read_reset();
    int rc = ch_tcp_init(tcp_public(&record), cfg);
    if (rc == CH_OK) {
        record.t.cfg.send = mock_send;
    }
    while (rc == CH_OK) {
        static uint8_t wire[MOCK_QUEUE_MAX];
        size_t n = 0;
        rc = ch_tcp_out(tcp_public(&record), wire, sizeof wire, &n);
        CHECK(n <= sizeof wire);
        if (rc == CH_OK && n > 0 && n <= sizeof wire) {
            CHECK(mock_send(cfg->io, wire, n) == (int)n);
            continue;
        }
        if (rc != CH_OK || ch_tcp_state(tcp_public(&record)) == CH_ST_CONNECTED) {
            break;
        }
        int got = mock_recv(cfg->io, wire, sizeof wire);
        if (got <= 0) {
            return CH_EIO;
        }
        size_t off = 0;
        while (rc == CH_OK && off < (size_t)got) {
            size_t used = 0;
            rc = ch_tcp_in(tcp_public(&record), wire + off, (size_t)got - off, &used);
            off += used;
        }
    }
    record.t.cfg.recv = mock_recv;
    return rc;
}
#else
static ch_tls_priv session;
static int test_connect(ch_tls_priv **t, const ch_cfg *cfg) {
    *t = &session;
    return ch_connect(tls_public(&session), cfg);
}
#endif

#include "cnsa2_cases.h"
#ifdef CH_PIN_MLDSA
#include "cnsa2_mldsa_cases.h"
#include "cnsa2_mldsa_client_cases.h"
#endif

int main(void) {
#ifdef CH_PROFILE_CNSA2
    test_cnsa2_cfg();
    test_cnsa2_hello();
    test_cnsa2_hello_boundary();
    test_cnsa2_handshake();
    test_cnsa2_server_hello_refusals();
#endif
#ifdef CH_PIN_MLDSA
    test_cnsa2_mldsa();
    test_cnsa2_mldsa_client();
#endif
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("cnsa2_test: all checks passed\n");
    return 0;
}
