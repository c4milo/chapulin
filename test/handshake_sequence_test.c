// Sequence differential for the handshake state machine
// (https://github.com/c4milo/chapulin/issues/3): enumerate every server
// message sequence up to a depth, render each as real TLS records over a mock
// transport, run the real client, and require its accept/reject verdict to
// equal the Lean model's handshake_sequence oracle. One letter per server
// message: S ServerHello, H HelloRetryRequest, E EncryptedExtensions, C
// Certificate, R CertificateRequest, V CertificateVerify, F Finished, N
// NewSessionTicket, K KeyUpdate, A application data, L close_notify. The mock
// server derives real keys from the captured ClientHello, so ServerHello,
// Finished MACs, and record protection are genuine — a wrong transcript or
// schedule shows up as a divergence. Only the pinned-mode signature check is
// stubbed (V means "signature valid").
//
// Domain: this oracle models raw-pin mode. The client here links
// without CH_TRUST_CA, and the spec's `pinned` Mode means a pinned
// server key. CA-mode builds run the same message-order state machine
// but replace the server_auth check with certificate verification, and
// no sequence oracle covers that arm — only the e2e run exercises
// CA-mode sequencing. This is an accepted, recorded limitation.
//
// Its own binary with a private main, like drbg_test; the link line is
// the library sources minus p256.c/rsa.c/rsa_mont.c plus the stubs here.
//
// `--shard K/N` checks only the sequences whose index in the enumeration
// order is K mod N, so N processes, K = 0 to N-1, split the run between
// them and together check every sequence once. The script
// test/handshake_sequence_shards.sh starts one per core. With no
// argument the binary checks every sequence, as one process.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>
#include <time.h>

#include "buf.h"
#include "ch_assert.h"
#include "diff_driver.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "keysched.h"
#include "p256.h"
#include "record.h"
#include "rsa.h"
#include "session_convert.h"
#include "test_random.h"
#include "tls.h"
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

// V renders a CertificateVerify with dummy signature bytes and these
// stubs supply the verdict, so message order and pin-slot selection —
// not signature math — is what runs here. When stub_accept is set, only
// that exact key object verifies (a pointer compare: server_auth passes
// the cfg's own pin pointers through), which is what makes the slot
// tests below mean something. Both verifiers exist so both PIN builds
// link; rsa_test, wycheproof, and the e2e cover the real ones.
static const uint8_t *stub_accept; // NULL accepts any key

int rsa_pss_verify(const uint8_t *n, size_t n_len, const uint8_t msg_hash[32], const uint8_t *sig,
                   size_t sig_len) {
    (void)n_len;
    (void)msg_hash;
    (void)sig;
    (void)sig_len;
    return stub_accept == NULL || n == stub_accept;
}

int p256_ecdsa_verify(const uint8_t pub[64], const uint8_t msg_hash[32], const uint8_t *sig_der,
                      size_t sig_len) {
    (void)msg_hash;
    (void)sig_der;
    (void)sig_len;
    return stub_accept == NULL || pub == stub_accept;
}

#define ALPHABET "SHECRVFNKAL"
#define ALPHA_N 11
// The messages a flight can hold: everything the client may take before
// it connects. Spec.Handshake.accepts_decompose bounds a flight at seven
// messages under a pinned key, so enumerating these to depth 7 covers
// every flight the model admits — the full alphabet at depth 5 cannot,
// since HSERCVF is seven long. A PSK flight is at most four messages,
// which the full alphabet covers; its run goes to depth 6, as it did
// before the request joined the flight, and costs a seventh of the
// pinned one.
#define FLIGHT_ALPHABET "SHECRVF"
#define FLIGHT_N 7
#define FLIGHT_DEPTH_PINNED 7
#define FLIGHT_DEPTH_PSK 6
#define DEPTH_MAX 8

// The client's receive buffer. ch_connect refuses a buffer under
// CH_MIN_RXBUF (cfg.h), and the client derives its record_size_limit
// from the buffer it gets, so the mock's over-limit record reads the
// size from here instead of restating it as a literal.
//
// The buffer sits 512 bytes above the floor because the floor holds an
// honest ServerHello record exactly (cfg.h derives it that way in the
// hybrid build). Two cases in the alert table send a larger one on
// purpose: MUT_SH_ECHO adds a session_id_echo byte, and the second
// ServerHello of "SS" arrives sealed, which adds a content-type byte
// and a 16-byte tag. At the floor the client refuses both as records it
// cannot buffer and reports decode_error, so neither case reaches the
// field check it asserts. The classic floor is 512, which makes this
// the 1024 that build has always used.
#define HANDSHAKE_SEQUENCE_RXBUF (CH_MIN_RXBUF + 512)

#include "handshake_sequence_server.h"

// Why the client rejected, for the divergence report: transport
// exhaustion (the sequence ended before the client was satisfied) is a
// different failure than a record the client refused.
static const char *reject_why;

// Runs the real client over one sequence. Accept (1) iff ch_connect
// succeeds and the tail drains with every letter consumed; queue
// exhaustion after full consumption is the normal end, not an error.
static mock_server srv;                 // file scope so tests can read captured alerts
static ch_tls_priv client_session;      // and the accepted pin slot
static uint8_t test_pin2[TEST_PIN_LEN]; // slot B, wired when use_pin2 is set
static int use_pin2;
static int use_require_pq; // sets cfg.require_pq on every case while set

static void case_config(ch_cfg *cfg, uint8_t *rxbuf, size_t rxlen, int psk) {
    memset(cfg, 0, sizeof *cfg);
    cfg->buf = rxbuf;
    cfg->buf_len = rxlen;
    cfg->send = mock_send;
    cfg->recv = mock_recv;
    cfg->io = &srv;
    cfg->require_pq = use_require_pq;
    if (psk) {
        // The length derives from the literal so the two cannot drift.
        static const char psk_identity[] = "handshake_sequence";
        cfg->psk = test_psk;
        cfg->psk_len = sizeof test_psk;
        cfg->psk_id = (const uint8_t *)psk_identity;
        cfg->psk_id_len = sizeof psk_identity - 1;
        return;
    }
    cfg->server_pubkey = test_pin;
    cfg->server_pubkey_len = sizeof test_pin;
    if (use_pin2) {
        cfg->server_pubkey2 = test_pin2;
        cfg->server_pubkey2_len = sizeof test_pin2;
    }
}

// Drains the post-handshake tail with ch_read: accept (1) iff every
// letter is consumed before close_notify or transport EOF cuts it off.
// After close_notify ch_read returns 0 without reading (RFC 9846 §6.1:
// what follows a closure alert is ignored), so a letter after L is never
// consumed and the case rejects, as the model's closed state takes no
// message.
static int drain_tail(void) {
    for (;;) {
        if (seq_spent(&srv)) {
            return 1; // every letter consumed, session still alive
        }
        uint8_t out[64];
        int got = ch_read(tls_public(&client_session), out, sizeof out);
        if (got > 0) {
            continue;
        }
        if (got == 0) {
            if (seq_spent(&srv)) {
                return 1; // clean close_notify ended the sequence
            }
            reject_why = "letters left after close_notify";
            return 0;
        }
        if (got == CH_EIO && seq_spent(&srv)) {
            return 1; // the tail drained; only the transport EOF is left
        }
        reject_why = "tail refused a record";
        return 0;
    }
}

static int run_case(const char *letters, size_t n, int psk) {
    memset(&srv, 0, sizeof srv);
    srv.seq = letters;
    srv.len = n;
    srv.psk = psk;
    sha256_init(&srv.transcript);

    static uint8_t rxbuf[HANDSHAKE_SEQUENCE_RXBUF];
    ch_cfg cfg;
    case_config(&cfg, rxbuf, sizeof rxbuf, psk);

    reject_why = "accepted";
    int rc = ch_connect(tls_public(&client_session), &cfg);
    if (rc == CH_EINVAL) {
        reject_why = "config refused before a byte was sent";
        return 0;
    }
    if (rc != CH_OK) {
        reject_why = rc == CH_EIO && seq_spent(&srv) ? "handshake starved (sequence too short)"
                                                     : "handshake refused a record";
        return 0;
    }
    return drain_tail();
}

#include "handshake_sequence_fail_tests.h"

static long mismatches;

static void check_one(const char *letters, size_t len, int psk) {
    int c = run_case(letters, len, psk);
    const char *why = reject_why;
    // Sized from the longest command this builds, so renaming the op
    // resizes the buffer instead of overflowing it.
    char cmd[sizeof "handshake_sequence pinned " + DEPTH_MAX];
    char reply[16];
    (void)snprintf(cmd, sizeof cmd, "handshake_sequence %s %s", psk ? "psk" : "pinned",
                   len > 0 ? letters : "-");
    query(cmd, reply, sizeof reply);
    comparisons++;
    if (c != (strcmp(reply, "1") == 0)) {
        mismatches++;
        (void)fprintf(stderr, "handshake_sequence mismatch: mode=%s seq=%s C=%d spec=%s (C: %s)\n",
                      psk ? "psk" : "pinned", len > 0 ? letters : "-", c, reply, why);
    }
}

// The shard this process checks: every sequence whose index in the
// enumeration order is shard_index mod shard_count. Without --shard the
// process checks shard 0 of 1, which is every sequence.
static long shard_index = 0;
static long shard_count = 1;
static int sharded;     // set by --shard, which also prints the whole count
static long enumerated; // sequences the enumeration has generated, in every shard

// Reads the K/N that follows --shard into shard_index and shard_count,
// and exits unless 0 <= K < N.
static void parse_shard(const char *value) {
    char *end = NULL;
    long k = strtol(value, &end, 10);
    if (end == value || *end != '/') {
        die("--shard takes K/N, for example 0/4");
    }
    const char *count_text = end + 1;
    long n = strtol(count_text, &end, 10);
    if (end == count_text || *end != 0 || n < 1 || k < 0 || k >= n) {
        die("--shard K/N needs 0 <= K < N");
    }
    shard_index = k;
    shard_count = n;
    sharded = 1;
}

// Counts one sequence of the enumeration, and checks it when its index
// falls in this process's shard.
static void enumerate_one(const char *letters, size_t len, int psk) {
    long index = enumerated;
    enumerated++;
    if (index % shard_count == shard_index) {
        check_one(letters, len, psk);
    }
}

// Every sequence over the given alphabet of each length 0..depth, one
// mode. The two callers below differ only in which letters they draw.
static void run_alphabet(const char *alphabet, int alpha_n, int depth, int psk) {
    for (int len = 0; len <= depth; len++) {
        int idx[DEPTH_MAX] = {0};
        for (;;) {
            char letters[DEPTH_MAX + 1];
            for (int i = 0; i < len; i++) {
                letters[i] = alphabet[idx[i]];
            }
            letters[len] = 0;
            enumerate_one(letters, (size_t)len, psk);
            int i = len - 1;
            while (i >= 0 && ++idx[i] == alpha_n) {
                idx[i] = 0;
                i--;
            }
            if (i < 0) {
                break;
            }
        }
    }
}

// Every sequence over the alphabet of each length 0..depth, one mode.
static void run_all(int depth, int psk) {
    run_alphabet(ALPHABET, ALPHA_N, depth, psk);
}

// Every flight of each length up to the mode's depth. Dropping the
// four post-handshake letters shrinks the space far more than the extra
// depth grows it, so this costs less than the full sweep and reaches
// flights the full sweep never does.
static void run_flights(int psk) {
    run_alphabet(FLIGHT_ALPHABET, FLIGHT_N, psk ? FLIGHT_DEPTH_PSK : FLIGHT_DEPTH_PINNED, psk);
}

// Checks this process's shard of the enumeration against the spec and
// prints how many sequences it checked. A --shard run also prints how
// many the whole enumeration holds, so a caller that adds up the shards'
// counts can tell that together they checked every sequence once.
static void run_enumeration(int depth) {
    spawn_spec("spec/lean/.lake/build/bin/diffspec");
    struct timespec t0;
    struct timespec t1;
    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    run_all(depth, 1);
    run_all(depth, 0);
    run_flights(1);
    run_flights(0);
    (void)clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    if (mismatches > 0) {
        (void)fprintf(stderr, "handshake_sequence_test: %ld mismatch(es) in %ld sequences\n",
                      mismatches, comparisons);
        failures++;
        return;
    }
    if (sharded) {
        (void)printf("handshake_sequence_test: shard %ld/%ld: %ld of %ld sequences", shard_index,
                     shard_count, comparisons, enumerated);
    } else {
        (void)printf("handshake_sequence_test: %ld sequences", comparisons);
    }
    (void)printf(" (all %d letters to depth %d in both modes, the %d handshake letters to depth"
                 " %d pinned and %d PSK) in %.1f s, C == spec\n",
                 ALPHA_N, depth, FLIGHT_N, FLIGHT_DEPTH_PINNED, FLIGHT_DEPTH_PSK, secs);
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--shard") == 0) {
        parse_shard(argv[2]);
    } else if (argc != 1) {
        die("usage: handshake_sequence_test [--shard K/N]");
    }
    x25519_base(server_pub, server_scalar);
    memset(test_pin, 2, sizeof test_pin);
    test_pin[TEST_PIN_LEN - 1] = 1; // ch_connect requires an odd RSA pin

    // Direct ordering checks, independent of the model: a skipped
    // Finished or CertificateVerify must fail the pinned handshake, and
    // the legal shapes must pass (so rejects above mean rejection, not a
    // broken mock).
    CHECK(run_case("SECV", 4, 0) == 0);
    CHECK(run_case("SECF", 4, 0) == 0);
    CHECK(run_case("SECVF", 5, 0) == 1);
    CHECK(run_case("HSECVFNKAL", 10, 0) == 1);
    CHECK(run_case("SEF", 3, 1) == 1);
    CHECK(run_case("HSEFNKA", 7, 1) == 1);
    CHECK(run_case("SECVF", 5, 1) == 0); // certificate flight under PSK

    // The reported group (ch_tls.group): 0 before any ServerHello, the
    // build's one group once the handshake accepts its key_share — in
    // both auth modes and after a retry — and a refusal later in the
    // handshake does not unset it: SECV fails at the missing Finished,
    // after the handshake accepted the ServerHello.
    CHECK(run_case("", 0, 0) == 0);
    CHECK(client_session.group == 0);
    CHECK(run_case("SECVF", 5, 0) == 1);
    CHECK(client_session.group == CH_KEX_GROUP);
    CHECK(run_case("HSEFNKA", 7, 1) == 1);
    CHECK(client_session.group == CH_KEX_GROUP);
    CHECK(run_case("SECV", 4, 0) == 0);
    CHECK(client_session.group == CH_KEX_GROUP);

    // require_pq (docs/decisions.md 12): the hybrid build offers
    // X25519MLKEM768 alone, so the flag passes and the session reports
    // that group; the classic build cannot satisfy it, and ch_connect
    // refuses the config before it sends a byte.
    use_require_pq = 1;
#ifdef CH_KEX_PQ
    CHECK(run_case("SECVF", 5, 0) == 1);
    CHECK(client_session.group == CH_GROUP_X25519MLKEM768);
    CHECK(run_case("SEF", 3, 1) == 1);
    CHECK(client_session.group == CH_GROUP_X25519MLKEM768);
#else
    CHECK(run_case("SECVF", 5, 0) == 0);
    CHECK(strcmp(reject_why, "config refused before a byte was sent") == 0);
    CHECK(srv.client_hello_count == 0);
    CHECK(client_session.group == 0);
#endif
    use_require_pq = 0;

    // Pin slot B, the mock test https://github.com/c4milo/chapulin/issues/6
    // specifies. The stub accepts exactly one key object, so these run the
    // real slot loop: the handshake must succeed by whichever slot holds the
    // accepted key, record which, and fail closed with decrypt_error when
    // neither slot verifies. Slot order must not matter.
    memset(test_pin2, 4, sizeof test_pin2);
    test_pin2[TEST_PIN_LEN - 1] = 3; // odd, like every valid RSA pin
    use_pin2 = 1;
    stub_accept = test_pin;
    CHECK(run_case("SECVF", 5, 0) == 1);
    CHECK(client_session.pin_slot == 1); // 1-based: 1 = slot A, 0 = no pin used
    stub_accept = test_pin2;
    CHECK(run_case("SECVF", 5, 0) == 1); // rotated key: slot B accepts
    CHECK(client_session.pin_slot == 2);
    static const uint8_t third_key[TEST_PIN_LEN] = {0};
    stub_accept = third_key; // a key in neither slot
    CHECK(run_case("SECVF", 5, 0) == 0);
    CHECK(srv.alerts > 0 && srv.last_alert == ALERT_DECRYPT_ERROR);
    use_pin2 = 0;
    stub_accept = test_pin2;
    CHECK(run_case("SECVF", 5, 0) == 0); // no slot B configured: B's key fails
    CHECK(srv.last_alert == ALERT_DECRYPT_ERROR);
    stub_accept = NULL;

    // Malformation -> alert table
    // (https://github.com/c4milo/chapulin/issues/11): each mutation bends one
    // field; the table asserts the alert description byte the client puts on
    // the wire. MUT_REC_OVER's record is over the record_size_limit the
    // client advertised, which RFC 8449 §4 answers with record_overflow.
    // MUT_REC_HUGE's header names 2^14 + 257 bytes, which RFC 9846 §5.2
    // answers the same way, in the handshake (SA) and after it (SEFA).
    static const struct {
        int mut;
        const char *seq;
        int psk;
        uint8_t alert;
    } alert_cases[] = {
        {MUT_SH_SUITE,   "SEF",   1, ALERT_ILLEGAL_PARAMETER },
        {MUT_SH_VERSION, "SEF",   1, ALERT_ILLEGAL_PARAMETER },
        {MUT_SH_ECHO,    "SEF",   1, ALERT_ILLEGAL_PARAMETER },
        {MUT_CV_ALG,     "SECVF", 0, ALERT_HANDSHAKE_FAILURE },
        {MUT_FIN_MAC,    "SEF",   1, ALERT_DECRYPT_ERROR     },
        {MUT_HS_TYPE,    "SEF",   1, ALERT_UNEXPECTED_MESSAGE},
        {MUT_REC_OVER,   "SEFA",  1, ALERT_RECORD_OVERFLOW   },
        {MUT_REC_HUGE,   "SA",    1, ALERT_RECORD_OVERFLOW   },
        {MUT_REC_HUGE,   "SEFA",  1, ALERT_RECORD_OVERFLOW   },
        {MUT_NONE,       "SECF",  0, ALERT_UNEXPECTED_MESSAGE}, // CV skipped
        {MUT_NONE,       "SEC",   1, ALERT_HANDSHAKE_FAILURE }, // cert under PSK
        {MUT_NONE,       "SERR",  0, ALERT_UNEXPECTED_MESSAGE}, // second CertificateRequest
        {MUT_NONE,       "SECR",  0, ALERT_UNEXPECTED_MESSAGE}, // request after Certificate
        {MUT_NONE,       "SER",   1, ALERT_HANDSHAKE_FAILURE }, // request under PSK
        {MUT_NONE,       "SS",    1, ALERT_UNEXPECTED_MESSAGE}, // second ServerHello
        {MUT_NONE,       "HH",    1, ALERT_UNEXPECTED_MESSAGE}, // repeated HRR
    };
    for (size_t i = 0; i < sizeof alert_cases / sizeof alert_cases[0]; i++) {
        mut_mode = alert_cases[i].mut;
        int accepted = run_case(alert_cases[i].seq, strlen(alert_cases[i].seq), alert_cases[i].psk);
        mut_mode = MUT_NONE;
        if (accepted != 0 || srv.alerts == 0 || srv.last_alert != alert_cases[i].alert) {
            failures++;
            (void)fprintf(stderr,
                          "FAIL alert case %zu (mut=%d seq=%s): accepted=%d alerts=%d got=%u"
                          " want=%u\n",
                          i, alert_cases[i].mut, alert_cases[i].seq, accepted, srv.alerts,
                          srv.last_alert, alert_cases[i].alert);
        }
    }
    test_caller_failure();

    int depth = 5;
    const char *env = getenv("ENUM_DEPTH");
    if (env != NULL) {
        char *end = NULL;
        long v = strtol(env, &end, 10);
        if (end == env || *end != 0 || v < 0 || v > DEPTH_MAX) {
            die("ENUM_DEPTH must be 0..8");
        }
        depth = (int)v;
    }

    if (access("spec/lean/.lake/build/bin/diffspec", X_OK) == 0) {
        run_enumeration(depth);
    } else {
        (void)printf(
            "handshake_sequence_test: spec comparisons skipped (build spec/lean/ first)\n");
    }

    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("handshake_sequence_test: all checks passed\n");
    return 0;
}
