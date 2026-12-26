// Proves: the last flight of a client that presents a chain
// (handshake_flight_last.c, docs/decisions.md 257). The TCP build proves
// hsf_present_records: the flight is cut into records of
// min(peer_limit, HSF_RECORD_PT) bytes, every record but the last is full,
// the last one carries the end of the Finished and is the one send marks
// last, and the records carry the whole flight. The QUIC build
// (hsf_present_quic_harness.c) proves hsf_present over a writer: the
// Certificate's head, its one entry's prefix, the certificate, the
// entry's suffix and the CertificateVerify go to the writer in that order
// (RFC 9846 §4.5.1, §4.5.2). Both prove that the transcript takes each
// message once, in order, and that each hash reads it at the right point:
// the CertificateVerify signs the transcript through the Certificate, and
// the Finished covers the CertificateVerify (RFC 9846 §4.4.4). Every
// failure keeps its code and its alert, and no record follows one.
//
// handshake_flight_last.c is real. The calls it makes are contract stubs:
// handshake_client_auth.c's (handshake_hca_stubs.h, whose real bodies the
// hca harnesses prove), the key schedule's (keysched_stubs.h, keysched
// proves them), hsr_transcript_hash (handshake_record proves it), and
// rec_seal (record proves it). The handshake harnesses keep the presenting
// path off, because its formula took the driver's proof past an hour.
//
// memcpy and ct_wipe are contract stubs too, as memcpy is in srv_out.
// records_put copies into hsf_records.pt at an offset the peer's limit
// decides, and ct_wipe stores through a volatile pointer. CBMC writes each
// as a byte update of the whole struct, so o->send and the writer's put
// lose their values. Symbolic execution then follows each call into every
// function of a like type, records_put included, and did not end in an
// hour. No property here reads the bytes a copy or a wipe writes, so each
// stub asserts its ranges and writes nothing. The wipe stub counts its
// calls, and the harness holds the count: one wipe after each seal, and
// the Finished and the records' state on every return.
//
// The peer's record_size_limit is any value from 63, the floor eeparse
// proves the parser keeps (RFC 8449 §4), to 65535, which covers every
// CH_TX_PT that TX_RECORD allows. The stubs' certificate is up to
// CH_PROOF_CLIENT_LEAF bytes, so at the least limit the flight spans four
// records.
#define CH_PROOF_CLIENT_LEAF 520
#include "harness.h"

#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_record.h"
#include "keysched.h"
#include "session.h"

#ifndef CH_CLIENT_PRESENTS
#error "hsf_present needs a build whose client holds a slot"
#endif

#include "handshake_hca_stubs.h"
#include "keysched_stubs.h"

void *memcpy(void *dst, const void *src, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(dst, n), "memcpy: destination writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(src, n), "memcpy: source readable");
    return dst;
}

static size_t wipe_calls;

void ct_wipe(void *p, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_w_ok(p, n), "wipe: bytes writable");
    wipe_calls++;
}

static ch_tls_priv session;
static handshake_state state;

// The bytes the transcript took, and the hashes read from it.
#define HASH_CALLS_MAX 4
static size_t transcript_len;
static size_t hash_calls;

// The lengths the flight's messages take, from what the stubs gave.
static size_t certificate_len(void) {
    return HCA_CERTIFICATE_HEAD_LEN + HCA_ENTRY_PREFIX_LEN + client_chain[0].len +
           HCA_ENTRY_SUFFIX_LEN;
}

#define FINISHED_LEN (4 + SHA256_LEN)

void sha256_update(sha256 *s, const uint8_t *in, size_t n) {
    __CPROVER_assert(s == &session.transcript.sha256_state, "transcript: the session's");
    __CPROVER_assert(n >= 1 && __CPROVER_r_ok(in, n), "transcript: bytes readable");
    transcript_len += n;
}

// The four hashes, in order: the application secrets' over the transcript
// through the server Finished, the CertificateVerify's through the
// Certificate, the Finished's through the CertificateVerify, and the
// resumption secret's through the Finished.
int hsr_transcript_hash(handshake_state *h, size_t hash_len, uint8_t *out) {
    __CPROVER_assert(h == &state, "hash: the handshake's state");
    __CPROVER_assert(hash_len == SHA256_LEN, "hash: the one hash this build holds");
    __CPROVER_assert(__CPROVER_w_ok(out, hash_len), "hash: out writable");
    __CPROVER_assert(hash_calls < HASH_CALLS_MAX, "hash: four in a flight");
    size_t expected = 0;
    if (hash_calls >= 1) {
        expected += certificate_len();
    }
    if (hash_calls >= 2) {
        expected += verify_len;
    }
    if (hash_calls >= 3) {
        expected += FINISHED_LEN;
    }
    __CPROVER_assert(transcript_len == expected, "hash: the transcript through its message");
    hash_calls++;
    fill_nondet(out, SHA256_LEN);
    return CH_OK;
}

// A refusal of the driver's: its code, and the alert it wrote.
static int refused;
static uint8_t refused_alert;

static void check_failure(int rc) {
    if (refused) {
        __CPROVER_assert(rc == CH_EIO && state.alert == refused_alert,
                         "the driver's refusal keeps its code and alert");
    } else {
        __CPROVER_assert((rc == CH_EINVAL || rc == CH_ECAP || rc == CH_EAUTH) &&
                             state.alert == ALERT_INTERNAL_ERROR,
                         "a local failure names internal_error");
    }
}

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
static int writer_ctx;
static size_t put_calls;

// The QUIC driver's writer: the five pieces of the Certificate and the
// CertificateVerify, in order, or a refusal.
static int put(void *ctx, const uint8_t *p, size_t n) {
    __CPROVER_assert(ctx == &writer_ctx, "put: the driver's writer");
    __CPROVER_assert(!refused, "put: nothing after a refusal");
    __CPROVER_assert(n >= 1 && __CPROVER_r_ok(p, n), "put: bytes readable");
    size_t expected = 0;
    switch (put_calls) {
    case 0:
        expected = HCA_CERTIFICATE_HEAD_LEN;
        break;
    case 1:
        expected = HCA_ENTRY_PREFIX_LEN;
        break;
    case 2:
        expected = client_chain[0].len;
        break;
    case 3:
        expected = HCA_ENTRY_SUFFIX_LEN;
        break;
    case 4:
        expected = verify_len;
        break;
    default:
        __CPROVER_assert(0, "put: five pieces in a flight");
    }
    __CPROVER_assert(n == expected, "put: the flight's pieces in order");
    put_calls++;
    if (nondet_u8() & 1) {
        refused = 1;
        refused_alert = nondet_u8();
        state.alert = refused_alert;
        return CH_EIO;
    }
    return CH_OK;
}

static void prove_present(uint16_t sigalg) {
    const hsf_writer w = {put, &writer_ctx};
    uint8_t finished[HSF_FINISHED_MAX];
    size_t finished_len = nondet_size_t();
    int rc = hsf_present(&state, sigalg, &w, finished, &finished_len);
    if (rc == CH_OK) {
        __CPROVER_assert(put_calls == 5 && finished_len == FINISHED_LEN,
                         "the Certificate, the CertificateVerify and the Finished");
        __CPROVER_assert(transcript_len == certificate_len() + verify_len + FINISHED_LEN,
                         "the transcript takes the flight once");
        return;
    }
    __CPROVER_assert(finished_len == 0, "a failed flight hands out no Finished");
    check_failure(rc);
}
#else
static int send_ctx;
static size_t record_max;
static size_t sealed_total;
static size_t sealed_calls;
static size_t sealed_last_n;
static size_t sealed_last_len;
static size_t seal_attempts;
static int seal_pending;
static int seal_refused;
static int last_sent;

int rec_seal(rec_dir *d, uint8_t type, const uint8_t *pt, size_t n, uint8_t *out, size_t cap,
             size_t *out_len) {
    __CPROVER_assert(d == &session.wr && type == REC_HANDSHAKE,
                     "seal: a handshake record under the write key");
    __CPROVER_assert(!refused && !seal_refused && !seal_pending && !last_sent,
                     "seal: no record after a refusal or the last record");
    __CPROVER_assert(n >= 1 && n <= record_max, "seal: 1 to buffer bytes");
    __CPROVER_assert(__CPROVER_r_ok(pt, n), "seal: plaintext readable");
    __CPROVER_assert(out == session.tx && cap == sizeof session.tx, "seal: into tx");
    __CPROVER_assert(n + REC_OVERHEAD <= cap, "seal: the record fits tx");
    seal_attempts++;
    if (nondet_u8() & 1) {
        seal_refused = 1;
        return -1;
    }
    *out_len = n + REC_OVERHEAD;
    sealed_total += n;
    sealed_calls++;
    sealed_last_n = n;
    sealed_last_len = *out_len;
    seal_pending = 1;
    return 0;
}

static int send(void *ctx, size_t sealed_len, int last) {
    __CPROVER_assert(ctx == &send_ctx, "send: the driver's context");
    __CPROVER_assert(seal_pending && sealed_len == sealed_last_len, "send: the record just sealed");
    __CPROVER_assert(last || sealed_last_n == record_max,
                     "send: every record but the last is full");
    seal_pending = 0;
    if (nondet_u8() & 1) {
        refused = 1;
        refused_alert = nondet_u8();
        state.alert = refused_alert;
        return CH_EIO;
    }
    last_sent = last;
    return CH_OK;
}

static void prove_present(uint16_t sigalg) {
    uint16_t limit = (uint16_t)nondet_size_t();
    __CPROVER_assume(limit >= 63);
    session.peer_limit = limit;
    record_max = limit < 512 ? limit : 512;
    int rc = hsf_present_records(&state, sigalg, send, &send_ctx);
    __CPROVER_assert(wipe_calls == seal_attempts + 2,
                     "each record's plaintext, the Finished and the records' state wiped");
    size_t flight_len = certificate_len() + verify_len + FINISHED_LEN;
    if (rc == CH_OK) {
        __CPROVER_assert(last_sent && !seal_pending, "the last record went out last");
        __CPROVER_assert(sealed_total == flight_len && transcript_len == flight_len,
                         "the records and the transcript take the flight once");
        __CPROVER_assert(sealed_calls == (flight_len + record_max - 1) / record_max,
                         "as few records as the limit allows");
        return;
    }
    __CPROVER_assert(!last_sent, "a failed flight hands out no last record the driver took");
    check_failure(rc);
}
#endif

int main(void) {
    state.t = &session;
    state.server_finished_ok = 1;
    state.certificate_requested = nondet_u8() & 1;
    state.requested_schemes = nondet_u8();
    uint16_t sigalg = hsf_presented_scheme(&state);
    __CPROVER_assert(state.certificate_requested || sigalg == 0, "no request, no scheme");
    if (sigalg == 0) {
        return 0;
    }
    prove_present(sigalg);
    return 0;
}
