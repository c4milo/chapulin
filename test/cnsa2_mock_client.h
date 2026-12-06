// What the mock server of test/cnsa2_mock.h reads of the client's last
// flight, for test/cnsa2_test.c: the client Finished, and under
// CH_PIN_MLDSA the Certificate and the CertificateVerify that a client
// sends in answer to a CertificateRequest (docs/decisions.md 257). The
// mock verifies that CertificateVerify with mldsa87_verify, under the key
// the test names. Include it after test/cnsa2_mock.h. Not a standalone
// translation unit.
#ifndef CH_CNSA2_MOCK_CLIENT_H
#define CH_CNSA2_MOCK_CLIENT_H

#ifdef CH_PIN_MLDSA
#include "mldsa.h"

// The most entries the mock counts in the client's Certificate.
#define MOCK_CLIENT_ENTRIES_MAX 4

// Counts the entries of the client's Certificate, each a u24 certificate
// and a u16 extensions vector, and adds the message to the transcript.
// The context is the request's, which is empty (RFC 9846 §4.5.1).
static void mock_client_certificate(cnsa2_mock *m, const uint8_t *msg, size_t n) {
    rbuf r;
    rb_init(&r, msg + 4, n - 4);
    CHECK(rb_u8(&r) == 0);
    CHECK(rb_u24(&r) == rb_left(&r));
    m->client_entries = 0;
    while (rb_left(&r) > 0 && m->client_entries < MOCK_CLIENT_ENTRIES_MAX) {
        rb_skip(&r, rb_u24(&r));
        rb_skip(&r, rb_u16(&r));
        m->client_entries++;
    }
    CHECK(!r.err && rb_left(&r) == 0);
    transcript_update(&m->transcript, msg, n);
}

// Verifies the client's CertificateVerify under client_pk. The signature
// covers RFC 9846 §4.5.2's content of the client's direction: 64 spaces,
// the client's context string with its NUL, and the transcript hash
// through the client's Certificate. Adds the message to the transcript.
static void mock_client_certificate_verify(cnsa2_mock *m, const uint8_t *msg, size_t n) {
    uint8_t hash[MOCK_HASH_LEN];
    transcript_hash_after(&m->transcript, MOCK_HASH_LEN, NULL, 0, hash);
    static const char context[] = "TLS 1.3, client CertificateVerify";
    uint8_t content[64 + sizeof context + MOCK_HASH_LEN];
    memset(content, ' ', 64);
    memcpy(content + 64, context, sizeof context);
    memcpy(content + 64 + sizeof context, hash, sizeof hash);
    CHECK(n >= 8);
    m->client_cv_scheme = (uint16_t)((msg[4] << 8) | msg[5]);
    size_t sig_len = ((size_t)msg[6] << 8) | msg[7];
    m->client_cv_ok = n == 8 + sig_len && m->client_pk != NULL &&
                      mldsa87_verify(m->client_pk, MLDSA87_PK_LEN, content, sizeof content, NULL, 0,
                                     msg + 8, sig_len);
    transcript_update(&m->transcript, msg, n);
}
#endif

// Takes one whole message of the client's last flight, and reads every
// type but those above as the client Finished. Returns 1 when that
// Finished verifies.
static int mock_client_message(cnsa2_mock *m, const uint8_t *msg, size_t n) {
#ifdef CH_PIN_MLDSA
    if (msg[0] == HS_CERTIFICATE) {
        mock_client_certificate(m, msg, n);
        return 0;
    }
    if (msg[0] == HS_CERTIFICATE_VERIFY) {
        mock_client_certificate_verify(m, msg, n);
        return 0;
    }
#endif
    mock_client_finished(m, msg, n);
    return m->client_finished_ok;
}

#endif
