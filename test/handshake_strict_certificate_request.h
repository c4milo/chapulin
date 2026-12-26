// The CertificateRequest parser (RFC 9846 §4.4.2), which every client
// build compiles. The parser checks the message and keeps which of the two
// schemes a client signs with it offers. Split out of test/handshake_strict_test.c to keep that
// file inside the 500-line limit, and included by that file alone.
#ifndef CH_TEST_HANDSHAKE_STRICT_CERTIFICATE_REQUEST_H
#define CH_TEST_HANDSHAKE_STRICT_CERTIFICATE_REQUEST_H

// The buffer one test request takes: the context and block lengths, then at
// most three extensions of a few bytes each.
#define CR_CASE_CAP 64

// Writes a CertificateRequest body into out: an empty context and an
// extension block that holds the n bytes of exts. Returns its length.
static size_t make_certificate_request(uint8_t *out, const uint8_t *exts, size_t n) {
    out[0] = 0;
    out[1] = (uint8_t)(n >> 8);
    out[2] = (uint8_t)n;
    if (n > 0) {
        memcpy(out + 3, exts, n);
    }
    return 3 + n;
}

// The alert the parser wrote for body, or 0 when it accepted it. The seed
// is one no refusal writes, so a refusal that kept it reads back as 0xff.
static uint8_t request_alert(const uint8_t *body, size_t n) {
    uint8_t alert = 0xff;
    uint8_t offered = 0xff;
    int rc = hsp_parse_certificate_request(body, n, &offered, &alert);
    if (rc == CH_OK) {
        return alert == 0xff ? 0 : 0xfe; // an acceptance writes no alert
    }
    return rc == CH_EPROTO ? alert : 0xfd;
}

// The same, for a request whose block holds exts.
static uint8_t request_exts_alert(const uint8_t *exts, size_t n) {
    uint8_t body[CR_CASE_CAP];
    size_t len = make_certificate_request(body, exts, n);
    return request_alert(body, len);
}

// signature_algorithms naming ecdsa_secp256r1_sha256 alone: the shortest
// list RFC 9846 §4.3.3 allows, one two-byte entry.
static const uint8_t cr_signature_algorithms[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03};

// The extensions this tree implements for another message, which RFC 9846
// §4.3's table does not list for CertificateRequest.
static const uint16_t cr_forbidden[] = {EXT_SUPPORTED_GROUPS,
                                        EXT_ALPN,
                                        EXT_SERVER_CERTIFICATE_TYPE,
                                        EXT_RECORD_SIZE_LIMIT,
                                        EXT_PRE_SHARED_KEY,
                                        EXT_SUPPORTED_VERSIONS,
                                        EXT_COOKIE,
                                        EXT_PSK_MODES,
                                        EXT_KEY_SHARE,
                                        EXT_QUIC_TRANSPORT_PARAMS};

// The extensions the request may carry beside signature_algorithms: one
// the table lists for it and this client ignores, server_name and
// certificate_authorities, and a type this tree does not implement.
static void test_certificate_request_skipped(void) {
    static const uint8_t skipped[] = {
        0x00, 0x00, 0x00, 0x00,                   // server_name, empty
        0x00, 0x2f, 0x00, 0x03, 0xaa, 0xbb, 0xcc, // certificate_authorities, unread bytes
        0x12, 0x34, 0x00, 0x01, 0x00,             // a type this tree does not implement
        0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03};
    CHECK(request_exts_alert(skipped, sizeof skipped) == 0);
    // The same block without signature_algorithms: missing_extension.
    CHECK(request_exts_alert(skipped, sizeof skipped - sizeof cr_signature_algorithms) ==
          ALERT_MISSING_EXTENSION);
}

// Each extension of cr_forbidden, empty, before signature_algorithms.
static void test_certificate_request_forbidden(void) {
    for (size_t i = 0; i < sizeof cr_forbidden / sizeof cr_forbidden[0]; i++) {
        uint8_t exts[4 + sizeof cr_signature_algorithms];
        exts[0] = (uint8_t)(cr_forbidden[i] >> 8);
        exts[1] = (uint8_t)cr_forbidden[i];
        exts[2] = 0;
        exts[3] = 0;
        memcpy(exts + 4, cr_signature_algorithms, sizeof cr_signature_algorithms);
        CHECK(request_exts_alert(exts, sizeof exts) == ALERT_ILLEGAL_PARAMETER);
    }
}

// signature_algorithms itself: one list of two-byte entries, at least one,
// filling the extension (RFC 9846 §4.3 and §4.3.3), and one of them.
static void test_certificate_request_signature_algorithms(void) {
    static const uint8_t empty_list[] = {0x00, 0x0d, 0x00, 0x02, 0x00, 0x00};
    static const uint8_t odd_list[] = {0x00, 0x0d, 0x00, 0x05, 0x00, 0x03, 0x04, 0x03, 0x08};
    static const uint8_t trailing[] = {0x00, 0x0d, 0x00, 0x05, 0x00, 0x02, 0x04, 0x03, 0x00};
    static const uint8_t short_list[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x04, 0x04, 0x03};
    uint8_t twice[2 * sizeof cr_signature_algorithms];
    memcpy(twice, cr_signature_algorithms, sizeof cr_signature_algorithms);
    memcpy(twice + sizeof cr_signature_algorithms, cr_signature_algorithms,
           sizeof cr_signature_algorithms);
    CHECK(request_exts_alert(cr_signature_algorithms, sizeof cr_signature_algorithms) == 0);
    CHECK(request_exts_alert(empty_list, sizeof empty_list) == ALERT_DECODE_ERROR);
    CHECK(request_exts_alert(odd_list, sizeof odd_list) == ALERT_DECODE_ERROR);
    CHECK(request_exts_alert(trailing, sizeof trailing) == ALERT_DECODE_ERROR);
    CHECK(request_exts_alert(short_list, sizeof short_list) == ALERT_DECODE_ERROR);
    CHECK(request_exts_alert(twice, sizeof twice) == ALERT_ILLEGAL_PARAMETER);
}

// The framing: the context, the block's length, and an extension's.
static void test_certificate_request_framing(void) {
    uint8_t body[CR_CASE_CAP];
    size_t n =
        make_certificate_request(body, cr_signature_algorithms, sizeof cr_signature_algorithms);
    CHECK(request_alert(body, n) == 0);
    // One byte more or less than the block declares.
    CHECK(request_alert(body, n - 1) == ALERT_DECODE_ERROR);
    body[n] = 0;
    CHECK(request_alert(body, n + 1) == ALERT_DECODE_ERROR);
    CHECK(request_alert(body, 0) == ALERT_DECODE_ERROR);
    CHECK(request_alert(body, 2) == ALERT_DECODE_ERROR);
    // An extension whose length runs past the block.
    body[3 + 3] = 0x05;
    CHECK(request_alert(body, n) == ALERT_DECODE_ERROR);
    // A context of one byte: the request is part of the handshake, whose
    // context is empty (RFC 9846 §4.4.2).
    static const uint8_t with_context[] = {0x01, 0x5a, 0x00, 0x08, 0x00, 0x0d,
                                           0x00, 0x04, 0x00, 0x02, 0x04, 0x03};
    CHECK(request_alert(with_context, sizeof with_context) == ALERT_ILLEGAL_PARAMETER);
}

// What the parser reports of the list: a bit for ecdsa_secp256r1_sha256
// and one for rsa_pss_rsae_sha256, none for another scheme, and nothing
// written on a refusal.
static uint8_t request_offered(const uint8_t *exts, size_t n) {
    uint8_t body[CR_CASE_CAP];
    size_t len = make_certificate_request(body, exts, n);
    uint8_t alert = 0;
    uint8_t offered = 0xee;
    (void)hsp_parse_certificate_request(body, len, &offered, &alert);
    return offered;
}

static void test_certificate_request_offered(void) {
    static const uint8_t ecdsa[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03};
    static const uint8_t pss[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04};
    static const uint8_t both[] = {0x00, 0x0d, 0x00, 0x08, 0x00, 0x06,
                                   0x05, 0x03, 0x08, 0x04, 0x04, 0x03};
    static const uint8_t neither[] = {0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x05, 0x03, 0x04, 0x01};
    static const uint8_t refused[] = {0x00, 0x0d, 0x00, 0x03, 0x00, 0x01, 0x04};
    CHECK(request_offered(ecdsa, sizeof ecdsa) == HSP_OFFERED_ECDSA_P256);
    CHECK(request_offered(pss, sizeof pss) == HSP_OFFERED_RSA_PSS);
    CHECK(request_offered(both, sizeof both) == (HSP_OFFERED_ECDSA_P256 | HSP_OFFERED_RSA_PSS));
    CHECK(request_offered(neither, sizeof neither) == 0);
    CHECK(request_offered(refused, sizeof refused) == 0xee);
}

static void test_certificate_request(void) {
    test_certificate_request_framing();
    test_certificate_request_signature_algorithms();
    test_certificate_request_forbidden();
    test_certificate_request_skipped();
    test_certificate_request_offered();
}

#endif
