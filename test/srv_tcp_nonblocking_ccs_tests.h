// The records that carry no handshake byte, on the tcp-nonblocking server:
// the compatibility-mode change_cipher_spec of RFC 9846 Appendix E.4 and
// the empty handshake fragment. Each test feeds the record through
// ch_srv_tcp_in and checks the server's verdict. Included by
// test/srv_tcp_nonblocking_test.c after its configuration, its record
// wrapper and its hello builder.
#ifndef CH_TEST_SRV_TCP_NONBLOCKING_CCS_TESTS_H
#define CH_TEST_SRV_TCP_NONBLOCKING_CCS_TESTS_H

// The one change_cipher_spec record RFC 9846 §5 lets a peer send: the
// single byte 0x01, in the clear.
static const uint8_t ccs_record[REC_HDR + 1] = {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01};

// A handshake record with no byte in it.
static const uint8_t empty_record[REC_HDR] = {REC_HANDSHAKE, 0x03, 0x03, 0x00, 0x00};

// A fresh server, and seen reset.
static void ccs_server(ch_tcp_priv *r) {
    ch_cfg cfg;
    server_config(&cfg);
    memset(&seen, 0, sizeof seen);
    CHECK(server_init(r, &cfg) == CH_OK);
}

// Feeds n bytes at p to the server and returns the call's result. The
// bytes are copied first, because the driver opens records in place.
static int ccs_feed(ch_tcp_priv *r, const uint8_t *p, size_t n) {
    static uint8_t copy[CH_HELLO_MAX + REC_HDR];
    CHECK(n <= sizeof copy);
    memcpy(copy, p, n);
    size_t consumed = 0;
    return ch_srv_tcp_in(tcp_public(r), copy, n, &consumed);
}

// A fresh server that has read this tree's ClientHello and pushed its
// flight, waiting for the client Finished.
static void ccs_server_after_hello(ch_tcp_priv *r) {
    uint8_t hello[CH_HELLO_MAX];
    size_t hello_len = build_hello(hello, sizeof hello);
    static uint8_t rec[CH_HELLO_MAX + REC_HDR];
    size_t rec_len = wrap(rec, hello, hello_len);
    ccs_server(r);
    CHECK(ccs_feed(r, rec, rec_len) == CH_OK);
    CHECK(seen.count >= 5);
}

// The server died with unexpected_message and touched no socket.
static void check_unexpected(ch_tcp_priv *r) {
    CHECK(ch_tcp_state(tcp_public(r)) == CH_ST_FAILED);
    CHECK(r->t.alert_sent == ALERT_UNEXPECTED_MESSAGE);
    CHECK(seen.io_calls == 0);
}

// RFC 9846 §5: a change_cipher_spec record before the first ClientHello
// is an unexpected record type. So is any body but the single byte 0x01,
// at any point.
static void test_a_change_cipher_spec_before_the_hello_is_refused(void) {
    ch_tcp_priv r;
    ccs_server(&r);
    CHECK(ccs_feed(&r, ccs_record, sizeof ccs_record) == CH_EPROTO);
    check_unexpected(&r);
    // The alert goes out in the clear, since the server holds no key yet.
    CHECK(seen.count == 1 && seen.type[0] == REC_ALERT);
}

static void test_a_change_cipher_spec_of_another_value_is_refused(void) {
    static const uint8_t bodies[][REC_HDR + 2] = {
        {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x02, 0x00},
        {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x00, 0x00},
        {REC_CCS, 0x03, 0x03, 0x00, 0x02, 0x01, 0x01},
        {REC_CCS, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00},
    };
    static const size_t lengths[] = {REC_HDR + 1, REC_HDR + 1, REC_HDR + 2, REC_HDR};
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        ch_tcp_priv r;
        ccs_server_after_hello(&r);
        CHECK(ccs_feed(&r, bodies[i], lengths[i]) == CH_EPROTO);
        check_unexpected(&r);
    }
}

// After the ClientHello the single byte 0x01 is dropped, HSR_CCS_MAX times
// in one handshake, and the next one is refused.
static void test_the_change_cipher_spec_records_are_counted(void) {
    ch_tcp_priv r;
    ccs_server_after_hello(&r);
    for (int i = 0; i < HSR_CCS_MAX; i++) {
        CHECK(ccs_feed(&r, ccs_record, sizeof ccs_record) == CH_OK);
    }
    CHECK(ch_tcp_state(tcp_public(&r)) == CH_ST_START);
    CHECK(ccs_feed(&r, ccs_record, sizeof ccs_record) == CH_EPROTO);
    check_unexpected(&r);
}

// An empty handshake fragment counts as a record with no data:
// CH_NO_DATA_RECORDS_MAX of them are read, and one more fails the session. The
// records come before the hello, while the server reads plaintext; a
// protected empty record passes the same count once it is opened.
static void test_empty_handshake_records_are_capped(void) {
    ch_tcp_priv r;
    ccs_server(&r);
    for (int i = 0; i < CH_NO_DATA_RECORDS_MAX; i++) {
        CHECK(ccs_feed(&r, empty_record, sizeof empty_record) == CH_OK);
    }
    CHECK(ch_tcp_state(tcp_public(&r)) == CH_ST_START);
    CHECK(ccs_feed(&r, empty_record, sizeof empty_record) == CH_EPROTO);
    check_unexpected(&r);
}

static void test_records_with_no_handshake_byte(void) {
    test_a_change_cipher_spec_before_the_hello_is_refused();
    test_a_change_cipher_spec_of_another_value_is_refused();
    test_the_change_cipher_spec_records_are_counted();
    test_empty_handshake_records_are_capped();
}

#endif
