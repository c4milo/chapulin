// The records that carry no handshake byte, on the tcp-nonblocking client:
// the compatibility-mode change_cipher_spec of RFC 9846 Appendix E.4 and
// the empty handshake fragment. Each test stages the client's ClientHello,
// feeds records a server or an attacker on the path could write through
// ch_tcp_in, and checks the client's verdict. Both record types travel in
// the clear, so anyone on the path can write them. The server side is
// test/srv_tcp_nonblocking_ccs_tests.h. Included by
// test/tcp_nonblocking_loop_test.c after its configuration and its init
// helpers.
#ifndef CH_TEST_TCP_NONBLOCKING_CCS_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_CCS_TESTS_H

// The one change_cipher_spec record RFC 9846 §5 lets a peer send: the
// single byte 0x01, in the clear.
static const uint8_t client_ccs_record[REC_HDR + 1] = {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01};

// A handshake record with no byte in it.
static const uint8_t client_empty_record[REC_HDR] = {REC_HANDSHAKE, 0x03, 0x03, 0x00, 0x00};

// A fresh client whose ClientHello the caller has collected, waiting for
// the ServerHello.
static void ccs_client(ch_tcp_priv *client, const ch_cfg *ccfg) {
    test_read_reset();
    CHECK(client_init(client, ccfg) == CH_OK);
    uint8_t wire[WIRE_MAX];
    size_t n = 0;
    CHECK(ch_tcp_out(tcp_public(client), wire, sizeof wire, &n) == CH_OK);
    CHECK(n > REC_HDR && wire[0] == REC_HANDSHAKE);
}

// Feeds n bytes at p to the client and returns the call's result. The
// bytes are copied first, because the driver opens records in place.
static int ccs_client_feed(ch_tcp_priv *client, const uint8_t *p, size_t n) {
    uint8_t copy[REC_HDR + 2];
    CHECK(n <= sizeof copy);
    memcpy(copy, p, n);
    size_t consumed = 0;
    return ch_tcp_in(tcp_public(client), copy, n, &consumed);
}

// The client died with unexpected_message and staged its alert in the
// clear, since it holds no key before the ServerHello.
static void check_client_unexpected(ch_tcp_priv *client) {
    CHECK(ch_tcp_state(tcp_public(client)) == CH_ST_FAILED);
    CHECK(ch_alert_sent(tls_public(&client->t)) == ALERT_UNEXPECTED_MESSAGE);
    uint8_t wire[REC_HDR + 2];
    size_t n = 0;
    CHECK(ch_tcp_out(tcp_public(client), wire, sizeof wire, &n) == CH_OK);
    CHECK(n == REC_HDR + 2 && wire[0] == REC_ALERT);
    CHECK(wire[REC_HDR + 1] == ALERT_UNEXPECTED_MESSAGE);
}

// RFC 9846 §5: a change_cipher_spec record whose body is anything but the
// single byte 0x01 aborts the handshake with unexpected_message.
static void test_client_refuses_a_change_cipher_spec_of_another_value(const ch_cfg *ccfg) {
    static const uint8_t bodies[][REC_HDR + 2] = {
        {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x02, 0x00},
        {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x00, 0x00},
        {REC_CCS, 0x03, 0x03, 0x00, 0x02, 0x01, 0x01},
        {REC_CCS, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00},
    };
    static const size_t lengths[] = {REC_HDR + 1, REC_HDR + 1, REC_HDR + 2, REC_HDR};
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        static ch_tcp_priv client;
        ccs_client(&client, ccfg);
        CHECK(ccs_client_feed(&client, bodies[i], lengths[i]) == CH_EPROTO);
        check_client_unexpected(&client);
    }
}

// The single byte 0x01 is dropped HSR_CCS_MAX times in one handshake, and
// the next one is refused, so a peer cannot hold the handshake open with
// them.
static void test_client_counts_the_change_cipher_spec_records(const ch_cfg *ccfg) {
    static ch_tcp_priv client;
    ccs_client(&client, ccfg);
    for (int i = 0; i < HSR_CCS_MAX; i++) {
        CHECK(ccs_client_feed(&client, client_ccs_record, sizeof client_ccs_record) == CH_OK);
    }
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_START);
    CHECK(ccs_client_feed(&client, client_ccs_record, sizeof client_ccs_record) == CH_EPROTO);
    check_client_unexpected(&client);
}

// An empty handshake fragment counts as a record with no data:
// CH_NO_DATA_RECORDS_MAX of them are read, and one more fails the session.
static void test_client_caps_empty_handshake_records(const ch_cfg *ccfg) {
    static ch_tcp_priv client;
    ccs_client(&client, ccfg);
    for (int i = 0; i < CH_NO_DATA_RECORDS_MAX; i++) {
        CHECK(ccs_client_feed(&client, client_empty_record, sizeof client_empty_record) == CH_OK);
    }
    CHECK(ch_tcp_state(tcp_public(&client)) == CH_ST_START);
    CHECK(ccs_client_feed(&client, client_empty_record, sizeof client_empty_record) == CH_EPROTO);
    check_client_unexpected(&client);
}

static void test_client_records_with_no_handshake_byte(const ch_cfg *ccfg) {
    test_client_refuses_a_change_cipher_spec_of_another_value(ccfg);
    test_client_counts_the_change_cipher_spec_records(ccfg);
    test_client_caps_empty_handshake_records(ccfg);
}

#endif
