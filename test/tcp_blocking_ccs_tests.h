// The compatibility-mode change_cipher_spec of RFC 9846 Appendix E.4, read
// by ch_srv_accept. RFC 9846 §5 has a server drop the single byte 0x01
// after the first ClientHello and abort on one before it or on any other
// value (rfc9846.txt:3425-3439). The client's records are the test's own,
// queued in to_server before the server runs, as in the rest of
// test/tcp_blocking_loop_test.c. test/srv_tcp_nonblocking_ccs_tests.h holds
// the same rules for the tcp-nonblocking server. Included by
// test/tcp_blocking_loop_test.c after server_recv and queue_client_hello.
#ifndef CH_TEST_TCP_BLOCKING_CCS_TESTS_H
#define CH_TEST_TCP_BLOCKING_CCS_TESTS_H

// The one change_cipher_spec record RFC 9846 §5 lets a peer send, and one
// of another value.
static const uint8_t blocking_ccs[REC_HDR + 1] = {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01};
static const uint8_t blocking_ccs_other[REC_HDR + 1] = {REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x02};

// Runs ch_srv_accept over to_server as the caller queued it, the client
// answering the flight once the server has read everything queued.
static int accept_queued(ch_tls_priv *server) {
    memset(&to_client, 0, sizeof to_client);
    answered = 0;
    finished_extra = 0;
    ch_cfg scfg;
    server_config(&scfg, server_recv);
    return ch_srv_accept(tls_public(server), &scfg);
}

// Each record of count copies of rec after the ClientHello.
static void queue_hello_then(const uint8_t *rec, size_t len, int count) {
    memset(&to_server, 0, sizeof to_server);
    queue_client_hello(0);
    for (int i = 0; i < count; i++) {
        CHECK(put(&to_server, rec, len) == 0);
    }
}

static void check_refused(ch_tls_priv *server, int rc) {
    CHECK(rc == CH_EPROTO && server->state == CH_ST_FAILED);
    CHECK(ch_alert_sent(tls_public(server)) == ALERT_UNEXPECTED_MESSAGE);
}

// A change_cipher_spec record before the first ClientHello is refused,
// with the alert in the clear and nothing else sent.
static void server_refuses_ccs_before_hello(void) {
    memset(&to_server, 0, sizeof to_server);
    CHECK(put(&to_server, blocking_ccs, sizeof blocking_ccs) == 0);
    queue_client_hello(0);
    static ch_tls_priv server;
    check_refused(&server, accept_queued(&server));
    const uint8_t alert[REC_HDR + 2] = {REC_ALERT, 0x03, 0x03, 0, 2, 2, ALERT_UNEXPECTED_MESSAGE};
    CHECK(to_client.len == sizeof alert && memcmp(to_client.bytes, alert, sizeof alert) == 0);
}

// After the ClientHello the single byte 0x01 is dropped HSR_CCS_MAX
// times and the handshake completes. One more such record, or one of
// another value, is refused.
static void server_drops_ccs_after_hello(void) {
    static ch_tls_priv server;
    queue_hello_then(blocking_ccs, sizeof blocking_ccs, HSR_CCS_MAX);
    CHECK(accept_queued(&server) == CH_OK && server.state == CH_ST_CONNECTED);
    queue_hello_then(blocking_ccs, sizeof blocking_ccs, HSR_CCS_MAX + 1);
    check_refused(&server, accept_queued(&server));
    queue_hello_then(blocking_ccs_other, sizeof blocking_ccs_other, 1);
    check_refused(&server, accept_queued(&server));
}

static void test_server_change_cipher_spec(void) {
    server_refuses_ccs_before_hello();
    server_drops_ccs_after_hello();
}

#endif
