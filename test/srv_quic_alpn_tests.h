// The QUIC server's ALPN rules. RFC 9001 §8.1 has a QUIC endpoint use ALPN
// and close with no_application_protocol, QUIC error 0x0178, whenever no
// application protocol is negotiated (rfc9001.txt:1889-1900). So a server
// configuration that offers no protocol is refused at init, and a hello
// that carries no ALPN extension is refused the way a hello that shares no
// name is. Included by test/srv_quic_test.c after seen, CHECK, alpn and the
// client's transport parameters.
#ifndef CH_TEST_SRV_QUIC_ALPN_TESTS_H
#define CH_TEST_SRV_QUIC_ALPN_TESTS_H

static const uint8_t alpn_other_name[] = {'h', 'q'};
static const ch_alpn_protocol alpn_other[1] = {
    {alpn_other_name, sizeof alpn_other_name}
};

// A server with no ALPN offer could complete no handshake, so init refuses
// it and sends nothing.
static void test_init_refuses_no_alpn(const ch_cfg *base) {
    static ch_quic_priv q;
    ch_cfg cfg = *base;
    cfg.alpn_protocols = NULL;
    cfg.alpn_count = 0;
    memset(&seen, 0, sizeof seen);
    CHECK(ch_srv_quic_init(quic_public(&q), &cfg) == CH_EINVAL);
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_FAILED);
    CHECK(seen.count == 0);
}

// Builds a client hello with the transport parameters and the ALPN list
// protocols names, or no ALPN extension when count is 0.
static size_t alpn_hello(uint8_t *out, size_t cap, const ch_alpn_protocol *protocols,
                         size_t count) {
    ch_cfg client;
    memset(&client, 0, sizeof client);
    client.alpn_protocols = protocols;
    client.alpn_count = count;
    client.transport_params = client_params;
    client.transport_params_len = sizeof client_params;
    uint8_t pub[32];
    uint8_t random32[32];
    memset(pub, 0x11, sizeof pub);
    memset(random32, 0x22, sizeof random32);
    return hs_build_client_hello(out, cap, &client, pub, random32, 0, NULL, 0);
}

// The hello is refused with no_application_protocol before any Handshake
// key exists: the server sends its close in one Initial packet and no
// flight.
static void check_alpn_refused(const ch_cfg *cfg, const uint8_t *hello, size_t hello_len) {
    static ch_quic_priv q;
    memset(&seen, 0, sizeof seen);
    CHECK(ch_srv_quic_init(quic_public(&q), cfg) == CH_OK);
    CHECK(ch_srv_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, hello, hello_len) == CH_EPROTO);
    CHECK(ch_quic_state(quic_public(&q)) == CH_ST_FAILED);
    CHECK(ch_quic_alert(quic_public(&q)) == ALERT_NO_APPLICATION_PROTOCOL);
    CHECK(ch_quic_error_code(quic_public(&q)) == 0x0178);
    CHECK(seen.total[CH_LEVEL_HANDSHAKE] == 0);
    CHECK(seen.ready[CH_LEVEL_HANDSHAKE][CH_KEY_WRITE] == 0);
    ch_quic_close(quic_public(&q));
}

// A hello with no ALPN extension, and one whose list shares no name with
// the server's, both end the handshake. A hello that names the server's
// protocol gets the flight, so the refusals come from ALPN alone.
static void test_hello_without_a_common_protocol(const ch_cfg *cfg) {
    static uint8_t hello[CH_HELLO_MAX];
    size_t hello_len = alpn_hello(hello, sizeof hello, NULL, 0);
    CHECK(hello_len > 0);
    check_alpn_refused(cfg, hello, hello_len);

    hello_len = alpn_hello(hello, sizeof hello, alpn_other, 1);
    CHECK(hello_len > 0);
    check_alpn_refused(cfg, hello, hello_len);

    static ch_quic_priv q;
    hello_len = alpn_hello(hello, sizeof hello, alpn, 1);
    memset(&seen, 0, sizeof seen);
    CHECK(ch_srv_quic_init(quic_public(&q), cfg) == CH_OK);
    CHECK(ch_srv_quic_crypto_in(quic_public(&q), CH_LEVEL_INITIAL, hello, hello_len) == CH_OK);
    CHECK(seen.total[CH_LEVEL_HANDSHAKE] > 0);
    ch_quic_close(quic_public(&q));
}

static void test_alpn_is_required(const ch_cfg *cfg) {
    test_init_refuses_no_alpn(cfg);
    test_hello_without_a_common_protocol(cfg);
}

#endif
