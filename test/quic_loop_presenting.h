// The harness of a QUIC handshake whose client presents a certificate of
// its own (docs/decisions.md 257): the sink of the client's Certificate
// and CertificateVerify, and the run that hands them to the server.
// Included by test/quic_loop_test.c, whose sessions and CRYPTO sink it
// uses, for test/quic_loop_client_auth.h and test/quic_loop_client_raw.h.
#ifndef CH_TEST_QUIC_LOOP_PRESENTING_H
#define CH_TEST_QUIC_LOOP_PRESENTING_H

// The real client's hello, and the server's flight after it. Returns 1
// when the server took the hello.
static int open_handshake(const ch_cfg *ccfg, const ch_cfg *scfg) {
    static uint8_t buf[4096];
    size_t n = 0;
    memset(&from_server, 0, sizeof from_server);
    return ch_quic_init(quic_public(&client), ccfg) == CH_OK &&
           ch_srv_quic_init(quic_public(&server), scfg) == CH_OK &&
           ch_quic_crypto_out(quic_public(&client), CH_LEVEL_INITIAL, buf, sizeof buf, &n) ==
               CH_OK &&
           ch_srv_quic_crypto_in(quic_public(&server), CH_LEVEL_INITIAL, buf, n) == CH_OK;
}

static int to_asking_server(const uint8_t *msg, size_t n) {
    return ch_srv_quic_crypto_in(quic_public(&server), CH_LEVEL_HANDSHAKE, msg, n);
}

// The sink of the real client's Certificate and CertificateVerify
// (cfg.h, docs/decisions.md 257).
static struct {
    uint8_t bytes[4096];
    size_t len;
    int refuse;
} client_pushed;

static int client_crypto_sink(void *io, uint8_t level, const uint8_t *p, size_t n) {
    (void)io;
    if (client_pushed.refuse || level != CH_LEVEL_HANDSHAKE ||
        client_pushed.len + n > sizeof client_pushed.bytes) {
        return -1;
    }
    memcpy(client_pushed.bytes + client_pushed.len, p, n);
    client_pushed.len += n;
    return 0;
}

// A handshake whose client presents: after the server's flight, the
// server takes what the client pushed and then what ch_quic_crypto_out
// hands over, both at the Handshake level, in that order. Returns 1 when
// both ends connected.
static int run_presenting(const ch_cfg *ccfg, const ch_cfg *scfg) {
    static uint8_t buf[4096];
    size_t n = 0;
    client_pushed.len = 0;
    if (!open_handshake(ccfg, scfg) ||
        ch_quic_crypto_in(quic_public(&client), CH_LEVEL_INITIAL,
                          from_server.bytes[CH_LEVEL_INITIAL],
                          from_server.len[CH_LEVEL_INITIAL]) != CH_OK ||
        ch_quic_crypto_in(quic_public(&client), CH_LEVEL_HANDSHAKE,
                          from_server.bytes[CH_LEVEL_HANDSHAKE],
                          from_server.len[CH_LEVEL_HANDSHAKE]) != CH_OK) {
        return 0;
    }
    if (to_asking_server(client_pushed.bytes, client_pushed.len) != CH_OK ||
        ch_quic_crypto_out(quic_public(&client), CH_LEVEL_HANDSHAKE, buf, sizeof buf, &n) !=
            CH_OK ||
        to_asking_server(buf, n) != CH_OK) {
        return 0;
    }
    return ch_quic_state(quic_public(&client)) == CH_ST_CONNECTED &&
           ch_quic_state(quic_public(&server)) == CH_ST_CONNECTED;
}

#endif
