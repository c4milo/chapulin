// The sink of a presenting client's last flight (srv_cfg_types.h,
// docs/decisions.md 257): the records before the last one, which
// client_to_server moves into the server before what ch_tcp_out hands
// over, in that order. Included by test/webpki_loop_test.c, after the two
// sessions.
#ifndef CH_TEST_WEBPKI_LOOP_CLIENT_SINK_H
#define CH_TEST_WEBPKI_LOOP_CLIENT_SINK_H

// The r2 chain and its CertificateVerify fill a few records of 512 bytes.
static struct {
    uint8_t bytes[8192];
    size_t len;
    size_t records;
    int refuse;
} to_server;

static int client_sink(void *io, const uint8_t *p, size_t n) {
    (void)io;
    if (to_server.refuse || to_server.len + n > sizeof to_server.bytes) {
        return -1;
    }
    memcpy(to_server.bytes + to_server.len, p, n);
    to_server.len += n;
    to_server.records++;
    return 0;
}

// Moves what the client pushed into the server. Returns 0 on a refusal.
static int client_pushed_to_server(void) {
    if (to_server.len == 0) {
        return 1;
    }
    size_t consumed = 0;
    int rc = ch_srv_tcp_in(tcp_public(&server), to_server.bytes, to_server.len, &consumed);
    int moved = rc == CH_OK && consumed == to_server.len;
    to_server.len = 0;
    return moved;
}

#endif
