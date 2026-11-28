// ch_close_in: the end of the caller's input on a connected
// TRANSPORT=tcp-nonblocking session (tcp_nonblocking.h, docs/decisions.md
// 252). The session never reads the socket, so the caller tells it that
// the transport ended. An end before the peer's close_notify may be a cut
// that the peer did not make (RFC 9846 §6.1), and the call fails the
// session then. Included by test/tcp_nonblocking_loop_test.c after
// tcp_nonblocking_read_tests.h, whose helpers seal the records and hold
// them for the caller.
#ifndef CH_TEST_TCP_NONBLOCKING_INPUT_END_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_INPUT_END_TESTS_H

#include "tcp_nonblocking_read_tests.h"

// A connected pair, with nothing held for the caller.
static void input_end_pair(ch_tcp_priv *client, ch_tcp_priv *server) {
    ch_cfg ccfg;
    ch_cfg scfg;
    server_config(&scfg);
    client_config(&ccfg);
    (void)run_handshake(client, server, &ccfg, &scfg);
    CHECK(ch_tcp_state(tcp_public(client)) == CH_ST_CONNECTED);
    memset(&held, 0, sizeof held);
    tickets_seen = 0;
    client->t.cfg.on_ticket = count_ticket;
}

// The input of r ended with no close_notify: CH_EIO, a failed session with
// its keys wiped, and decode_error sealed into out, which peer reads as
// r's fatal alert. Every call after it finds a dead session.
static void input_end_cut(ch_tcp_priv *r, ch_tcp_priv *peer) {
    uint8_t out[CH_ALERT_RECORD_LEN];
    size_t out_len = 0;
    CHECK(ch_close_in(tls_public(&r->t), out, sizeof out, &out_len) == CH_EIO);
    CHECK(out_len == CH_ALERT_RECORD_LEN);
    CHECK(ch_alert_sent(tls_public(&r->t)) == ALERT_DECODE_ERROR);
    CHECK(ch_tcp_state(tcp_public(r)) == CH_ST_FAILED && r->t.keys == 0);
    CHECK(r->t.held_fill == 0 && r->t.skip_left == 0);

    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    CHECK(ch_read_in_place(tls_public(&peer->t), out, out_len, reply, sizeof reply, &result) ==
          CH_EPROTO);
    CHECK(ch_alert_received(tls_public(&peer->t)) == ALERT_DECODE_ERROR);

    out_len = 7;
    CHECK(ch_close_in(tls_public(&r->t), out, sizeof out, &out_len) == CH_EPROTO && out_len == 0);
}

// An end with no close_notify on each side, after data, and inside a
// message in parts, whose bytes leave tx wiped.
static void input_end_without_close_notify(ch_tcp_priv *client, ch_tcp_priv *server) {
    input_end_pair(client, server);
    input_end_cut(client, server);

    input_end_pair(client, server);
    input_end_cut(server, client);

    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    static const uint8_t dato[4] = {'d', 'a', 't', 'o'};
    input_end_pair(client, server);
    (void)hold_sealed(server, REC_APPDATA, dato, sizeof dato);
    CHECK(read_held(client, held.len, &result, reply) == CH_OK && result.pt_len == sizeof dato);
    input_end_cut(client, server);

    uint8_t ticket[32];
    size_t ticket_len = build_ticket(ticket, sizeof ticket);
    input_end_pair(client, server);
    (void)hold_sealed(server, REC_HANDSHAKE, ticket, ticket_len - 1);
    CHECK(read_held(client, held.len, &result, reply) == CH_OK);
    CHECK(client->t.held_fill == ticket_len - 1);
    input_end_cut(client, server);
    CHECK(all_zero(client->t.tx, ticket_len - 1) && tickets_seen == 0);
}

// The peer's close_notify first: the end is the peer's own. CH_OK, no
// byte written, and the session still seals, so the caller sends its own
// close_notify. An end after this side closed is no cut either.
static void input_end_after_close_notify(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t notify[2] = {1, ALERT_CLOSE_NOTIFY};
    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    uint8_t out[CH_ALERT_RECORD_LEN];
    size_t out_len = 7;
    input_end_pair(client, server);
    (void)hold_sealed(server, REC_ALERT, notify, sizeof notify);
    CHECK(read_held(client, held.len, &result, reply) == CH_ECLOSED);
    CHECK(ch_close_in(tls_public(&client->t), out, sizeof out, &out_len) == CH_OK && out_len == 0);
    CHECK(ch_tcp_state(tcp_public(client)) == CH_ST_CONNECTED);
    CHECK(ch_alert_sent(tls_public(&client->t)) == 0 && client->t.keys != 0);

    CHECK(ch_close_out(tls_public(&client->t), out, sizeof out, &out_len) == CH_OK);
    CHECK(out_len == CH_ALERT_RECORD_LEN && ch_tcp_state(tcp_public(client)) == CH_ST_CLOSED);
    out_len = 7;
    CHECK(ch_close_in(tls_public(&client->t), out, sizeof out, &out_len) == CH_OK && out_len == 0);
    CHECK(ch_tcp_state(tcp_public(client)) == CH_ST_CLOSED);
}

// The refusals, each with the session as it was: an out that is missing or
// short, and a session whose handshake still runs, which ends with
// ch_tcp_close.
static void input_end_refusals(ch_tcp_priv *client, ch_tcp_priv *server) {
    uint8_t out[CH_ALERT_RECORD_LEN];
    size_t out_len = 7;
    input_end_pair(client, server);
    ch_tls *t = tls_public(&client->t);
    CHECK(ch_close_in(t, NULL, sizeof out, &out_len) == CH_EINVAL);
    CHECK(ch_close_in(t, out, sizeof out, NULL) == CH_EINVAL);
    CHECK(ch_close_in(t, out, sizeof out - 1, &out_len) == CH_EINVAL);
    CHECK(out_len == 7 && ch_tcp_state(tcp_public(client)) == CH_ST_CONNECTED);
    CHECK(client->t.keys != 0 && ch_alert_sent(t) == 0);

    ch_cfg ccfg;
    client_config(&ccfg);
    CHECK(ch_tcp_init(tcp_public(client), &ccfg) == CH_OK);
    CHECK(ch_close_in(tls_public(&client->t), out, sizeof out, &out_len) == CH_EPROTO);
    CHECK(out_len == 0 && ch_tcp_state(tcp_public(client)) == CH_ST_START);
    ch_tcp_close(tcp_public(client));
}

static void test_input_end(ch_tcp_priv *client, ch_tcp_priv *server) {
    input_end_without_close_notify(client, server);
    input_end_after_close_notify(client, server);
    input_end_refusals(client, server);
}

#endif
