// A post-handshake message in parts, read by ch_read_in_place
// (tcp_read.c, docs/decisions.md 250): each call takes one record, the
// session keeps the message's bytes so far in its own tx, and a
// NewSessionTicket in parts that tx cannot hold is read past. Included by
// test/tcp_nonblocking_loop_test.c after tcp_nonblocking_read_tests.h,
// whose helpers seal the records and hold them for the caller.
//
// Each case runs on a pair of its own, whose handshake buffers hold a
// message longer than tx: a message of more than cfg.buf_len bytes could
// never fit, and is refused before this rule reads it.
#ifndef CH_TEST_TCP_NONBLOCKING_PARTS_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_PARTS_TESTS_H

#include "handshake_post.h"
#include "tcp_nonblocking_read_tests.h"

// One message longer than tx, and space for its header and a record.
#define PARTS_LONG_LEN (CH_HELD_MAX + 37)
#define PARTS_BUF_LEN (2 * CH_HELD_MAX + 1024)
_Static_assert(PARTS_LONG_LEN + REC_OVERHEAD <= WIRE_MAX,
               "a long message fits what the caller holds");
static uint8_t parts_cli_buf[PARTS_BUF_LEN];
static uint8_t parts_srv_buf[PARTS_BUF_LEN];
static uint8_t parts_msg[PARTS_LONG_LEN];

// A connected pair that reads into nothing yet, with the ticket counter
// at zero.
static void parts_pair(ch_tcp_priv *client, ch_tcp_priv *server) {
    ch_cfg ccfg;
    ch_cfg scfg;
    server_config(&scfg);
    client_config(&ccfg);
    ccfg.buf = parts_cli_buf;
    ccfg.buf_len = sizeof parts_cli_buf;
    scfg.buf = parts_srv_buf;
    scfg.buf_len = sizeof parts_srv_buf;
    (void)run_handshake(client, server, &ccfg, &scfg);
    CHECK(ch_tcp_state(tcp_public(client)) == CH_ST_CONNECTED);
    memset(&held, 0, sizeof held);
    tickets_seen = 0;
    client->t.cfg.on_ticket = count_ticket;
}

// Seals n handshake bytes as one record of the server's, reads it on the
// client, and requires the call to take that record and give no data.
static void parts_read(ch_tcp_priv *client, ch_tcp_priv *server, const uint8_t *pt, size_t n) {
    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    size_t record = hold_sealed(server, REC_HANDSHAKE, pt, n);
    CHECK(read_held(client, held.len - held.off, &result, reply) == CH_OK);
    CHECK(result.consumed == record && result.pt_len == 0 && result.reply_len == 0);
    // The caller drops the record, and writes over it.
    memset(held.bytes + held.off, 0x5a, record);
    held.off += result.consumed;
}

// The same for a record the session must refuse: the code, the alert in
// reply, a dead session, and no byte of a message in parts left in tx. A
// session that held bytes holds the message's header by the time it
// refuses, so those are the bytes the wipe covers. A session that held
// none wrote none there, and tx keeps the handshake record it staged last.
static void parts_refused(ch_tcp_priv *reader, ch_tcp_priv *peer, uint8_t type, const uint8_t *pt,
                          size_t n, uint8_t alert) {
    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    size_t fill = reader->t.held_fill;
    (void)hold_sealed(peer, type, pt, n);
    CHECK(read_held(reader, held.len - held.off, &result, reply) == CH_EPROTO);
    CHECK(result.consumed == 0 && result.reply_len == CH_ALERT_RECORD_LEN);
    CHECK(ch_alert_sent(tls_public(&reader->t)) == alert);
    CHECK(ch_tcp_state(tcp_public(reader)) == CH_ST_FAILED);
    CHECK(reader->t.held_fill == 0 && reader->t.skip_left == 0);
    size_t wiped = fill > HSPOST_HEADER_LEN ? fill : HSPOST_HEADER_LEN;
    CHECK(all_zero(reader->t.tx, fill == 0 ? 0 : wiped));
}

// One record of application data, read as itself: the session is between
// messages and still opens under the right key.
static void parts_data(ch_tcp_priv *client, ch_tcp_priv *server) {
    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    static const uint8_t dato[4] = {'d', 'a', 't', 'o'};
    size_t record = hold_sealed(server, REC_APPDATA, dato, sizeof dato);
    CHECK(read_held(client, held.len - held.off, &result, reply) == CH_OK);
    CHECK(result.consumed == record && result.pt_len == sizeof dato);
    CHECK(memcmp(held.bytes + held.off + result.pt_off, dato, sizeof dato) == 0);
    held.off += result.consumed;
}

// A message of PARTS_LONG_LEN bytes with the given type, in parts_msg.
static void parts_long(uint8_t type) {
    size_t body = PARTS_LONG_LEN - HSPOST_HEADER_LEN;
    memset(parts_msg, 0xa7, sizeof parts_msg);
    parts_msg[0] = type;
    parts_msg[1] = (uint8_t)(body >> 16);
    parts_msg[2] = (uint8_t)(body >> 8);
    parts_msg[3] = (uint8_t)body;
}

// A KeyUpdate in two records, 2 bytes and 3: the session holds the first
// two, rekeys its read side when the message is whole, and opens the next
// record under the next key.
static void parts_key_update(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t update[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
    parts_pair(client, server);
    parts_read(client, server, update, 2);
    CHECK(client->t.held_fill == 2 && client->t.key_update_run == 0);
    parts_read(client, server, update + 2, 3);
    CHECK(client->t.held_fill == 0 && client->t.key_update_run == 1);
    rec_dir_update(server->t.wr_secret, &server->t.wr);
    parts_data(client, server);
}

// A ticket whose header comes in parts, 3 bytes and then the rest, and
// then several messages in two records: a whole ticket and the start of a
// second, then its rest, a third ticket and a KeyUpdate that ends the
// record.
static void parts_tickets(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t update[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
    uint8_t ticket[32];
    size_t ticket_len = build_ticket(ticket, sizeof ticket);
    parts_pair(client, server);
    parts_read(client, server, ticket, 3);
    CHECK(client->t.held_fill == 3 && tickets_seen == 0);
    parts_read(client, server, ticket + 3, ticket_len - 3);
    CHECK(client->t.held_fill == 0 && tickets_seen == 1);

    uint8_t run[128];
    memcpy(run, ticket, ticket_len);
    memcpy(run + ticket_len, ticket, 10);
    parts_read(client, server, run, ticket_len + 10);
    CHECK(client->t.held_fill == 10 && tickets_seen == 2);
    size_t n = ticket_len - 10;
    memcpy(run, ticket + 10, n);
    memcpy(run + n, ticket, ticket_len);
    memcpy(run + n + ticket_len, update, sizeof update);
    parts_read(client, server, run, n + ticket_len + sizeof update);
    CHECK(client->t.held_fill == 0 && tickets_seen == 4 && client->t.key_update_run == 1);
    rec_dir_update(server->t.wr_secret, &server->t.wr);
    parts_data(client, server);
}

// A ticket in parts that tx cannot hold: the session reads past it, gives
// no ticket for it, and takes the whole ticket after it in the same
// record. header_len is how many bytes of the long ticket the first
// record holds, 2 for a header in parts.
static void parts_long_ticket(ch_tcp_priv *client, ch_tcp_priv *server, size_t header_len) {
    uint8_t ticket[32];
    size_t ticket_len = build_ticket(ticket, sizeof ticket);
    parts_long(HS_NEW_SESSION_TICKET);
    parts_pair(client, server);
    parts_read(client, server, parts_msg, header_len);
    size_t pending = header_len < HSPOST_HEADER_LEN ? 0 : PARTS_LONG_LEN - header_len;
    CHECK(client->t.skip_left == pending && client->t.held_fill == (pending == 0 ? header_len : 0));
    size_t half = PARTS_LONG_LEN / 2;
    parts_read(client, server, parts_msg + header_len, half - header_len);
    CHECK(client->t.skip_left == PARTS_LONG_LEN - half && client->t.held_fill == 0);
    // A header that came in parts waited in tx, and left it wiped.
    CHECK(header_len >= HSPOST_HEADER_LEN || all_zero(client->t.tx, HSPOST_HEADER_LEN));
    CHECK(tickets_seen == 0);

    // The rest of it, and a ticket the session can hold, in one record.
    static uint8_t last[WIRE_MAX];
    size_t rest = PARTS_LONG_LEN - half;
    memcpy(last, parts_msg + half, rest);
    memcpy(last + rest, ticket, ticket_len);
    parts_read(client, server, last, rest + ticket_len);
    CHECK(client->t.skip_left == 0 && client->t.held_fill == 0 && tickets_seen == 1);
    parts_data(client, server);
}

// No record of another type comes between the parts of a message (RFC
// 9846 §5.1): one of application data is refused while the session holds
// a message's bytes, and while it reads past a long ticket.
static void parts_data_between(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t dato[4] = {'d', 'a', 't', 'o'};
    uint8_t ticket[32];
    size_t ticket_len = build_ticket(ticket, sizeof ticket);
    parts_pair(client, server);
    parts_read(client, server, ticket, ticket_len - 1);
    CHECK(client->t.held_fill == ticket_len - 1);
    parts_refused(client, server, REC_APPDATA, dato, sizeof dato, ALERT_UNEXPECTED_MESSAGE);

    parts_long(HS_NEW_SESSION_TICKET);
    parts_pair(client, server);
    parts_read(client, server, parts_msg, 100);
    CHECK(client->t.skip_left == PARTS_LONG_LEN - 100);
    parts_refused(client, server, REC_APPDATA, dato, sizeof dato, ALERT_UNEXPECTED_MESSAGE);
}

// A KeyUpdate must end its record (RFC 9846 §5.1). One that the session
// finishes from the bytes it holds, with a ticket after it in the same
// record, is refused before the read key moves.
static void parts_key_update_with_bytes_after(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t update[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
    uint8_t run[64];
    size_t ticket_len = build_ticket(run + 3, sizeof run - 3);
    memcpy(run, update + 2, 3);
    parts_pair(client, server);
    parts_read(client, server, update, 2);
    parts_refused(client, server, REC_HANDSHAKE, run, 3 + ticket_len, ALERT_UNEXPECTED_MESSAGE);
    CHECK(client->t.key_update_run == 0 && tickets_seen == 0);
}

// A message in parts that tx cannot hold and that is no ticket of a
// client's: a KeyUpdate does not parse at that length, no other type
// exists, and a server takes no ticket. Each is refused when its header is
// whole, in one record or in two.
static void parts_long_refused(ch_tcp_priv *client, ch_tcp_priv *server) {
    parts_long(HS_KEY_UPDATE);
    parts_pair(client, server);
    parts_refused(client, server, REC_HANDSHAKE, parts_msg, 100, ALERT_DECODE_ERROR);

    parts_long(HS_KEY_UPDATE);
    parts_pair(client, server);
    parts_read(client, server, parts_msg, 2);
    parts_refused(client, server, REC_HANDSHAKE, parts_msg + 2, 100, ALERT_DECODE_ERROR);

    parts_long(HS_FINISHED);
    parts_pair(client, server);
    parts_refused(client, server, REC_HANDSHAKE, parts_msg, 100, ALERT_UNEXPECTED_MESSAGE);

    // The server's read of a long ticket: the pair's names change places.
    parts_long(HS_NEW_SESSION_TICKET);
    parts_pair(client, server);
    parts_refused(server, client, REC_HANDSHAKE, parts_msg, 100, ALERT_UNEXPECTED_MESSAGE);
}

// A header in parts whose length could never fit: over 2^14 bytes.
static void parts_length_past_the_cap(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t header[HSPOST_HEADER_LEN] = {HS_NEW_SESSION_TICKET, 0x00, 0x40, 0x01};
    parts_pair(client, server);
    parts_read(client, server, header, 2);
    parts_refused(client, server, REC_HANDSHAKE, header + 2, 2, ALERT_UNEXPECTED_MESSAGE);
}

// A header in parts that names a message with no body. The message is
// whole once its header is, and neither type parses at that length: each
// requires decode_error, and the session meets no assertion on the way.
static void parts_empty_message(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t update[HSPOST_HEADER_LEN] = {HS_KEY_UPDATE, 0, 0, 0};
    static const uint8_t ticket[HSPOST_HEADER_LEN] = {HS_NEW_SESSION_TICKET, 0, 0, 0};
    parts_pair(client, server);
    parts_read(client, server, update, 2);
    parts_refused(client, server, REC_HANDSHAKE, update + 2, 2, ALERT_DECODE_ERROR);

    parts_pair(client, server);
    parts_read(client, server, ticket, 3);
    parts_refused(client, server, REC_HANDSHAKE, ticket + 3, 1, ALERT_DECODE_ERROR);
}

// A session that closes with a message in parts wipes the bytes it holds.
static void parts_close_wipes(ch_tcp_priv *client, ch_tcp_priv *server) {
    uint8_t out[CH_ALERT_RECORD_LEN];
    size_t out_len = 0;
    uint8_t ticket[32];
    size_t ticket_len = build_ticket(ticket, sizeof ticket);
    parts_pair(client, server);
    parts_read(client, server, ticket, ticket_len - 1);
    CHECK(ch_close_out(tls_public(&client->t), out, sizeof out, &out_len) == CH_OK);
    CHECK(client->t.held_fill == 0 && all_zero(client->t.tx, ticket_len - 1));
}

static void test_read_message_in_parts(ch_tcp_priv *client, ch_tcp_priv *server) {
    parts_key_update(client, server);
    parts_tickets(client, server);
    parts_long_ticket(client, server, 100);
    parts_long_ticket(client, server, 2);
    parts_data_between(client, server);
    parts_key_update_with_bytes_after(client, server);
    parts_long_refused(client, server);
    parts_length_past_the_cap(client, server);
    parts_empty_message(client, server);
    parts_close_wipes(client, server);
}

#endif
