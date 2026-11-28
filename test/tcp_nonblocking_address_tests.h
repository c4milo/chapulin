// A connected TRANSPORT=tcp-nonblocking session answers at the address its
// init call got, and a copy of it refuses (session.h, self;
// docs/decisions.md 251). A copy holds the write key and its sequence
// number, so a seal from the copy and one from the session it was copied
// from would use one nonce twice. Included by
// test/tcp_nonblocking_loop_test.c after tcp_nonblocking_read_tests.h,
// whose helpers seal the records and hold them for the caller.
#ifndef CH_TEST_TCP_NONBLOCKING_ADDRESS_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_ADDRESS_TESTS_H

#include "tcp_nonblocking_read_tests.h"

// The copy, which holds every byte of a connected session at another
// address.
static ch_tcp_priv address_copy;

// A byte no call below writes: each refusal must leave its outputs as
// they were.
#define ADDRESS_MARK 0x5c

// Each call that opens or seals under a copy's keys answers CH_EINVAL,
// writes nothing and changes nothing of the copy. wire holds one record
// the peer sealed for the session.
static void address_copy_refuses(ch_tcp_priv *copy, uint8_t *wire, size_t wire_len) {
    uint8_t kept[WIRE_MAX];
    memcpy(kept, wire, wire_len);
    uint64_t write_seq = copy->t.wr.seq;
    uint64_t read_seq = copy->t.rd.seq;

    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result read;
    memset(&read, ADDRESS_MARK, sizeof read);
    ch_read_result read_before = read;
    CHECK(ch_read_in_place(tls_public(&copy->t), wire, wire_len, reply, sizeof reply, &read) ==
          CH_EINVAL);
    CHECK(memcmp(wire, kept, wire_len) == 0 && memcmp(&read, &read_before, sizeof read) == 0);

    uint8_t buf[64];
    uint8_t side[CH_KEY_UPDATE_RECORD_LEN];
    ch_seal_result sealed;
    memset(buf, ADDRESS_MARK, sizeof buf);
    memset(&sealed, ADDRESS_MARK, sizeof sealed);
    ch_seal_result sealed_before = sealed;
    CHECK(ch_seal_in_place(tls_public(&copy->t), buf, sizeof buf, 4, side, sizeof side, &sealed) ==
          CH_EINVAL);
    CHECK(buf[0] == ADDRESS_MARK && buf[REC_HDR + 4] == ADDRESS_MARK);
    CHECK(memcmp(&sealed, &sealed_before, sizeof sealed) == 0);

    uint8_t out[CH_ALERT_RECORD_LEN];
    size_t out_len = ADDRESS_MARK;
    memset(out, ADDRESS_MARK, sizeof out);
    CHECK(ch_close_out(tls_public(&copy->t), out, sizeof out, &out_len) == CH_EINVAL);
    CHECK(ch_fail_out(tls_public(&copy->t), ALERT_INTERNAL_ERROR, out, sizeof out, &out_len) ==
          CH_EINVAL);
    CHECK(ch_close_in(tls_public(&copy->t), out, sizeof out, &out_len) == CH_EINVAL);
    CHECK(out_len == ADDRESS_MARK && out[0] == ADDRESS_MARK);

    CHECK(ch_tcp_state(tcp_public(copy)) == CH_ST_CONNECTED);
    CHECK(copy->t.wr.seq == write_seq && copy->t.rd.seq == read_seq && copy->t.alert_sent == 0);
}

// A copy of each end refuses, the session it was copied from still reads
// and seals, and the copy's bytes at the session's own address are the
// session again.
static void test_session_address(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t dato[4] = {'d', 'a', 't', 'o'};
    ch_cfg ccfg;
    ch_cfg scfg;
    server_config(&scfg);
    client_config(&ccfg);
    (void)run_handshake(client, server, &ccfg, &scfg);
    CHECK(client->t.self == &client->t && server->t.self == &server->t);

    // A client's copy, over a record the server sealed for the client.
    memset(&held, 0, sizeof held);
    size_t record = hold_sealed(server, REC_APPDATA, dato, sizeof dato);
    address_copy = *client;
    address_copy_refuses(&address_copy, held.bytes, record);

    // The session itself reads that record.
    uint8_t reply[CH_ALERT_RECORD_LEN];
    ch_read_result result;
    CHECK(read_held(client, held.len, &result, reply) == CH_OK);
    CHECK(result.consumed == record && result.pt_len == sizeof dato);

    // The copy's bytes, back at the session's address, are the session: a
    // caller may save a session and restore it where it was.
    address_copy = *client;
    memset(client, 0, sizeof *client);
    *client = address_copy;
    memset(&held, 0, sizeof held);
    record = hold_sealed(server, REC_APPDATA, dato, sizeof dato);
    CHECK(read_held(client, held.len, &result, reply) == CH_OK);
    CHECK(result.consumed == record && result.pt_len == sizeof dato);

    // A server's copy, over a record the client sealed for the server.
    size_t out_len = 0;
    CHECK(rec_seal(&client->t.wr, REC_APPDATA, dato, sizeof dato, held.bytes, sizeof held.bytes,
                   &out_len) == 0);
    address_copy = *server;
    address_copy_refuses(&address_copy, held.bytes, out_len);
    CHECK(ch_read_in_place(tls_public(&server->t), held.bytes, out_len, reply, sizeof reply,
                           &result) == CH_OK);
    CHECK(result.pt_len == sizeof dato);

    // ch_tcp_close wipes a copy as it wipes any session.
    ch_tcp_close(tcp_public(&address_copy));
    CHECK(ch_tcp_state(tcp_public(&address_copy)) == CH_ST_CLOSED);
}

#endif
