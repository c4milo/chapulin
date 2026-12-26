// ch_seal_len_max on a connected TRANSPORT=tcp-nonblocking session
// (tcp_nonblocking.h, docs/decisions.md 253, INV-80):
//   - with no KeyUpdate due it answers what ch_writable_len answers;
//   - with the peer's request awaiting an answer, for every cap up to two
//     records, a KeyUpdate record and one byte, the records and the
//     KeyUpdate record of a seal of its answer fit cap together, and a seal
//     of one byte more does not;
//   - it reads the session and changes nothing;
//   - one seal of its answer into a buffer of exactly that many bytes,
//     with side's record moved in front of the records, as a caller that
//     sends both from one buffer moves it, reads back whole at the peer:
//     the KeyUpdate and then two records;
//   - after that seal no answer is pending, and it answers ch_writable_len's
//     again.
// Included by test/tcp_nonblocking_loop_test.c after its handshake helpers.
#ifndef CH_TEST_TCP_NONBLOCKING_SEAL_LEN_MAX_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_SEAL_LEN_MAX_TESTS_H

#include <string.h>

#include "record.h"
#include "session_convert.h"
#include "tcp_nonblocking.h"
#include "tcp_nonblocking_seal_tests.h"
#include "tls.h"

// The bytes one ch_seal_in_place of n bytes writes from the client as it
// stands: its records and the record it writes into side. The client is
// put back afterwards, so each call starts from the same session.
static size_t seal_len_taken(ch_tcp_priv *client, size_t n) {
    static ch_tls_priv saved;
    saved = client->t;
    seal_stage(n);
    ch_seal_result result = {0};
    CHECK(ch_seal_in_place(tls_public(&client->t), seal_buf, sizeof seal_buf, n, seal_side,
                           sizeof seal_side, &result) == CH_OK);
    client->t = saved;
    return result.records_len + result.side_len;
}

// With an answer pending, every cap up to two records, a KeyUpdate record and
// one byte: the answer's seal fits cap and one byte more does not, and no
// call moves the sequence number or the answer pending.
static void seal_len_max_pending_caps(ch_tcp_priv *client) {
    const ch_tls *t = tls_public(&client->t);
    const size_t cap_max = (size_t)2 * (CH_TX_PT + REC_OVERHEAD) + CH_KEY_UPDATE_RECORD_LEN + 1;
    uint64_t seq = client->t.wr.seq;
    for (size_t cap = 0; cap <= cap_max; cap++) {
        size_t n = ch_seal_len_max(t, cap);
        CHECK(n <= ch_writable_len(t, cap));
        CHECK(n == 0 || seal_len_taken(client, n) <= cap);
        CHECK(seal_len_taken(client, n + 1) > cap);
    }
    CHECK(client->t.wr.seq == seq && client->t.key_update_pending == 1);
}

// The answer for a buffer that holds the KeyUpdate record and two records
// exactly, sealed into it and sent from it as one run, read by the server.
static void seal_len_max_one_buffer(ch_tcp_priv *client, ch_tcp_priv *server) {
    const ch_tls *t = tls_public(&client->t);
    const size_t n = CH_TX_PT + 1;
    const size_t cap = CH_KEY_UPDATE_RECORD_LEN + n + (size_t)2 * REC_OVERHEAD;
    CHECK(ch_seal_len_max(t, cap) == n);
    CHECK(ch_seal_len_max(t, cap - 1) == CH_TX_PT);
    seal_stage(n);
    ch_seal_result result;
    CHECK(ch_seal_in_place(tls_public(&client->t), seal_buf, cap, n, seal_side, sizeof seal_side,
                           &result) == CH_OK);
    CHECK(result.side_len == CH_KEY_UPDATE_RECORD_LEN);
    CHECK(result.side_len + result.records_len == cap);
    memmove(seal_buf + result.side_len, seal_buf, result.records_len);
    memcpy(seal_buf, seal_side, result.side_len);
    size_t records = 0;
    size_t empty = 0;
    CHECK(seal_read_back(server, seal_buf, cap, &records, &empty) == n);
    CHECK(memcmp(seal_read, seal_plain, n) == 0 && records == 2 && empty == 1);
    CHECK(client->t.key_update_pending == 0);
    CHECK(ch_seal_len_max(t, cap) == ch_writable_len(t, cap));
}

static void test_seal_len_max(ch_tcp_priv *client, ch_tcp_priv *server) {
    ch_cfg ccfg;
    ch_cfg scfg;
    server_config(&scfg);
    client_config(&ccfg);
    (void)run_handshake(client, server, &ccfg, &scfg);
    CHECK(ch_tcp_state(tcp_public(client)) == CH_ST_CONNECTED);
    const ch_tls *t = tls_public(&client->t);
    // Each cap up to two records and one byte, and the whole buffer.
    for (size_t cap = 0; cap <= (size_t)2 * (CH_TX_PT + REC_OVERHEAD) + 1; cap++) {
        CHECK(ch_seal_len_max(t, cap) == ch_writable_len(t, cap));
    }
    CHECK(ch_seal_len_max(t, sizeof seal_buf) == ch_writable_len(t, sizeof seal_buf));
    client->t.key_update_pending = 1;
    seal_len_max_pending_caps(client);
    seal_len_max_one_buffer(client, server);
    ch_tcp_close(tcp_public(client));
    ch_tcp_close(tcp_public(server));
}

#endif
