// Each in-place call of a connected TRANSPORT=tcp-nonblocking session on
// storage that ends where the call's bytes end (tcp_nonblocking.h,
// docs/decisions.md 247 and 248). ch_read_in_place opens a record in the
// caller's bytes and ch_seal_in_place seals in the caller's buffer, so a
// byte that a call reads or writes past them is not the session's to
// touch. Every buffer here comes from malloc at its exact length. So
// under make san-check AddressSanitizer stops the binary at the first
// byte past one, a read as well as a write, where a canary after a longer
// buffer shows a write alone. Without the sanitizer the cases still hold
// each call's answers. Included by test/tcp_nonblocking_loop_test.c after
// its handshake helpers.
#ifndef CH_TEST_TCP_NONBLOCKING_EXACT_FIT_TESTS_H
#define CH_TEST_TCP_NONBLOCKING_EXACT_FIT_TESTS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tcp_nonblocking_read_tests.h"
#include "tcp_nonblocking_seal_tests.h"

// The longest plaintext of one case: two records and 9 bytes.
#define FIT_PLAIN_MAX (2 * CH_TX_PT + 9)
_Static_assert(FIT_PLAIN_MAX <= SEAL_PLAIN_MAX, "seal_read_back holds a case's plaintext");
_Static_assert(CH_TX_PT + REC_OVERHEAD <= WIRE_MAX, "the caller holds one record of the limit");
static uint8_t fit_plain[FIT_PLAIN_MAX];

// n bytes of heap and no more, with the n bytes at from when from is not
// NULL. An n of 0 gives NULL, which each call takes with a length of 0.
static uint8_t *fit_copy(const uint8_t *from, size_t n) {
    if (n == 0) {
        return NULL;
    }
    uint8_t *p = malloc(n);
    if (p == NULL) {
        (void)fprintf(stderr, "tcp_nonblocking_loop: out of memory\n");
        exit(1);
    }
    if (from != NULL) {
        memcpy(p, from, n);
    }
    return p;
}

// A connected pair that holds nothing for the caller, with the ticket
// counter at zero.
static void fit_pair(ch_tcp_priv *client, ch_tcp_priv *server) {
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

// One record that the server seals, as heap bytes that end where the
// record ends. *len gets its length.
static uint8_t *fit_record(ch_tcp_priv *server, uint8_t type, const uint8_t *pt, size_t n,
                           size_t *len) {
    memset(&held, 0, sizeof held);
    *len = hold_sealed(server, type, pt, n);
    return fit_copy(held.bytes, *len);
}

// One read of the n bytes at p, with a reply of one alert record and no
// byte more.
static int fit_read(ch_tcp_priv *r, uint8_t *p, size_t n, ch_read_result *result) {
    uint8_t *reply = fit_copy(NULL, CH_ALERT_RECORD_LEN);
    int rc = ch_read_in_place(tls_public(&r->t), p, n, reply, CH_ALERT_RECORD_LEN, result);
    free(reply);
    return rc;
}

// A record of n bytes of application data, read where it ends the heap.
static void fit_read_whole(ch_tcp_priv *client, ch_tcp_priv *server, size_t n) {
    size_t len = 0;
    uint8_t *rec = fit_record(server, REC_APPDATA, fit_plain, n, &len);
    ch_read_result result;
    CHECK(fit_read(client, rec, len, &result) == CH_OK);
    CHECK(result.consumed == len && result.pt_len == n && result.reply_len == 0);
    CHECK(n == 0 || memcmp(rec + result.pt_off, fit_plain, n) == 0);
    free(rec);
}

// Each prefix of one record, from no byte to all but one, each in heap
// of its own length: CH_TCP_AGAIN, and the session as it was, so the
// whole record still opens after them.
static void fit_read_prefixes(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t dato[3] = {'d', 'a', 't'};
    size_t len = 0;
    uint8_t *rec = fit_record(server, REC_APPDATA, dato, sizeof dato, &len);
    for (size_t cut = 0; cut < len; cut++) {
        uint8_t *part = fit_copy(rec, cut);
        ch_read_result result;
        CHECK(fit_read(client, part, cut, &result) == CH_TCP_AGAIN);
        CHECK(result.consumed == 0 && result.pt_len == 0 && result.reply_len == 0);
        CHECK(cut == 0 || memcmp(part, rec, cut) == 0);
        free(part);
    }
    ch_read_result result;
    CHECK(fit_read(client, rec, len, &result) == CH_OK && result.pt_len == sizeof dato);
    free(rec);
}

// A ticket in two records, cut at cut bytes, each record in heap of its
// own length: the session copies the first part out of the first record,
// and joins the ticket from the front of the second.
static void fit_read_parts(ch_tcp_priv *client, ch_tcp_priv *server, size_t cut) {
    uint8_t ticket[32];
    size_t ticket_len = build_ticket(ticket, sizeof ticket);
    size_t seen = tickets_seen;
    size_t len = 0;
    ch_read_result result;
    uint8_t *first = fit_record(server, REC_HANDSHAKE, ticket, cut, &len);
    CHECK(fit_read(client, first, len, &result) == CH_OK && result.consumed == len);
    CHECK(result.pt_len == 0 && client->t.held_fill == cut && tickets_seen == seen);
    free(first);
    uint8_t *second = fit_record(server, REC_HANDSHAKE, ticket + cut, ticket_len - cut, &len);
    CHECK(fit_read(client, second, len, &result) == CH_OK && result.consumed == len);
    CHECK(client->t.held_fill == 0 && tickets_seen == seen + 1);
    free(second);
}

// A record whose tag does not match, in heap of its own length: the read
// fails, wipes the record's bytes and no byte more, and seals its alert
// into a reply of one alert record.
static void fit_read_failure(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const uint8_t dato[4] = {'d', 'a', 't', 'o'};
    size_t len = 0;
    uint8_t *rec = fit_record(server, REC_APPDATA, dato, sizeof dato, &len);
    rec[len - 1] ^= 1;
    ch_read_result result;
    CHECK(fit_read(client, rec, len, &result) == CH_EAUTH);
    CHECK(result.consumed == 0 && result.reply_len == CH_ALERT_RECORD_LEN);
    CHECK(all_zero(rec, len) && ch_tcp_state(tcp_public(client)) == CH_ST_FAILED);
    free(rec);
}

// One write of n bytes into heap of the exact length of its records, with
// a side of one KeyUpdate record. The server reads the records where the
// seal left them, so the last one ends the heap. pending is whether the
// client has to send a KeyUpdate, which then goes into side and to the server
// first.
static void fit_seal(ch_tcp_priv *client, ch_tcp_priv *server, size_t n, int pending) {
    size_t cap = n + seal_records_for(client, n) * REC_OVERHEAD;
    uint8_t *buf = fit_copy(NULL, cap);
    uint8_t *side = fit_copy(NULL, CH_KEY_UPDATE_RECORD_LEN);
    memcpy(buf + REC_HDR, fit_plain, n);
    client->t.key_update_pending = (uint8_t)pending;
    CHECK(ch_writable_len(tls_public(&client->t), cap) == n);
    ch_seal_result result;
    int rc = ch_seal_in_place(tls_public(&client->t), buf, cap, n, side, CH_KEY_UPDATE_RECORD_LEN,
                              &result);
    CHECK(rc == CH_OK && result.records_len == cap);
    CHECK(result.side_len == (pending ? CH_KEY_UPDATE_RECORD_LEN : 0));
    if (rc == CH_OK && pending) {
        ch_read_result read;
        CHECK(fit_read(server, side, CH_KEY_UPDATE_RECORD_LEN, &read) == CH_OK);
        CHECK(read.consumed == CH_KEY_UPDATE_RECORD_LEN && read.pt_len == 0);
    }
    if (rc == CH_OK) {
        size_t records = 0;
        size_t empty = 0;
        size_t got = seal_read_back(server, buf, cap, &records, &empty);
        CHECK(got == n && memcmp(seal_read, fit_plain, n) == 0);
        CHECK(records == seal_records_for(client, n) && empty == 0);
    }
    free(side);
    free(buf);
}

// The three calls that write one alert record, each into heap of one
// alert record: the close, the failure, and the end of an input with no
// close_notify. The peer reads each record where it ends the heap.
static void fit_alerts(ch_tcp_priv *client, ch_tcp_priv *server) {
    ch_read_result result;
    size_t out_len = 0;
    uint8_t *out = fit_copy(NULL, CH_ALERT_RECORD_LEN);
    fit_pair(client, server);
    CHECK(ch_close_out(tls_public(&client->t), out, CH_ALERT_RECORD_LEN, &out_len) == CH_OK);
    CHECK(out_len == CH_ALERT_RECORD_LEN);
    CHECK(fit_read(server, out, out_len, &result) == CH_ECLOSED && result.consumed == out_len);
    CHECK(ch_fail_out(tls_public(&server->t), ALERT_INTERNAL_ERROR, out, CH_ALERT_RECORD_LEN,
                      &out_len) == CH_OK);
    CHECK(out_len == CH_ALERT_RECORD_LEN && ch_tcp_state(tcp_public(server)) == CH_ST_FAILED);

    fit_pair(client, server);
    CHECK(ch_close_in(tls_public(&client->t), out, CH_ALERT_RECORD_LEN, &out_len) == CH_EIO);
    CHECK(out_len == CH_ALERT_RECORD_LEN);
    CHECK(fit_read(server, out, out_len, &result) == CH_EPROTO);
    CHECK(ch_alert_received(tls_public(&server->t)) == ALERT_DECODE_ERROR);
    free(out);
}

// The most plaintext one record to r may hold: the record_size_limit r
// sized from its handshake buffer (RFC 8449 §4), and CH_TX_PT at most.
static size_t fit_record_most(const ch_tcp_priv *r) {
    size_t most = r->t.cfg.buf_len - REC_OVERHEAD;
    return most < CH_TX_PT ? most : CH_TX_PT;
}

static void test_exact_fit(ch_tcp_priv *client, ch_tcp_priv *server) {
    static const size_t writes[] = {1, CH_TX_PT - 1, CH_TX_PT, CH_TX_PT + 1, FIT_PLAIN_MAX};
    for (size_t i = 0; i < sizeof fit_plain; i++) {
        fit_plain[i] = (uint8_t)(i * 7 + 3);
    }
    fit_pair(client, server);
    size_t most = fit_record_most(client);
    const size_t lengths[] = {0, 1, 15, 16, 17, most - 1, most};
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        fit_read_whole(client, server, lengths[i]);
    }
    fit_read_prefixes(client, server);
    for (size_t cut = 1; cut < 6; cut++) {
        fit_read_parts(client, server, cut);
    }
    for (size_t i = 0; i < sizeof writes / sizeof writes[0]; i++) {
        fit_seal(client, server, writes[i], 0);
    }
    fit_seal(client, server, CH_TX_PT + 1, 1);
    fit_read_failure(client, server);
    fit_alerts(client, server);
}

#endif
