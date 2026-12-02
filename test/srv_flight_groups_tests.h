// The server's set of groups, ch_srv_cfg.groups, through srv_flight.c
// (docs/decisions.md 260): the bits srv_begin reads from the list once,
// the order srv_select keeps among the groups the set leaves in, and the
// retry cookie of a server that shares the cookie key and holds another
// set. It continues test/srv_flight_p256_tests.h, whose client half and
// helpers it reads.
#ifndef CH_SRV_FLIGHT_GROUPS_TESTS_H
#define CH_SRV_FLIGHT_GROUPS_TESTS_H

#include "srv_flight_p256_tests.h"

// The bits srv_begin leaves in hs.groups_excluded for the list of count
// groups at groups.
static uint8_t excluded_by(const uint16_t *groups, size_t count) {
    flight_reset();
    sess.cfg.srv.groups = groups;
    sess.cfg.srv.group_count = count;
    srv_begin(&hs);
    return hs.groups_excluded;
}

static void test_flight_group_set_begin(void) {
    // Every group the build holds: a host server object holds secp521r1
    // too (docs/decisions.md 261).
    static const uint16_t named[SRV_GROUP_COUNT] = {
        CH_GROUP_X25519,    CH_GROUP_X25519MLKEM768, CH_GROUP_SECP256R1, CH_GROUP_MLKEM1024,
#ifdef CH_SRV_P521
        CH_GROUP_SECP521R1,
#endif
    };
    CHECK(excluded_by(NULL, 0) == 0);
    CHECK(excluded_by(named, 1) == (SRV_GROUPS_HELD & ~SRV_GROUP_X25519));
    CHECK(excluded_by(named, 2) ==
          (SRV_GROUPS_HELD & (uint8_t)~(SRV_GROUP_X25519 | SRV_GROUP_X25519MLKEM768)));
    CHECK(excluded_by(named + 2, 1) == (SRV_GROUPS_HELD & ~SRV_GROUP_SECP256R1));
    CHECK(excluded_by(named, SRV_GROUP_COUNT) == 0);
}

// Whether srv_select answers a hello of groups and shares, at a server
// whose set leaves out the groups of excluded, with group and need_retry.
static int selects_within(uint8_t groups, uint8_t shares, uint8_t excluded, uint16_t group,
                          uint8_t need_retry) {
    selection sel;
    flight_reset();
    offer_x25519();
    flight_hello.groups = groups;
    flight_hello.shares = shares;
    hs.groups_excluded = excluded;
    return srv_select(&hs, &flight_hello, &sel) == CH_OK && sel.group == group &&
           sel.need_retry == need_retry;
}

static void test_flight_group_set_select(void) {
    const uint8_t m = SRV_GROUP_MLKEM1024;
    const uint8_t pq = SRV_GROUP_X25519MLKEM768;
    const uint8_t x = SRV_GROUP_X25519;
    const uint8_t every = SRV_GROUPS_HELD;
    // The order holds among the groups a set leaves in, whatever the
    // client shared.
    CHECK(selects_within(every, pq | x, 0, CH_GROUP_MLKEM1024, 1));
    CHECK(selects_within(every, pq | x, m, CH_GROUP_X25519MLKEM768, 0));
    CHECK(selects_within(every, pq | x, m | pq, CH_GROUP_X25519, 0));
    CHECK(selects_within(every, pq | x, m | pq | x, CH_GROUP_SECP256R1, 1));
    // A set that leaves out every group the client lists shares nothing
    // with it: handshake_failure.
    selection sel;
    flight_reset();
    offer_x25519();
    hs.groups_excluded = x;
    CHECK(srv_select(&hs, &flight_hello, &sel) == CH_EPROTO);
    CHECK(hs.alert == ALERT_HANDSHAKE_FAILURE);
}

// A server that holds every group sends a HelloRetryRequest that names
// secp256r1. The retried hello then reaches a server that shares the
// cookie key, whose set leaves out the groups of excluded. Returns that
// server's answer to it.
static int retry_at_a_server_without(uint8_t excluded) {
    selection sel;
    make_p256_client();
    flight_reset();
    srv_begin(&hs);
    offer_p256(SRV_GROUP_SECP256R1, 0);
    feed_handshake(HS_CLIENT_HELLO, FLIGHT_HELLO_BODY);
    CHECK(srv_read_client_hello(&hs, &flight_hello) == CH_OK);
    CHECK(srv_select(&hs, &flight_hello, &sel) == CH_OK && sel.need_retry == 1);
    CHECK(srv_send_hello_retry_request(&hs, &flight_hello, &sel) == CH_OK);
    memcpy(cookie_echo, hs.cookie, hs.cookie_len);
    flight_hello.cookie = cookie_echo;
    flight_hello.cookie_len = hs.cookie_len;
    flight_hello.shares = SRV_GROUP_SECP256R1;
    flight_hello.p256_share = p256_client_point;
    hs.groups_excluded = excluded;
    selection second;
    memset(&second, 0, sizeof second);
    return srv_check_retry_hello(&hs, &flight_hello, &second);
}

// The cookie's group must be one the second server's set leaves in.
static void test_flight_group_set_retry(void) {
    CHECK(retry_at_a_server_without(0) == CH_OK);
    CHECK(retry_at_a_server_without(SRV_GROUP_X25519) == CH_OK);
    CHECK(retry_at_a_server_without(SRV_GROUP_SECP256R1) == CH_EPROTO);
    CHECK(hs.alert == ALERT_ILLEGAL_PARAMETER);
}

#endif
