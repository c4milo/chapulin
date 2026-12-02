// ch_srv_cfg.groups through the tcp-nonblocking driver (docs/decisions.md
// 257): each shape that every init call refuses, and the hello of this
// tree's client, which lists x25519 alone, under a set that names x25519
// and under one that leaves it out. Included by
// test/srv_tcp_nonblocking_test.c, after the helpers it reads.
#ifndef CH_SRV_TCP_NONBLOCKING_GROUPS_TESTS_H
#define CH_SRV_TCP_NONBLOCKING_GROUPS_TESTS_H

// secp384r1, a NamedGroup that no server of this tree holds.
#define GROUP_NOT_HELD 0x0018

// Whether init takes the set of count groups at groups. It sends nothing
// either way, and a refusal leaves a dead session.
static int init_takes_groups(const uint16_t *groups, size_t count) {
    ch_cfg cfg;
    server_config(&cfg);
    cfg.srv.groups = groups;
    cfg.srv.group_count = count;
    ch_tcp_priv r;
    memset(&seen, 0, sizeof seen);
    int rc = server_init(&r, &cfg);
    CHECK(seen.count == 0);
    CHECK(rc == CH_OK || ch_tcp_state(tcp_public(&r)) == CH_ST_FAILED);
    ch_tcp_close(tcp_public(&r));
    return rc == CH_OK;
}

static void test_init_refuses_a_group_set_out_of_shape(void) {
    static const uint16_t named[5] = {CH_GROUP_SECP256R1, CH_GROUP_X25519, CH_GROUP_X25519MLKEM768,
                                      CH_GROUP_MLKEM1024, CH_GROUP_X25519};
    static const uint16_t foreign[3] = {CH_GROUP_X25519, GROUP_NOT_HELD, 0};
    CHECK(init_takes_groups(NULL, 0));
    CHECK(init_takes_groups(named, 1));
    // Every group the build holds, in an order of the caller's, and a
    // list that names x25519 twice.
    CHECK(init_takes_groups(named, 4));
    CHECK(init_takes_groups(named + 1, 4));
    // A list longer than the build's groups, a list of no entry, and a
    // count without its list.
    CHECK(!init_takes_groups(named, 5));
    CHECK(!init_takes_groups(named, 0));
    CHECK(!init_takes_groups(NULL, 1));
    // A code point of a group the build does not hold, beside one it
    // holds and alone, and the code point 0.
    CHECK(!init_takes_groups(foreign, 2));
    CHECK(!init_takes_groups(foreign + 1, 1));
    CHECK(!init_takes_groups(foreign + 2, 1));
}

// The hello of this tree's client under the set of count groups at
// groups. Under a set that names x25519 the flight goes out over x25519.
// Under one that leaves it out the session fails with handshake_failure.
// The init call reads the list once, so the case writes it over before
// the hello arrives.
static void run_hello_under_groups(uint16_t *groups, size_t count, int completes) {
    uint8_t hello[CH_HELLO_MAX];
    size_t hello_len = build_hello(hello, sizeof hello);
    static uint8_t rec[CH_HELLO_MAX + REC_HDR];
    size_t rec_len = wrap(rec, hello, hello_len);
    ch_cfg cfg;
    server_config(&cfg);
    cfg.srv.groups = groups;
    cfg.srv.group_count = count;
    ch_tcp_priv r;
    memset(&seen, 0, sizeof seen);
    CHECK(server_init(&r, &cfg) == CH_OK);
    for (size_t i = 0; i < count; i++) {
        groups[i] = GROUP_NOT_HELD;
    }
    size_t consumed = 0;
    int rc = ch_srv_tcp_in(tcp_public(&r), rec, rec_len, &consumed);
    if (completes) {
        CHECK(rc == CH_OK && r.t.group == CH_GROUP_X25519 && seen.count >= 5);
    } else {
        CHECK(rc != CH_OK && r.t.alert_sent == ALERT_HANDSHAKE_FAILURE);
        CHECK(ch_tcp_state(tcp_public(&r)) == CH_ST_FAILED);
    }
    ch_tcp_close(tcp_public(&r));
}

static void test_a_group_set_selects_among_its_groups(void) {
    uint16_t with_x25519[2] = {CH_GROUP_SECP256R1, CH_GROUP_X25519};
    uint16_t without_x25519[3] = {CH_GROUP_SECP256R1, CH_GROUP_X25519MLKEM768, CH_GROUP_MLKEM1024};
    run_hello_under_groups(with_x25519, 2, 1);
    run_hello_under_groups(without_x25519, 3, 0);
}

#endif
