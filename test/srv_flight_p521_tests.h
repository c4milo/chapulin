// The server's secp521r1 key exchange through srv_flight.c
// (docs/decisions.md 261), in a host server object, the one object that
// holds the group: the group it selects last, after secp256r1, the P-521
// exchange from the ServerHello to the handshake secrets, the client
// points it refuses before it answers, and the HelloRetryRequest that asks
// for a secp521r1 share. It continues test/srv_flight_p256_tests.h, whose
// fixtures it reads, and its rows have the same shape.
#ifndef CH_SRV_FLIGHT_P521_TESTS_H
#define CH_SRV_FLIGHT_P521_TESTS_H

#ifdef CH_SRV_P521
#include "p521_ecdh.h"
#include "srv_flight_p256_tests.h"

// The client half of a secp521r1 exchange.
static uint8_t p521_client_priv[P521_SCALAR_LEN];
static uint8_t p521_client_point[P521_POINT_LEN];

static void make_p521_client(void) {
    static const uint8_t draw[P521_SCALAR_LEN] = {0x00, 0x51, 0x62, 0x73};
    CHECK(widemul_p521_ecdh_keygen(TEST_WIDEMUL, draw, p521_client_priv, p521_client_point) == 1);
}

// A client_hello that lists groups and shares secp521r1 alone when shared
// is set, with the client half's point as that share.
static void offer_p521(uint8_t groups, int shared) {
    offer_x25519();
    parse_result.groups = groups;
    parse_result.shares = shared ? SRV_GROUP_SECP521R1 : 0;
    parse_result.x25519_share = NULL;
    parse_result.p521_share = shared ? p521_client_point : NULL;
    flight_hello = parse_result;
}

// secp521r1 only when the client lists none of the other four groups, and
// a retry when it listed one of those and shared secp521r1 alone.
static void test_flight_select_p521(void) {
    const uint8_t x = SRV_GROUP_X25519;
    const uint8_t p = SRV_GROUP_SECP256R1;
    const uint8_t q = SRV_GROUP_SECP521R1;
    CHECK(selects(q, q, CH_GROUP_SECP521R1, 0));
    CHECK(selects(q, 0, CH_GROUP_SECP521R1, 1));
    CHECK(selects(p | q, p | q, CH_GROUP_SECP256R1, 0));
    CHECK(selects(p | q, q, CH_GROUP_SECP256R1, 1));
    CHECK(selects(x | q, q, CH_GROUP_X25519, 1));
    CHECK(selects(SRV_GROUP_MLKEM1024 | q, q, CH_GROUP_MLKEM1024, 1));
}

// Reads the hello the parser stand-in reports and answers it with a
// ServerHello, for a client that lists and shares secp521r1 alone.
static int p521_hello_exchange(selection *sel) {
    flight_reset();
    srv_begin(&hs);
    offer_p521(SRV_GROUP_SECP521R1, 1);
    feed_handshake(HS_CLIENT_HELLO, FLIGHT_HELLO_BODY);
    CHECK(srv_read_client_hello(&hs, &flight_hello) == CH_OK);
    CHECK(srv_select(&hs, &flight_hello, sel) == CH_OK && sel->need_retry == 0);
    return srv_send_server_hello(&hs, &flight_hello, sel);
}

// The secp521r1 exchange end to end. The ServerHello carries group 0x0019
// and the server's 133-byte point, which is on the curve. The client's
// scalar times that point gives the 66-byte X coordinate the server
// computed, leading zeros kept (rfc9846.txt:4266-4276), and the key
// schedule over it gives the handshake secrets the server derived. The
// P-521 scalar and the x25519 pair are gone once the exchange has run.
static void test_flight_p521_secret(void) {
    selection sel;
    make_p521_client();
    CHECK(p521_hello_exchange(&sel) == CH_OK);
    CHECK(sel.group == CH_GROUP_SECP521R1);
    CHECK(wire[KEX_SH_GROUP_AT] == 0x00 && wire[KEX_SH_GROUP_AT + 1] == 0x19);
    CHECK(((size_t)wire[KEX_SH_GROUP_AT + 2] << 8 | wire[KEX_SH_GROUP_AT + 3]) == P521_POINT_LEN);
    CHECK(widemul_p521_ecdh_point_valid(TEST_WIDEMUL, wire + KEX_SH_SHARE_AT));
    CHECK(!all_zero(hs.p521_priv, sizeof hs.p521_priv));

    uint8_t ikm[P521_SECRET_LEN];
    CHECK(widemul_p521_ecdh(TEST_WIDEMUL, p521_client_priv, wire + KEX_SH_SHARE_AT, ikm) == 1);
    CHECK(srv_derive_handshake_secrets(&hs, &flight_hello, &sel) == CH_OK);
    CHECK(all_zero(hs.p521_priv, sizeof hs.p521_priv));
    CHECK(all_zero(hs.priv, sizeof hs.priv) && all_zero(hs.pub, sizeof hs.pub));

    static const uint8_t no_psk[SHA256_LEN] = {0};
    uint8_t early[SHA256_LEN];
    uint8_t binder_key[SHA256_LEN];
    uint8_t hash[SHA256_LEN];
    uint8_t secret[SHA256_LEN];
    uint8_t c_hs[SHA256_LEN];
    uint8_t s_hs[SHA256_LEN];
    ks_early(SHA256_LEN, no_psk, sizeof no_psk, 0, early, binder_key);
    (void)hsr_transcript_hash(&hs, SHA256_LEN, hash);
    ks_handshake(SHA256_LEN, early, ikm, sizeof ikm, hash, secret, c_hs, s_hs);
    CHECK(memcmp(c_hs, hs.c_hs, sizeof c_hs) == 0 && memcmp(s_hs, hs.s_hs, sizeof s_hs) == 0);
}

// The client points RFC 9846 §4.3.8.2 has the server refuse
// (rfc9846.txt:2277-2286): Y with its last bit flipped, which leaves the
// curve, the pair (0, 0), the form byte 0x05, and X at p. Each is
// illegal_parameter before the ServerHello goes out and before the server
// draws its P-521 scalar.
static void test_flight_p521_refusals(void) {
    for (int shape = 0; shape < 4; shape++) {
        selection sel;
        make_p521_client();
        if (shape == 0) {
            p521_client_point[P521_POINT_LEN - 1] ^= 1;
        } else if (shape == 1) {
            memset(p521_client_point + 1, 0, P521_POINT_LEN - 1);
        } else if (shape == 2) {
            p521_client_point[0] = 0x05;
        } else {
            memset(p521_client_point + 1, 0xff, P521_FE_LEN);
            p521_client_point[1] = 0x01;
        }
        CHECK(p521_hello_exchange(&sel) == CH_EPROTO);
        CHECK(hs.alert == ALERT_ILLEGAL_PARAMETER && wire_len == 0);
        CHECK(all_zero(hs.p521_priv, sizeof hs.p521_priv));
    }
}

// The retry that asks for secp521r1: a client that lists it alone and
// shares nothing gets a HelloRetryRequest naming 0x0019, whose cookie the
// second hello echoes, and that hello's secp521r1 share runs the exchange.
static void test_flight_p521_retry(void) {
    selection sel;
    make_p521_client();
    flight_reset();
    srv_begin(&hs);
    offer_p521(SRV_GROUP_SECP521R1, 0);
    feed_handshake(HS_CLIENT_HELLO, FLIGHT_HELLO_BODY);
    CHECK(srv_read_client_hello(&hs, &flight_hello) == CH_OK);
    CHECK(srv_select(&hs, &flight_hello, &sel) == CH_OK && sel.need_retry == 1);
    CHECK(srv_send_hello_retry_request(&hs, &flight_hello, &sel) == CH_OK);
    CHECK(wire[KEX_SH_GROUP_AT] == 0x00 && wire[KEX_SH_GROUP_AT + 1] == 0x19);

    memcpy(cookie_echo, hs.cookie, hs.cookie_len);
    flight_hello.cookie = cookie_echo;
    flight_hello.cookie_len = hs.cookie_len;
    flight_hello.shares = SRV_GROUP_SECP521R1;
    flight_hello.p521_share = p521_client_point;
    selection second;
    memset(&second, 0, sizeof second);
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_OK);
    CHECK(second.group == CH_GROUP_SECP521R1 && second.need_retry == 0);
    wire_len = 0;
    CHECK(srv_send_server_hello(&hs, &flight_hello, &second) == CH_OK);
    CHECK(srv_derive_handshake_secrets(&hs, &flight_hello, &second) == CH_OK);
    CHECK(all_zero(hs.p521_priv, sizeof hs.p521_priv));
}

static void run_flight_p521_tests(void) {
    test_flight_select_p521();
    test_flight_p521_secret();
    test_flight_p521_refusals();
    test_flight_p521_retry();
}
#endif

#endif
