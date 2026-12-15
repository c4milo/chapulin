// The cookie a second ClientHello echoes. RFC 9846 §4.2.2 has the client
// copy the cookie the HelloRetryRequest carried (rfc9846.txt:1787-1789),
// and srv_check_retry_hello holds the echo to h->cookie byte for byte. It
// also lets the client update a pre_shared_key the first hello carried, and
// add none (rfc9846.txt:1204-1206).
// Included by test/srv_flight_test.c. It uses test/srv_flight_tests.h's
// session, retry_round and cookie_key.
#ifndef CH_TEST_SRV_FLIGHT_COOKIE_TESTS_H
#define CH_TEST_SRV_FLIGHT_COOKIE_TESTS_H

#include "srv_flight_tests.h"

// A cookie the session's key minted for another connection, over the same
// frozen fields and the same selection, opens under the key and names
// what this connection's retry named. It is still not the cookie this
// connection's HelloRetryRequest carried, so the second hello that echoes
// it is refused with illegal_parameter. The session's own cookie in the
// same hello then passes, so the refusal comes from the echo alone.
static void test_flight_retry_foreign_cookie(void) {
    selection sel;
    retry_round(&sel);
    static const uint8_t other_ch1[SRV_COOKIE_HASH_MAX] = {0x5a, 0xa5};
    static uint8_t foreign[HSP_COOKIE_MAX];
    size_t n = srv_cookie_mint(0, cookie_key, sel.suite, sel.group, other_ch1, sel.hash_len,
                               flight_hello.frozen, foreign, sizeof foreign);
    CHECK(n == hs.cookie_len && memcmp(foreign, hs.cookie, n) != 0);
    flight_hello.shares = SRV_GROUP_X25519;
    flight_hello.cookie = foreign;
    flight_hello.cookie_len = n;
    selection second;
    memset(&second, 0, sizeof second);
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_EPROTO);
    CHECK(hs.alert == ALERT_ILLEGAL_PARAMETER && second.suite == 0);

    memcpy(cookie_echo, hs.cookie, hs.cookie_len);
    flight_hello.cookie = cookie_echo;
    flight_hello.cookie_len = hs.cookie_len;
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_OK);
    CHECK(second.suite == sel.suite && second.group == sel.group);
}

// An echo one byte shorter than the cookie is refused, though the buffer
// behind it still holds the cookie's last byte. srv_cookie_open refuses a
// truncated cookie too, so the comparison that reads past a short echo is
// the srv_flight proof's to catch (inv14-srv-retry-cookie-length-unchecked).
static void test_flight_retry_short_cookie(void) {
    selection sel;
    retry_round(&sel);
    memcpy(cookie_echo, hs.cookie, hs.cookie_len);
    flight_hello.shares = SRV_GROUP_X25519;
    flight_hello.cookie = cookie_echo;
    flight_hello.cookie_len = hs.cookie_len - 1;
    selection second;
    memset(&second, 0, sizeof second);
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_EPROTO);
    CHECK(hs.alert == ALERT_ILLEGAL_PARAMETER && second.suite == 0);
}

// retry_round over a first hello that carries pre_shared_key, as a client
// that resumes sends it.
static void retry_round_offering_psk(selection *sel) {
    flight_reset();
    srv_begin(&hs);
    offer_x25519();
    parse_result.shares = 0;
    parse_result.session_id_len = 32;
    parse_result.seen = SRV_EXT_PRE_SHARED_KEY;
    feed_handshake(HS_CLIENT_HELLO, FLIGHT_HELLO_BODY);
    CHECK(srv_read_client_hello(&hs, &flight_hello) == CH_OK);
    CHECK(srv_select(&hs, &flight_hello, sel) == CH_OK && sel->need_retry == 1);
    CHECK(srv_send_hello_retry_request(&hs, &flight_hello, sel) == CH_OK);
}

// A second hello that adds pre_shared_key to a first hello without one is
// illegal_parameter. One that keeps pre_shared_key from a first hello that
// carried it passes, and so does one that drops it.
static void test_flight_retry_adds_psk(void) {
    selection sel;
    retry_round(&sel);
    CHECK(sess.hrr_psk_offered == 0);
    memcpy(cookie_echo, hs.cookie, hs.cookie_len);
    flight_hello.shares = SRV_GROUP_X25519;
    flight_hello.cookie = cookie_echo;
    flight_hello.cookie_len = hs.cookie_len;
    selection second;
    memset(&second, 0, sizeof second);
    flight_hello.seen = SRV_EXT_PRE_SHARED_KEY;
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_EPROTO);
    CHECK(hs.alert == ALERT_ILLEGAL_PARAMETER && second.suite == 0);
    flight_hello.seen = 0;
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_OK);

    retry_round_offering_psk(&sel);
    CHECK(sess.hrr_psk_offered == 1);
    memcpy(cookie_echo, hs.cookie, hs.cookie_len);
    flight_hello.shares = SRV_GROUP_X25519;
    flight_hello.cookie = cookie_echo;
    flight_hello.cookie_len = hs.cookie_len;
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_OK);
    flight_hello.seen = 0;
    CHECK(srv_check_retry_hello(&hs, &flight_hello, &second) == CH_OK);
}

#endif
