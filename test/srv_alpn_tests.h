// srv_alpn.c: the caller's choice from the client's ALPN list, one call
// at a time over the fixtures of test/srv_flight_tests.h, which
// test/srv_flight_test.c includes first. A case writes the list the
// parser would report into flight_hello, and scripts what the caller's
// choose_alpn answers.
#ifndef CH_SRV_ALPN_TESTS_H
#define CH_SRV_ALPN_TESTS_H

#include "srv_alpn.h"
#include "srv_flight_tests.h"

// The client's list of these cases, as the parser reports it: "http/1.1"
// and then "h2", each behind its length byte.
static const uint8_t alpn_client_list[12] = {8,   'h', 't', 't', 'p', '/',
                                             '1', '.', '1', 2,   'h', '2'};

// What choose_alpn answers, and what it was given.
static struct {
    int calls;
    int answer;
    const ch_alpn_protocol *choice;
    const uint8_t *offered;
    size_t offered_len;
    void *io;
} alpn_script;

static int alpn_scripted(void *io, const uint8_t *offered, size_t offered_len,
                         const ch_alpn_protocol **choice) {
    alpn_script.calls++;
    alpn_script.io = io;
    alpn_script.offered = offered;
    alpn_script.offered_len = offered_len;
    if (alpn_script.choice != NULL) {
        *choice = alpn_script.choice;
    }
    return alpn_script.answer;
}

// A session whose caller chooses, and a hello that carries the list.
static void alpn_ask_case(const ch_alpn_protocol *choice, int answer) {
    flight_reset();
    memset(&alpn_script, 0, sizeof alpn_script);
    alpn_script.choice = choice;
    alpn_script.answer = answer;
    sess.cfg.srv.choose_alpn = alpn_scripted;
    sess.cfg.io = &alpn_script;
    flight_hello.seen = SRV_EXT_ALPN;
    flight_hello.alpn_selected = CH_ALPN_NONE;
    flight_hello.alpn_list = alpn_client_list;
    flight_hello.alpn_list_len = sizeof alpn_client_list;
}

// 1 when the session holds no list and the hello no selection.
static int alpn_nothing_chosen(void) {
    return sess.cfg.alpn_protocols == NULL && sess.cfg.alpn_count == 0 &&
           flight_hello.alpn_selected == CH_ALPN_NONE;
}

static void test_alpn_choice(void) {
    selection sel;
    // The caller chooses the client's second name. The session's list
    // becomes that one protocol, and the hello selects its index, 0.
    alpn_ask_case(&flight_alpn[0], 0);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(alpn_script.calls == 1 && alpn_script.io == &alpn_script);
    CHECK(alpn_script.offered == alpn_client_list);
    CHECK(alpn_script.offered_len == sizeof alpn_client_list);
    CHECK(sess.cfg.alpn_protocols == &flight_alpn[0] && sess.cfg.alpn_count == 1);
    CHECK(flight_hello.alpn_selected == 0);
    // The session asks once: the second ClientHello of a retry asks nothing.
    CHECK(sess.cfg.srv.choose_alpn == NULL);
    alpn_script.answer = 1;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(alpn_script.calls == 1 && sess.cfg.alpn_count == 1);

    // The client's first name.
    alpn_ask_case(&flight_alpn[1], 0);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(sess.cfg.alpn_protocols == &flight_alpn[1] && flight_hello.alpn_selected == 0);

    // No protocol: the session holds no list, and the selection that
    // follows finds no mismatch, because the server offers nothing.
    alpn_ask_case(NULL, 0);
    offer_x25519();
    flight_hello.seen |= SRV_EXT_ALPN;
    flight_hello.alpn_list = alpn_client_list;
    flight_hello.alpn_list_len = sizeof alpn_client_list;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(alpn_script.calls == 1 && alpn_nothing_chosen());
    CHECK(sess.cfg.srv.choose_alpn == NULL);
    CHECK(srv_select(&hs, &flight_hello, &sel) == CH_OK);
}

static void test_alpn_choice_refusals(void) {
    // The caller refuses the hello: RFC 7301 §3.2's alert.
    alpn_ask_case(&flight_alpn[0], 1);
    hs.alert = 0;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EPROTO);
    CHECK(hs.alert == ALERT_NO_APPLICATION_PROTOCOL && alpn_nothing_chosen());
    alpn_ask_case(NULL, -1);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EPROTO);
    CHECK(hs.alert == ALERT_NO_APPLICATION_PROTOCOL && alpn_nothing_chosen());

    // A name the client did not list is the caller's failure.
    static const uint8_t h3[2] = {'h', '3'};
    static const ch_alpn_protocol not_listed = {h3, sizeof h3};
    alpn_ask_case(&not_listed, 0);
    hs.alert = 0;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EIO);
    CHECK(hs.alert == ALERT_INTERNAL_ERROR && alpn_nothing_chosen());

    // The first bytes of a listed name, and a listed name with one byte
    // more, are not that name.
    static const ch_alpn_protocol shorter = {alpn_http11, sizeof alpn_http11 - 1};
    alpn_ask_case(&shorter, 0);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EIO && alpn_nothing_chosen());
    static const uint8_t h2_and_one[3] = {'h', '2', 0};
    static const ch_alpn_protocol longer = {h2_and_one, sizeof h2_and_one};
    alpn_ask_case(&longer, 0);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EIO && alpn_nothing_chosen());

    // A choice with no name, and one with no byte.
    static const ch_alpn_protocol no_name = {NULL, 2};
    alpn_ask_case(&no_name, 0);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EIO && alpn_nothing_chosen());
    static const ch_alpn_protocol no_byte = {alpn_h2, 0};
    alpn_ask_case(&no_byte, 0);
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EIO && alpn_nothing_chosen());
}

// The boundary of a choice's length: a listed name of CH_ALPN_NAME_MAX
// bytes is a choice, and a listed name of one byte more is not, because a
// ticket seals at most CH_ALPN_NAME_MAX bytes of it.
static void test_alpn_choice_length(void) {
    static uint8_t list[1 + CH_ALPN_NAME_MAX + 1 + CH_ALPN_NAME_MAX + 1];
    static uint8_t name[CH_ALPN_NAME_MAX + 1];
    memset(name, 'n', sizeof name);
    list[0] = CH_ALPN_NAME_MAX;
    memset(list + 1, 'n', CH_ALPN_NAME_MAX);
    list[1 + CH_ALPN_NAME_MAX] = CH_ALPN_NAME_MAX + 1;
    memset(list + 2 + CH_ALPN_NAME_MAX, 'n', CH_ALPN_NAME_MAX + 1);
    ch_alpn_protocol choice = {name, CH_ALPN_NAME_MAX};
    alpn_ask_case(&choice, 0);
    flight_hello.alpn_list = list;
    flight_hello.alpn_list_len = sizeof list;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(sess.cfg.alpn_protocols == &choice && sess.cfg.alpn_count == 1);
    choice.name_len = CH_ALPN_NAME_MAX + 1;
    alpn_ask_case(&choice, 0);
    flight_hello.alpn_list = list;
    flight_hello.alpn_list_len = sizeof list;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_EIO);
    CHECK(hs.alert == ALERT_INTERNAL_ERROR && alpn_nothing_chosen());
}

// The hellos that ask nothing: a caller with no choose_alpn, and a hello
// with no ALPN extension.
static void test_alpn_choice_not_asked(void) {
    alpn_ask_case(&flight_alpn[0], 0);
    sess.cfg.srv.choose_alpn = NULL;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(alpn_script.calls == 0 && alpn_nothing_chosen());

    alpn_ask_case(&flight_alpn[0], 0);
    flight_hello.seen = 0;
    flight_hello.alpn_list = NULL;
    flight_hello.alpn_list_len = 0;
    CHECK(srv_alpn_ask(&hs, &flight_hello) == CH_OK);
    CHECK(alpn_script.calls == 0 && alpn_nothing_chosen());
    // The pointer stays for a hello that asked nothing.
    CHECK(sess.cfg.srv.choose_alpn == alpn_scripted);
}

// srv_read_client_hello asks after its parse, and a refusal there is the
// read's own result.
static void test_alpn_choice_at_the_read(void) {
    alpn_ask_case(&flight_alpn[0], 0);
    parse_result.seen = SRV_EXT_ALPN;
    parse_result.alpn_selected = CH_ALPN_NONE;
    parse_result.alpn_list = alpn_client_list;
    parse_result.alpn_list_len = sizeof alpn_client_list;
    srv_begin(&hs);
    feed_handshake(HS_CLIENT_HELLO, FLIGHT_HELLO_BODY);
    CHECK(srv_read_client_hello(&hs, &flight_hello) == CH_OK);
    CHECK(alpn_script.calls == 1 && flight_hello.alpn_selected == 0);
    CHECK(sess.cfg.alpn_protocols == &flight_alpn[0] && sess.cfg.alpn_count == 1);

    alpn_ask_case(&flight_alpn[0], 1);
    parse_result.seen = SRV_EXT_ALPN;
    parse_result.alpn_selected = CH_ALPN_NONE;
    parse_result.alpn_list = alpn_client_list;
    parse_result.alpn_list_len = sizeof alpn_client_list;
    srv_begin(&hs);
    feed_handshake(HS_CLIENT_HELLO, FLIGHT_HELLO_BODY);
    CHECK(srv_read_client_hello(&hs, &flight_hello) == CH_EPROTO);
    CHECK(hs.alert == ALERT_NO_APPLICATION_PROTOCOL);
}

static void test_alpn_choose(void) {
    test_alpn_choice();
    test_alpn_choice_refusals();
    test_alpn_choice_length();
    test_alpn_choice_not_asked();
    test_alpn_choice_at_the_read();
}

#endif
