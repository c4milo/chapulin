// Proves: srv_alpn_ask and srv_alpn_mismatch (srv_alpn.c) are memory safe
// and free of UB over any client list of up to LIST_MAX bytes, whatever
// its bytes, and over every answer a caller's choose_alpn can give: a
// refusal, no protocol, or a protocol whose name is any bytes of any
// stated length. And that srv_alpn_ask does what srv_alpn.h states:
//
//   - it asks nothing where the caller set no choose_alpn or the hello
//     carries no ALPN extension, and then writes nothing;
//   - where it asks, the session's copy of the pointer is NULL after;
//   - CH_OK with a choice leaves the session's list at that one protocol
//     and the hello's selection at 0, and the choice's name is 1 to
//     CH_ALPN_NAME_MAX bytes that stand in the client's list behind a
//     length byte of their length;
//   - every other answer leaves the session's list empty and the hello's
//     selection at CH_ALPN_NONE, with the alert srv_alpn.h names.
//
// srv_alpn.c, buf.c and ct.c are real. The parser hands srv_alpn_ask a
// list it held to RFC 7301 §3.1's syntax; this formula takes any bytes,
// so the walk's safety does not rest on the parser.
//
// Bound: a list of LIST_MAX bytes holds an entry of at most LIST_MAX - 1
// name bytes, so no choice longer than that is taken here, and the
// solver compares at most that many bytes for each entry. A list of 40
// bytes, which holds a name of CH_ALPN_NAME_MAX bytes, did not converge
// in 10 minutes under kissat. bin/srv_flight_test holds the exact pair at
// CH_ALPN_NAME_MAX: test/srv_alpn_tests.h, test_alpn_choice_length.
#include "harness.h"

#include <string.h>

#include "srv_alpn.c"

// Space for the two entries "h2" and "http/1.1", as test/srv_parser_hello.h's
// hello lists them, or for up to 12 entries of no byte.
#define LIST_MAX 12

static uint8_t list[LIST_MAX];
static size_t list_len;

// The caller's protocol: any name bytes, and any length the caller
// states. A length past the name's buffer is the caller's breach of
// srv_cfg.h, which choice_ok refuses before it reads, where it is past
// CH_ALPN_NAME_MAX.
static uint8_t name[CH_ALPN_NAME_MAX + 1];
static ch_alpn_protocol protocol;

static int asked;
static int answer;
static int with_choice;

static int choose(void *io, const uint8_t *offered, size_t offered_len,
                  const ch_alpn_protocol **choice) {
    (void)io;
    asked++;
    __CPROVER_assert(offered == list && offered_len == list_len,
                     "the caller is given the client's list");
    __CPROVER_assert(*choice == NULL, "the session seeds the choice with NULL");
    if (with_choice) {
        *choice = &protocol;
    }
    return answer;
}

// Whether the n bytes of the choice stand in the list behind a length
// byte of n: what RFC 7301 §3.2's "select from the client's list" needs.
static int listed_at_some_offset(size_t n) {
    for (size_t i = 0; i + 1 + n <= list_len; i++) {
        if (list[i] == n && memcmp(list + i + 1, name, n) == 0) {
            return 1;
        }
    }
    return 0;
}

int main(void) {
    fill_nondet(list, sizeof list);
    list_len = nondet_size_t();
    __CPROVER_assume(list_len <= sizeof list);
    fill_nondet(name, sizeof name);
    protocol.name = nondet_u8() != 0 ? name : NULL;
    protocol.name_len = nondet_size_t();
    answer = (int)nondet_u32();
    with_choice = nondet_u8() != 0;

    static ch_tls_priv t;
    static handshake_state h;
    client_hello ch;
    memset(&ch, 0, sizeof ch);
    h.t = &t;
    int has_callback = nondet_u8() != 0;
    t.cfg.srv.choose_alpn = has_callback ? choose : NULL;
    ch.seen = (uint16_t)nondet_u32();
    ch.alpn_selected = CH_ALPN_NONE;
    ch.alpn_list = list;
    ch.alpn_list_len = list_len;
    uint8_t alert_before = nondet_u8();
    h.alert = alert_before;

    __CPROVER_assert(!srv_alpn_mismatch(&t.cfg, &ch), "no list of the server's, no mismatch");
    int asks = has_callback && (ch.seen & SRV_EXT_ALPN) != 0;
    int rc = srv_alpn_ask(&h, &ch);

    __CPROVER_assert(asked == (asks ? 1 : 0), "the caller is asked once, or not at all");
    if (!asks) {
        __CPROVER_assert(rc == CH_OK && h.alert == alert_before, "a hello that asks nothing");
        __CPROVER_assert(t.cfg.srv.choose_alpn == (has_callback ? choose : NULL),
                         "the pointer stays for a hello that asked nothing");
    } else {
        __CPROVER_assert(t.cfg.srv.choose_alpn == NULL, "the session asks once");
    }
    if (rc == CH_OK && t.cfg.alpn_count != 0) {
        __CPROVER_assert(asks && answer == 0 && with_choice, "a choice was made");
        __CPROVER_assert(t.cfg.alpn_protocols == &protocol && t.cfg.alpn_count == 1,
                         "the session's list is the one choice");
        __CPROVER_assert(ch.alpn_selected == 0, "the hello selects the choice");
        __CPROVER_assert(protocol.name == name && protocol.name_len >= 1 &&
                             protocol.name_len <= CH_ALPN_NAME_MAX,
                         "a name a ticket seals");
        __CPROVER_assert(listed_at_some_offset(protocol.name_len), "the client listed it");
        return 0;
    }
    __CPROVER_assert(t.cfg.alpn_protocols == NULL && t.cfg.alpn_count == 0,
                     "no choice leaves the session's list empty");
    __CPROVER_assert(ch.alpn_selected == CH_ALPN_NONE, "no choice selects nothing");
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO || rc == CH_EIO, "the three results");
    if (rc == CH_EPROTO) {
        __CPROVER_assert(asks && answer != 0 && h.alert == ALERT_NO_APPLICATION_PROTOCOL,
                         "a refusal is no_application_protocol");
    }
    if (rc == CH_EIO) {
        __CPROVER_assert(asks && answer == 0 && with_choice && h.alert == ALERT_INTERNAL_ERROR,
                         "a choice the session cannot hold is the caller's failure");
    }
    if (rc == CH_OK && asks) {
        __CPROVER_assert(answer == 0 && !with_choice, "no protocol");
    }
    return 0;
}
