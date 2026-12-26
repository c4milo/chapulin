// Proves: hspost_part (handshake_post.c), which reads the header of a
// post-handshake message in parts for ch_read_in_place, is memory safe and
// free of UB over any 4 header bytes, any hold_cap, any cfg.buf_len and a
// session of either role. And that the call keeps what handshake_post.h
// states:
// - a header that names more than 2^14 bytes, or more than cfg.buf_len
//   with its own, is refused with CH_EPROTO and the caller's alert;
// - any other header writes the message's length with its header to
//   *total;
// - a message of at most hold_cap bytes is held: CH_OK, and *skip is 0;
// - a longer one is read past, CH_OK with *skip 1, only when it is a
//   NewSessionTicket and the session is a client's;
// - a longer KeyUpdate is refused with decode_error, and every other
//   longer message with the caller's alert.
//
// What is real and what is a stub. handshake_post.c is real, and the call
// reaches no other function. -DCH_ROLE_SERVER -DCH_ROLE_BOTH builds the
// formula again with the session's server mark at any value, so the
// server's refusal of a ticket runs too.
//
// Bounds. The call has no loop and reads the 4 header bytes alone.
#include "harness.h"

#include "handshake_message.h"
#include "handshake_post.h"
#include "session.h"

static ch_tls_priv t;

int main(void) {
    uint8_t header[HSPOST_HEADER_LEN];
    for (size_t i = 0; i < sizeof header; i++) {
        header[i] = nondet_u8();
    }
    t.cfg.buf_len = nondet_size_t();
    int server = 0;
#ifdef CH_ROLE_SERVER
    t.server = nondet_u8();
    server = t.server != 0;
#endif
    size_t hold_cap = nondet_size_t();
    size_t total = nondet_size_t();
    int skip = (int)nondet_u8();
    size_t total_before = total;
    int skip_before = skip;
    uint8_t alert = ALERT_UNEXPECTED_MESSAGE; // what ch_read_in_place sets before the call

    int rc = hspost_part(&t, header, hold_cap, &total, &skip, &alert);

    size_t len = ((size_t)header[1] << 16) | ((size_t)header[2] << 8) | header[3];
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "the call holds, reads past or refuses");
    if (len > 0x4000 || HSPOST_HEADER_LEN + len > t.cfg.buf_len) {
        __CPROVER_assert(rc == CH_EPROTO && alert == ALERT_UNEXPECTED_MESSAGE &&
                             total == total_before && skip == skip_before,
                         "a message that could never fit is refused, and nothing is written");
        return 0;
    }
    __CPROVER_assert(total == HSPOST_HEADER_LEN + len, "total is the message with its header");
    if (total <= hold_cap) {
        __CPROVER_assert(rc == CH_OK && skip == 0 && alert == ALERT_UNEXPECTED_MESSAGE,
                         "a message the session can hold is held");
        return 0;
    }
    int ticket = header[0] == HS_NEW_SESSION_TICKET;
    if (ticket && !server) {
        __CPROVER_assert(rc == CH_OK && skip == 1 && alert == ALERT_UNEXPECTED_MESSAGE,
                         "a client reads past a ticket it cannot hold");
        return 0;
    }
    __CPROVER_assert(rc == CH_EPROTO && skip == 0, "every other long message is refused");
    __CPROVER_assert(
        alert == (header[0] == HS_KEY_UPDATE ? ALERT_DECODE_ERROR : ALERT_UNEXPECTED_MESSAGE),
        "a long KeyUpdate requires decode_error, and the rest the caller's alert");
    return 0;
}
