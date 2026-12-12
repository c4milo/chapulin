// libFuzzer harness for srv_parse_client_hello in srv_parser.c and
// srv_parser_ext.c, the server's reader of a ClientHello body, which is the
// first attacker byte a server reads. The CBMC harnesses in proof/srv_parser_*
// prove its memory safety at bounded sizes; this harness runs the whole
// parser over any length.
//
// On a hello the parser accepts, the harness also holds what the parser
// reports: every range it returns lies inside the input, the binders start
// at truncated_len, and the ALPN name it selected is one of the offer's.
// A report that breaks one of those traps, so libFuzzer keeps the input.
#include <stdint.h>
#include <string.h>

#include "srv_parser.h"

static const uint8_t name_h2[] = {'h', '2'};
static const uint8_t name_http11[] = {'h', 't', 't', 'p', '/', '1', '.', '1'};
static const ch_alpn_protocol offer[] = {
    {name_h2,     sizeof name_h2    },
    {name_http11, sizeof name_http11}
};

// Whether the n bytes at p lie inside the size bytes at data. A NULL p
// with n 0 is a field the hello did not carry.
static int inside(const uint8_t *data, size_t size, const uint8_t *p, size_t n) {
    if (p == NULL) {
        return n == 0;
    }
    return p >= data && n <= size && (size_t)(p - data) <= size - n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    client_hello ch;
    uint8_t alert = 0;
    memset(&ch, 0, sizeof ch);
    // The offer when the first byte is odd, and none otherwise, so the
    // fuzzer reaches the ALPN selection and the path without it.
    size_t offered = (size > 0 && (data[0] & 1) != 0) ? 2 : 0;
    if (srv_parse_client_hello(0, data, size, &ch, offer, offered, &alert) != CH_OK) {
        return 0;
    }
    if (!inside(data, size, ch.cookie, ch.cookie_len) ||
        !inside(data, size, ch.server_name, ch.server_name_len) ||
        !inside(data, size, ch.alpn_list, ch.alpn_list_len) ||
        !inside(data, size, ch.psk_identities, ch.psk_identities_len) ||
        !inside(data, size, ch.psk_binders, ch.psk_binders_len)) {
        __builtin_trap();
    }
    // The binders list and its two-byte length end the body, and the
    // binder covers everything before them (RFC 9846 §4.3.11.2).
    if (ch.psk_binders != NULL && (ch.truncated_len + 2 + ch.psk_binders_len != size ||
                                   ch.psk_binders != data + ch.truncated_len + 2)) {
        __builtin_trap();
    }
    if (ch.alpn_selected >= offered && ch.alpn_selected != CH_ALPN_NONE) {
        __builtin_trap();
    }
    return 0;
}
