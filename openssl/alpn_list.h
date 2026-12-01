// An ALPN protocol list as OpenSSL's API takes it and as chapulin takes
// it (RFC 7301 §3.1): the wire form, each name behind one byte of its
// length, checked against chapulin's rules for ch_cfg.alpn_protocols.
#ifndef CHAPULIN_OPENSSL_ALPN_LIST_H
#define CHAPULIN_OPENSSL_ALPN_LIST_H

#include <stddef.h>
#include <stdint.h>

#include "chapulin_object.h"

// The wire form of the longest list chapulin takes: CH_ALPN_MAX names of
// CH_ALPN_NAME_MAX bytes, each behind its length byte.
#define ALPN_WIRE_LEN_MAX ((size_t)CH_ALPN_MAX * (CH_ALPN_NAME_MAX + 1))

typedef struct {
    uint8_t wire[ALPN_WIRE_LEN_MAX];
    size_t wire_len; // 0: the list offers no protocol
} alpn_list;

// Copies protos into list. Returns 1. Returns 0, with list unchanged,
// for a list chapulin refuses: more than CH_ALPN_MAX names, a name of 0
// bytes or more than CH_ALPN_NAME_MAX, a name twice, or a length byte
// that runs past protos_len. A protos_len of 0 empties the list.
int alpn_list_set(alpn_list *list, const unsigned char *protos, size_t protos_len);

// Points each entry of names, which holds CH_ALPN_MAX entries, at one
// name of list, in the list's order. Returns the count, 0 to CH_ALPN_MAX.
// The entries point into list, so list stays where it is while a session
// uses them.
size_t alpn_list_names(const alpn_list *list, ch_alpn_protocol *names);

#endif
