// The settings an SSL_CTX and an SSL both take, each judged in one
// place: the version bounds, the ALPN list, the cipher suites and a host
// name.
#ifndef CHAPULIN_OPENSSL_SSL_SETTINGS_H
#define CHAPULIN_OPENSSL_SSL_SETTINGS_H

#include <stddef.h>
#include <stdint.h>

#include "alpn_list.h"
#include "cipher_suites.h"
#include "group_list.h"

// Stores a floor or a ceiling of the protocol version in *bound and
// returns 1. Returns 0 with an error queued, and *bound unchanged, for a
// bound that leaves TLS 1.3 out or a value that is no TLS version
// (openssl/ssl_ctx.h).
long settings_set_min_version(int *bound, long version);
long settings_set_max_version(int *bound, long version);

// 1 when the options and the two bounds leave TLS 1.3 in.
int settings_tls13_allowed(uint64_t options, int min_version, int max_version);

// SSL_CTX_set_alpn_protos' result: 0 when list took protos, and 1 with
// an error queued when it did not.
int settings_set_alpn(alpn_list *list, const unsigned char *protos, unsigned int protos_len);

// 1 when list took the names in str, and 0 with an error queued.
int settings_set_suites(suite_list *list, const char *str);

// 1 when list took the group names in str, and 0 with an error queued
// (group_list.h).
long settings_set_groups(group_list *list, const char *str);

// SSL_CTRL_SET_SIGALGS_LIST's result for every list: 0 with
// ERR_R_UNSUPPORTED queued (openssl/ssl_ctx.h).
long settings_refuse_sigalgs(void);

// Copies name, of 1 to len_max bytes, with its terminator into out,
// which holds len_max + 1 bytes. Returns 1. A NULL name empties out and
// returns 1. Returns 0 with an error queued, and out unchanged, for an
// empty or a longer name. chapulin judges the name's shape when the
// handshake starts.
int settings_set_name(char *out, size_t len_max, const char *name);

#endif
