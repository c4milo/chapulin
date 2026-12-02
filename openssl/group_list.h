// The groups of the key exchange, as OpenSSL's API names them: the list
// SSL_CTX_set1_groups_list takes. chapulin's server selects among them in
// its own order (srv_cfg.h, groups; docs/decisions.md 257).
#ifndef CHAPULIN_OPENSSL_GROUP_LIST_H
#define CHAPULIN_OPENSSL_GROUP_LIST_H

#include <stddef.h>
#include <stdint.h>

// How many groups chapulin's host server holds.
#define GROUP_LIST_MAX 5

typedef struct {
    uint16_t groups[GROUP_LIST_MAX];
    size_t count; // 0: every group chapulin's server holds
} group_list;

// Reads names with ':' between them into list, each group once. The
// names are OpenSSL's, compared without their case: X25519MLKEM768,
// MLKEM1024, X25519, secp256r1 as P-256 and prime256v1 too, and
// secp521r1 as P-521 too. A name
// with '?' before it that the layer does not know is dropped, as OpenSSL
// drops one. Returns 1. Returns 0, with list unchanged, for a NULL or
// empty text, an empty name, a name the layer does not know without '?',
// a list of no group the layer knows, and the syntax of OpenSSL 3.5 that
// the layer does not read: '*', '-' and '/'.
int group_list_parse(group_list *list, const char *str);

#endif
