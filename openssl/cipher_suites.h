// The three TLS 1.3 cipher suites, as OpenSSL's API names them: the
// SSL_CIPHER a program reads, and the list SSL_CTX_set_ciphersuites takes.
#ifndef CHAPULIN_OPENSSL_CIPHER_SUITES_H
#define CHAPULIN_OPENSSL_CIPHER_SUITES_H

#include <stddef.h>
#include <stdint.h>

#include "chapulin_object.h"

#include <openssl/types.h>

// How many suites chapulin's object holds.
#define SUITE_LIST_MAX 3

typedef struct {
    uint16_t suites[SUITE_LIST_MAX];
    size_t count; // 0: chapulin's own order for this CPU
} suite_list;

// Reads names with ':' between them into list, in their order. Returns
// 1. Returns 0, with list unchanged, for a NULL or empty text, a name
// that is not one of the three, or a name twice.
int suite_list_parse(suite_list *list, const char *str);

// The SSL_CIPHER of a CH_TLS_ code point, or NULL for any other value.
const SSL_CIPHER *suite_cipher(uint16_t code_point);

#endif
