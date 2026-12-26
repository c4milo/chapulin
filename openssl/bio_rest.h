// What a BIO holds up to its end, read whole into one buffer: the bytes of
// the d2i reads, which hold one object of DER. The layer's d2i calls
// include this header, and a program sees none of it.
#ifndef CHAPULIN_OPENSSL_BIO_REST_H
#define CHAPULIN_OPENSSL_BIO_REST_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/bio.h>

// The most bytes one read takes: PEM_TEXT_LEN_MAX, the bound of a PEM
// read (pem_text.h).
#define BIO_REST_LEN_MAX ((size_t)1 << 24)

typedef struct {
    uint8_t *bytes; // from OPENSSL_malloc, cap bytes
    size_t len;
    size_t cap;
} bio_rest;

// Reads bio until BIO_read returns 0 or less, into rest. Returns 1.
// Returns 0 with an error queued and nothing to free: ERR_R_UNSUPPORTED
// for more than BIO_REST_LEN_MAX bytes, and ERR_R_MALLOC_FAILURE where an
// allocation fails.
int bio_rest_read(BIO *bio, bio_rest *rest);

// Wipes the buffer, since a key's DER passes through it, and frees it.
void bio_rest_free(bio_rest *rest);

#endif
