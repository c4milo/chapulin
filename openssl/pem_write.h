// One PEM block (RFC 7468) of bytes that the layer holds: on one line,
// so that chapulin's PEM readers read them as they read a program's
// file, and on lines of 64 characters, as OpenSSL writes a block for a
// program. The layer's store calls and PEM_write_bio_X509 include this
// header, and a program sees none of it.
#ifndef CHAPULIN_OPENSSL_PEM_WRITE_H
#define CHAPULIN_OPENSSL_PEM_WRITE_H

#include <stddef.h>
#include <stdint.h>

// Writes the der_len bytes at der as one block of label: its begin line,
// its base64 on one line, and its end line, each with a line break.
// chapulin's grammar takes a line of any length (pem.h). Returns the text,
// which the caller frees with OPENSSL_free, and writes its length to
// *pem_len. Returns NULL with ERR_R_MALLOC_FAILURE queued where the
// allocation fails.
uint8_t *pem_write_block(const char *label, const uint8_t *der, size_t der_len, size_t *pem_len);

// The same block with its base64 on lines of 64 characters, the last one
// shorter where the bytes end, each with a line break (RFC 7468 section
// 2). It is the text OpenSSL's PEM_write_bio writes. Returns as
// pem_write_block does.
uint8_t *pem_write_lines(const char *label, const uint8_t *der, size_t der_len, size_t *pem_len);

#endif
