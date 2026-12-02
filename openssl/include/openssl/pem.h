// The PEM reads of DH parameters (RFC 7468): a block whose label is
// "DH PARAMETERS", in a BIO or in a file a program opened.
//
// The layer reads no other block through these calls. A certificate, a
// chain and a key go through the calls that load them into a context
// (openssl/ssl_ctx.h), which chapulin's PEM readers serve.
#ifndef OPENSSL_PEM_H
#define OPENSSL_PEM_H

#include <stdio.h>

#include <openssl/bio.h>
#include <openssl/dh.h>
#include <openssl/e_os2.h>
#include <openssl/macros.h>
#include <openssl/pemerr.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PEM_STRING_DHPARAMS "DH PARAMETERS"

#ifndef OPENSSL_NO_DEPRECATED_3_0
// Reads the bytes of out up to the end of the first block of the label
// PEM_STRING_DHPARAMS, and returns a new DH object, which keeps nothing
// of the block. The block's text must be base64 with no header line, and
// its bytes one DER SEQUENCE. Text before the block, other blocks among
// it, is read and dropped. Where x is not NULL, the call frees *x and
// writes the new object there. cb and u are unread: a block of DH
// parameters is never under a password. Returns NULL with an error
// queued for a read that finds no such block, for a block the call
// refuses, and when an allocation fails.
OSSL_DEPRECATEDIN_3_0 DH *PEM_read_bio_DHparams(BIO *out, DH **x, pem_password_cb *cb, void *u);

// The same read from a file the program opened. It reads with getc.
OSSL_DEPRECATEDIN_3_0 DH *PEM_read_DHparams(FILE *out, DH **x, pem_password_cb *cb, void *u);
#endif

#ifdef __cplusplus
}
#endif
#endif
