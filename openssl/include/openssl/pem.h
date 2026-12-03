// The PEM reads (RFC 7468): DH parameters and certificates, in a BIO or
// in a file a program opened.
//
// Each read takes text up to the end of the first block whose label it
// reads, by the line rules of OpenSSL 3's PEM_read_bio_ex. It reads each
// block before that one whole, decodes its base64 and drops it, and fails
// where one does not decode, as OpenSSL does. It stops after the block's
// end line, so the next read of the same BIO finds the next block. The
// block's text must be base64 with no header line: the layer reads no
// block under a password, and cb and u are unread. A read takes 16 MiB of
// text at most. Where x is not NULL, the call frees *x and writes the
// new object there. Each returns NULL with an error queued: reason
// PEM_R_NO_START_LINE for a text that ends before such a block, and
// another reason for a block the read refuses and an allocation that
// fails. A key goes through the calls that load it into a context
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
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PEM_STRING_X509_OLD "X509 CERTIFICATE"
#define PEM_STRING_X509 "CERTIFICATE"
#define PEM_STRING_X509_TRUSTED "TRUSTED CERTIFICATE"
#define PEM_STRING_DHPARAMS "DH PARAMETERS"

// A certificate: a block of the label PEM_STRING_X509 or
// PEM_STRING_X509_OLD, whose bytes are one certificate that chapulin's
// readers take (openssl/x509.h). The AUX read takes a block of the label
// PEM_STRING_X509_TRUSTED too, and refuses it: the layer keeps no trust
// settings.
X509 *PEM_read_bio_X509(BIO *out, X509 **x, pem_password_cb *cb, void *u);
X509 *PEM_read_bio_X509_AUX(BIO *out, X509 **x, pem_password_cb *cb, void *u);

#ifndef OPENSSL_NO_DEPRECATED_3_0
// DH parameters: a block of the label PEM_STRING_DHPARAMS, whose bytes
// are one DER SEQUENCE. The read returns a new DH object, which keeps
// nothing of the block. OpenSSL also takes an X9.42 block, which the
// layer reads as a block of another label.
OSSL_DEPRECATEDIN_3_0 DH *PEM_read_bio_DHparams(BIO *out, DH **x, pem_password_cb *cb, void *u);

// The same read from a file the program opened. It reads with getc.
OSSL_DEPRECATEDIN_3_0 DH *PEM_read_DHparams(FILE *out, DH **x, pem_password_cb *cb, void *u);
#endif

#ifdef __cplusplus
}
#endif
#endif
