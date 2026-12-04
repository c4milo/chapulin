// A PKCS #12 file (RFC 7292): a key and its certificates under a
// password, as a program loads them into a context. The layer reads none
// (docs/openssl.md, "Keys and certificates from memory"). A PKCS #12
// file protects its key with a cipher that chapulin does not have, and
// the layer parses no byte of a file itself. A program then loads the
// same key and certificates from PEM or from DER (openssl/pem.h and
// openssl/x509.h).
//
// The three calls are here so that a program that names them builds. No
// call of the layer makes a PKCS12.
#ifndef OPENSSL_PKCS12_H
#define OPENSSL_PKCS12_H

#include <openssl/bio.h>
#include <openssl/types.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PKCS12_st PKCS12;

#define PKCS12_R_INVALID_NULL_PKCS12_POINTER 105

// Returns NULL with ERR_R_UNSUPPORTED queued, and reads nothing of bp.
// p12 stays as it was.
PKCS12 *d2i_PKCS12_bio(BIO *bp, PKCS12 **p12);

// Writes NULL to *pkey and *cert where each is not NULL, as OpenSSL does
// first, and returns 0 with PKCS12_R_INVALID_NULL_PKCS12_POINTER queued:
// p12 is NULL, because no call makes a PKCS12. ca stays as it was.
int PKCS12_parse(PKCS12 *p12, const char *pass, EVP_PKEY **pkey, X509 **cert, STACK_OF(X509) * *ca);

// Takes NULL, the one PKCS12 a program holds, and does nothing.
void PKCS12_free(PKCS12 *a);

#ifdef __cplusplus
}
#endif
#endif
