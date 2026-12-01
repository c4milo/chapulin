// Certificates through OpenSSL's X509 calls (docs/openssl.md, "The
// peer's certificate"), and what libssl's headers take from x509.h: the
// file types of the calls that read a certificate or a key, and the
// verdicts of x509_vfy.h.
//
// An X509 is a copy of a certificate that chapulin's session verified,
// in DER. The layer has no call that makes one from bytes of a
// program's, and none that changes one.
#ifndef OPENSSL_X509_H
#define OPENSSL_X509_H

#include <openssl/evp.h>
#include <openssl/types.h>
#include <openssl/x509_vfy.h>

#ifdef __cplusplus
extern "C" {
#endif

#define X509_FILETYPE_PEM 1
#define X509_FILETYPE_ASN1 2
#define X509_FILETYPE_DEFAULT 3

// An X509 counts its references. X509_up_ref adds one and returns 1.
// X509_free gives one up, frees the object with the last, and takes
// NULL.
int X509_up_ref(X509 *x);
void X509_free(X509 *a);

// The certificate in DER. Returns its length, or a negative value with
// an error queued.
//  - out NULL: the call writes nothing.
//  - *out NULL: the call allocates the bytes and points *out at them.
//    The caller frees them with OPENSSL_free.
//  - else: the call writes at *out, which holds that many bytes or more,
//    and moves *out past them.
int i2d_X509(const X509 *a, unsigned char **out);

// The digest of the certificate's DER under type, in md, which holds
// EVP_MD_get_size bytes or more, with that length in *len where len is
// not NULL. Returns 1, or 0 with an error queued: for a digest that
// EVP_DigestInit_ex refuses, and when an allocation fails.
int X509_digest(const X509 *data, const EVP_MD *type, unsigned char *md, unsigned int *len);

#ifdef __cplusplus
}
#endif
#endif
