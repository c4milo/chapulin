// What libssl's headers take from x509.h: the file types of the calls
// that read a certificate or a key, and the verdicts of x509_vfy.h.
//
// The layer hands a program no certificate object. chapulin gives its
// caller no certificate of the peer, and reads its own chain as DER the
// layer keeps (docs/openssl.md, "What the layer leaves out").
#ifndef OPENSSL_X509_H
#define OPENSSL_X509_H

#include <openssl/types.h>
#include <openssl/x509_vfy.h>

#define X509_FILETYPE_PEM 1
#define X509_FILETYPE_ASN1 2
#define X509_FILETYPE_DEFAULT 3

#endif
