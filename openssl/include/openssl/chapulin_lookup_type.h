// The kinds of an object of a store, as OpenSSL numbers them
// (openssl/x509_vfy.h includes this header and states which kinds a
// store's objects take). OpenSSL has no such header: the enum stands in a
// file of its own so that test/openssl_api_agreement.c can read it beside
// OpenSSL's.
#ifndef OPENSSL_CHAPULIN_LOOKUP_TYPE_H
#define OPENSSL_CHAPULIN_LOOKUP_TYPE_H

typedef enum { X509_LU_NONE = 0, X509_LU_X509, X509_LU_CRL } X509_LOOKUP_TYPE;

#endif
