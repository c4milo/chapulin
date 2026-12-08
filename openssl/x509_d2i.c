// The certificates and the revocation lists a program reads from DER.
// Contracts in openssl/x509.h.
//
// chapulin's readers read the bytes as one certificate (x509_object.h,
// x509_from_der), as they read a block's bytes in pem_x509.c, and as one
// list that its server applies (x509_crl.h, x509_crl_from_der).

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include "bio_rest.h"
#include "error_queue.h"
#include "x509_crl.h"
#include "x509_object.h"

// Where x is not NULL, frees the X509 it points at and writes read there.
static X509 *give_certificate(X509 *read, X509 **x) {
    if (read != NULL && x != NULL) {
        X509_free(*x);
        *x = read;
    }
    return read;
}

X509 *d2i_X509(X509 **a, const unsigned char **in, long len) {
    if (in == NULL || *in == NULL || len <= 0) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    X509 *read = x509_from_der(*in, (size_t)len);
    if (read == NULL) {
        return NULL;
    }
    *in += len;
    return give_certificate(read, a);
}

X509 *d2i_X509_bio(BIO *bp, X509 **x509) {
    if (bp == NULL) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    bio_rest rest;
    if (!bio_rest_read(bp, &rest)) {
        return NULL;
    }
    X509 *read = rest.len != 0 ? x509_from_der(rest.bytes, rest.len) : NULL;
    if (rest.len == 0) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_UNSUPPORTED, "the BIO holds no byte");
    }
    bio_rest_free(&rest);
    return give_certificate(read, x509);
}

X509_CRL *d2i_X509_CRL_bio(BIO *bp, X509_CRL **crl) {
    if (bp == NULL) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    bio_rest rest;
    if (!bio_rest_read(bp, &rest)) {
        return NULL;
    }
    X509_CRL *read = rest.len != 0 ? x509_crl_from_der(rest.bytes, rest.len) : NULL;
    if (rest.len == 0) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_UNSUPPORTED, "the BIO holds no byte");
    }
    bio_rest_free(&rest);
    if (read != NULL && crl != NULL) {
        X509_CRL_free(*crl);
        *crl = read;
    }
    return read;
}
