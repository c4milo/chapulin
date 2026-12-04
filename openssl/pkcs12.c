// The PKCS #12 calls, which read no file. Contracts in openssl/pkcs12.h.
#include <openssl/err.h>
#include <openssl/pkcs12.h>

#include "error_queue.h"

PKCS12 *d2i_PKCS12_bio(BIO *bp, PKCS12 **p12) {
    (void)bp;
    (void)p12;
    ERRQ_PUT(ERR_LIB_PKCS12, ERR_R_UNSUPPORTED,
             "the layer reads no PKCS #12 file: load its key and certificates from PEM");
    return NULL;
}

int PKCS12_parse(PKCS12 *p12, const char *pass, EVP_PKEY **pkey, X509 **cert,
                 STACK_OF(X509) * *ca) {
    (void)p12;
    (void)pass;
    (void)ca;
    if (pkey != NULL) {
        *pkey = NULL;
    }
    if (cert != NULL) {
        *cert = NULL;
    }
    ERRQ_PUT(ERR_LIB_PKCS12, PKCS12_R_INVALID_NULL_PKCS12_POINTER, NULL);
    return 0;
}

void PKCS12_free(PKCS12 *a) {
    (void)a;
}
