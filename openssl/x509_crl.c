// A certificate revocation list. Contract in x509_crl.h and
// openssl/x509.h.
//
// OpenSSL's d2i_X509_CRL takes any list that decodes. The layer takes
// the lists that chapulin's server applies, and no other: a store holds
// them for that server alone.
#include "x509_crl.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "chapulin_object.h"
#include "error_queue.h"
#include "pem_write.h"

// Whether chapulin takes the der_len bytes at der as one list. Returns 1
// or 0, or -1 with an error queued when an allocation fails.
static int chapulin_takes(const uint8_t *der, size_t der_len) {
    // The block decodes to der_len bytes, so a buffer of that length holds
    // them.
    uint8_t *buffer = OPENSSL_malloc(der_len > 0 ? der_len : 1);
    if (buffer == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return -1;
    }
    size_t pem_len = 0;
    uint8_t *pem = pem_write_block(PEM_STRING_X509_CRL, der, der_len, &pem_len);
    if (pem == NULL) {
        OPENSSL_free(buffer);
        return -1;
    }
    ch_crl crl;
    size_t crl_count = 0;
    int taken = ch_crls_from_pem(pem, pem_len, buffer, der_len, &crl, 1, &crl_count) == CH_OK;
    OPENSSL_free(pem);
    OPENSSL_free(buffer);
    return taken;
}

X509_CRL *x509_crl_from_der(const uint8_t *der, size_t der_len) {
    int taken = chapulin_takes(der, der_len);
    if (taken <= 0) {
        if (taken == 0) {
            ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                     "chapulin takes no such list: its server applies none of it");
        }
        return NULL;
    }
    return x509_crl_copy(der, der_len);
}

X509_CRL *x509_crl_copy(const uint8_t *der, size_t der_len) {
    X509_CRL *crl = OPENSSL_malloc(sizeof *crl + der_len);
    if (crl == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    crl->der_len = der_len;
    memcpy(crl->der, der, der_len);
    return crl;
}

void X509_CRL_free(X509_CRL *a) {
    OPENSSL_free(a);
}
