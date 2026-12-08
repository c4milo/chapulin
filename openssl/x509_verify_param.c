// The flags of a verification, which a program gives a store through an
// X509_VERIFY_PARAM. Contracts in openssl/x509_vfy.h.
//
// OpenSSL's parameters hold a purpose, a depth, names, a time, policies
// and flags, and a store copies each that a program set. The layer's
// hold the flags alone, because a program reaches no other part of them
// through the calls the layer has.
#include "ssl_calls.h"

#include <openssl/x509_vfy.h>

#include "error_queue.h"

struct X509_VERIFY_PARAM_st {
    unsigned long flags;
    // 1 once X509_VERIFY_PARAM_set_flags refused a flag. A store that
    // takes the parameters then refuses each connection.
    int refused;
};

X509_VERIFY_PARAM *X509_VERIFY_PARAM_new(void) {
    X509_VERIFY_PARAM *param = OPENSSL_zalloc(sizeof *param);
    if (param == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
    }
    return param;
}

void X509_VERIFY_PARAM_free(X509_VERIFY_PARAM *param) {
    OPENSSL_free(param);
}

int X509_VERIFY_PARAM_set_flags(X509_VERIFY_PARAM *param, unsigned long flags) {
    if ((flags & ~(unsigned long)STORE_FLAGS_TAKEN) == 0) {
        param->flags |= flags;
        return 1;
    }
    // OpenSSL sets each flag and returns 1, and a program may not read
    // the result, so the parameters remember the refusal for the store.
    param->refused = 1;
    ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
             "chapulin takes no verification flag but the two of a revocation list check, "
             "X509_V_FLAG_PARTIAL_CHAIN and X509_V_FLAG_TRUSTED_FIRST");
    return 0;
}

int X509_STORE_set1_param(X509_STORE *xs, const X509_VERIFY_PARAM *pm) {
    if (pm == NULL) {
        return 1; // OpenSSL copies nothing from no parameters
    }
    if (pm->refused) {
        xs->refused = 1;
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "the parameters hold a flag that X509_VERIFY_PARAM_set_flags refused");
        return 0;
    }
    return X509_STORE_set_flags(xs, pm->flags);
}
