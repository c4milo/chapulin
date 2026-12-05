// What a program reads of an EVP_PKEY: its type, whether two keys share
// their parameters, and an RSA key's flags. Contracts in openssl/evp.h
// and openssl/rsa.h.
//
// An EVP_PKEY holds its kind (evp_pkey.h), and each answer here follows
// from the kind alone. evp_pkey_info.c gives a key's names, and
// evp_pkey_numbers.c its length, its strength and an RSA key's numbers.
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "error_queue.h"
#include "evp_pkey.h"

// An RSA is a view of an RSA key that holds no number. The layer has
// RSA_flags alone for it, and its RSA method carries no flag.
struct rsa_st {
    int flags;
};

int EVP_PKEY_get_id(const EVP_PKEY *pkey) {
    if (pkey == NULL) {
        return EVP_PKEY_NONE;
    }
    switch (pkey->kind) {
    case EVP_PKEY_KIND_RSA:
        return EVP_PKEY_RSA;
    case EVP_PKEY_KIND_ECDSA_P256:
    case EVP_PKEY_KIND_ECDSA_P384:
    case EVP_PKEY_KIND_ECDSA_P521:
        return EVP_PKEY_EC;
    case EVP_PKEY_KIND_ED25519:
        return EVP_PKEY_ED25519;
    case EVP_PKEY_KIND_MLDSA87:
        // OpenSSL 3.6.5 and 4.0.3 give an ML-DSA-87 key this value: only
        // a provider holds the key, and it has no type of its own.
        return EVP_PKEY_KEYMGMT;
    default:
        return EVP_PKEY_NONE;
    }
}

static int is_ecdsa(evp_pkey_kind kind) {
    return kind == EVP_PKEY_KIND_ECDSA_P256 || kind == EVP_PKEY_KIND_ECDSA_P384 ||
           kind == EVP_PKEY_KIND_ECDSA_P521;
}

int EVP_PKEY_copy_parameters(EVP_PKEY *to, const EVP_PKEY *from) {
    if (to == NULL || from == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    // Each kind fixes its parameters, so a key holds them all and the
    // copy writes nothing: it answers whether the two keys share them.
    if (to->kind == from->kind) {
        return 1;
    }
    // OpenSSL queues both reasons for keys of two types, and the second
    // alone for two curves.
    if (!is_ecdsa(to->kind) || !is_ecdsa(from->kind)) {
        ERRQ_PUT(ERR_LIB_EVP, EVP_R_DIFFERENT_KEY_TYPES, NULL);
    }
    ERRQ_PUT(ERR_LIB_EVP, EVP_R_DIFFERENT_PARAMETERS, NULL);
    return 0;
}

RSA *EVP_PKEY_get1_RSA(EVP_PKEY *pkey) {
    if (pkey == NULL || pkey->kind != EVP_PKEY_KIND_RSA) {
        ERRQ_PUT(ERR_LIB_EVP, EVP_R_EXPECTING_AN_RSA_KEY, NULL);
        return NULL;
    }
    RSA *rsa = OPENSSL_zalloc(sizeof *rsa);
    if (rsa == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE, NULL);
    }
    return rsa;
}

int RSA_flags(const RSA *r) {
    return r != NULL ? r->flags : 0;
}

void RSA_free(RSA *r) {
    OPENSSL_free(r);
}
