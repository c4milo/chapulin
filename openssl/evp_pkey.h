// What an EVP_PKEY holds: a private key that chapulin signs with, as the
// PEM text of one block that chapulin read whole. The layer's key reads
// make one, and SSL_CTX_use_PrivateKey hands its text to chapulin again
// with the certificate (own_identity.h). A program sees none of it.
#ifndef CHAPULIN_OPENSSL_EVP_PKEY_H
#define CHAPULIN_OPENSSL_EVP_PKEY_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

// The three kinds of key, by the chapulin call that read it
// (pem_files.h).
typedef enum {
    EVP_PKEY_KIND_NONE,
    EVP_PKEY_KIND_ECDSA_P256,
    EVP_PKEY_KIND_RSA,
    EVP_PKEY_KIND_MLDSA87,
} evp_pkey_kind;

struct evp_pkey_st {
    evp_pkey_kind kind;
    size_t pem_len;
    // From OPENSSL_malloc. It spells the key, so EVP_PKEY_free wipes it.
    uint8_t *pem;
};

// A key from the der_len bytes at der, written as one block of label,
// which chapulin reads alone as one of the three kinds (pem_files.h, a
// NULL leaf). Returns NULL with nothing queued for bytes that chapulin
// reads as none of them, and NULL with ERR_R_MALLOC_FAILURE queued where
// an allocation fails. The caller wipes der.
EVP_PKEY *evp_pkey_from_der(const char *label, const uint8_t *der, size_t der_len);

#endif
