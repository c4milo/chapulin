// What an EVP_PKEY holds: its kind, and one of three things beside it.
//  - A private key that chapulin signs with holds the PEM text of one
//    block that chapulin read whole. The layer's key reads make such a
//    key, and SSL_CTX_use_PrivateKey hands its text to chapulin again
//    with the certificate (own_identity.h).
//  - The public key of a certificate is a part of its X509
//    (x509_object.h) and names that X509, whose bytes hold the key.
//  - The key of an identity that SSL_get_privatekey gives holds its kind
//    alone.
// A program sees none of it, and reads the kind through EVP_PKEY_get_id
// (evp_pkey_type.c).
#ifndef CHAPULIN_OPENSSL_EVP_PKEY_H
#define CHAPULIN_OPENSSL_EVP_PKEY_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

// The kinds of key. The first three are the kinds of private key, by the
// chapulin call that read it (pem_files.h). The other three are kinds of
// public key alone, which chapulin's key check takes in a certificate
// (x509_fields.h, ch_x509_public_key_check).
typedef enum {
    EVP_PKEY_KIND_NONE,
    EVP_PKEY_KIND_ECDSA_P256,
    EVP_PKEY_KIND_RSA,
    EVP_PKEY_KIND_MLDSA87,
    EVP_PKEY_KIND_ECDSA_P384,
    EVP_PKEY_KIND_ECDSA_P521,
    EVP_PKEY_KIND_ED25519,
} evp_pkey_kind;

struct evp_pkey_st {
    evp_pkey_kind kind;
    size_t pem_len;
    // From OPENSSL_malloc. It spells the key, so EVP_PKEY_free wipes it.
    // NULL for a key that is no private key.
    uint8_t *pem;
    // The certificate that a certificate's key is a part of, and NULL
    // for any other key. EVP_PKEY_free gives one reference to it back.
    X509 *certificate;
};

// A key from the der_len bytes at der, written as one block of label,
// which chapulin reads alone as one of the three kinds (pem_files.h, a
// NULL leaf). Returns NULL with nothing queued for bytes that chapulin
// reads as none of them, and NULL with ERR_R_MALLOC_FAILURE queued where
// an allocation fails. The caller wipes der.
EVP_PKEY *evp_pkey_from_der(const char *label, const uint8_t *der, size_t der_len);

#endif
