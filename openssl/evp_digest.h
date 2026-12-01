// What a digest object holds (evp_digest.c), for the files of the layer
// that take an EVP_MD: hmac.c reads the hash that chapulin's call names.
#ifndef CHAPULIN_OPENSSL_EVP_DIGEST_H
#define CHAPULIN_OPENSSL_EVP_DIGEST_H

#include <openssl/evp.h>

struct evp_md_st {
    // chapulin's number for the hash, a CH_HASH_ALGORITHM_ value (hash.h),
    // or 0 for a digest that chapulin lacks.
    int algorithm;
    // The digest's length in bytes.
    int size;
};

#endif
