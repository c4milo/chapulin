// What a digest object holds (evp_digest.c), for the files of the layer
// that take an EVP_MD: hmac.c reads the hash that chapulin's call names.
#ifndef CHAPULIN_OPENSSL_EVP_DIGEST_H
#define CHAPULIN_OPENSSL_EVP_DIGEST_H

#include <openssl/evp.h>

#include "chapulin_object.h"

// The layer's number for SHA-512/256. chapulin hashes it, and its HMAC
// takes no number for it (hash.h), so no CH_HASH_ALGORITHM_ value may be
// this one.
#define EVP_DIGEST_SHA512_256 4
_Static_assert(EVP_DIGEST_SHA512_256 != CH_HASH_ALGORITHM_SHA256 &&
                   EVP_DIGEST_SHA512_256 != CH_HASH_ALGORITHM_SHA384 &&
                   EVP_DIGEST_SHA512_256 != CH_HASH_ALGORITHM_SHA512,
               "SHA-512/256's number is no number of chapulin's HMAC");

struct evp_md_st {
    // chapulin's number for the hash, a CH_HASH_ALGORITHM_ value (hash.h),
    // EVP_DIGEST_SHA512_256, or 0 for a digest that chapulin lacks.
    int algorithm;
    // The digest's length in bytes.
    int size;
};

#endif
