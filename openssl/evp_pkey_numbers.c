// A key's length, its strength, and the two numbers of an RSA key:
// EVP_PKEY_get_bits, EVP_PKEY_get_security_bits and
// EVP_PKEY_get_bn_param. Contracts in openssl/evp.h.
//
// The length and the strength of a key that is no RSA key follow from
// its kind (evp_pkey.h). An RSA key's follow from its modulus, which
// chapulin's readers give for the key of a certificate (x509_object.h).
// The layer reads no byte of a key itself, and keeps no number of a
// private key.
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "bignum.h"
#include "error_queue.h"
#include "evp_pkey.h"
#include "x509_object.h"

#define ROWS(array) (sizeof(array) / sizeof(array)[0])

typedef struct {
    evp_pkey_kind kind;
    int bits;
    int security_bits;
} kind_size;

// What OpenSSL 3.6.5 and 4.0.3 give each kind of key but RSA: the bits of
// a curve's field, of an Ed25519 key's 32 bytes and of an ML-DSA-87
// key's 2,592 bytes, and each one's strength.
static const kind_size kind_sizes[] = {
    {EVP_PKEY_KIND_ECDSA_P256, 256,   128},
    {EVP_PKEY_KIND_ECDSA_P384, 384,   192},
    {EVP_PKEY_KIND_ECDSA_P521, 521,   256},
    {EVP_PKEY_KIND_ED25519,    256,   128},
    {EVP_PKEY_KIND_MLDSA87,    20736, 256},
};

// The bits of strength between two rows of rsa_bits_min.
#define STRENGTH_STEP 8

// The least length of an RSA modulus, in bits, at each strength:
// OpenSSL 3.6.5 and 4.0.3 give a modulus of rsa_bits_min[i] bits or
// more, and of fewer than rsa_bits_min[i + 1], a strength of
// i * STRENGTH_STEP bits. A probe of each length from 0 to 700,000 bits
// wrote the rows (docs/decisions.md 285). They end at 272 bits, the
// strength of a modulus of 16,384 bits, the longest that OpenSSL
// verifies a signature under: a longer modulus reads as 272 bits too,
// where OpenSSL gives more from 17,321 bits.
static const uint32_t rsa_bits_min[] = {
    0,    16,   41,   81,   138,   213,   308,   425,   566,   729,   920,   1137,
    1383, 1657, 1963, 2301, 2671,  3076,  3514,  3991,  4502,  5054,  5642,  6274,
    6947, 7681, 8418, 9216, 10064, 10953, 11893, 12877, 13914, 15361, 16132,
};

static int rsa_strength(size_t bits) {
    size_t row = 0;
    while (row + 1 < ROWS(rsa_bits_min) && bits >= rsa_bits_min[row + 1]) {
        row++;
    }
    return (int)row * STRENGTH_STEP;
}

static const kind_size *size_of(evp_pkey_kind kind) {
    for (size_t i = 0; i < ROWS(kind_sizes); i++) {
        if (kind_sizes[i].kind == kind) {
            return &kind_sizes[i];
        }
    }
    return NULL;
}

// The modulus of pkey's RSA key, or its public exponent where exponent
// is not 0, as x509_rsa_number_read gives it. Returns 0 with an error
// queued for a key that is no part of a certificate.
static int rsa_number(const EVP_PKEY *pkey, int exponent, uint8_t **value, size_t *value_len) {
    if (pkey->certificate == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_UNSUPPORTED,
                 "the layer keeps no number of an RSA key that is not a certificate's");
        return 0;
    }
    return x509_rsa_number_read(pkey->certificate, exponent, value, value_len);
}

// The bits of the modulus of pkey's RSA key, which are 1 or more, or 0
// with an error queued.
static size_t rsa_bits(const EVP_PKEY *pkey) {
    uint8_t *modulus = NULL;
    size_t modulus_len = 0;
    if (!rsa_number(pkey, 0, &modulus, &modulus_len)) {
        return 0;
    }
    size_t bits = bignum_value_bits(modulus, modulus_len);
    OPENSSL_free(modulus);
    return bits;
}

int EVP_PKEY_get_bits(const EVP_PKEY *pkey) {
    if (pkey != NULL && pkey->kind == EVP_PKEY_KIND_RSA) {
        // A modulus that the readers give holds 65,535 bytes at most.
        return (int)rsa_bits(pkey);
    }
    const kind_size *size = pkey != NULL ? size_of(pkey->kind) : NULL;
    if (size == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, EVP_R_UNKNOWN_BITS, NULL);
        return 0;
    }
    return size->bits;
}

int EVP_PKEY_get_security_bits(const EVP_PKEY *pkey) {
    if (pkey != NULL && pkey->kind == EVP_PKEY_KIND_RSA) {
        size_t bits = rsa_bits(pkey);
        return bits != 0 ? rsa_strength(bits) : 0;
    }
    const kind_size *size = pkey != NULL ? size_of(pkey->kind) : NULL;
    if (size == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, EVP_R_UNKNOWN_SECURITY_BITS, NULL);
        return 0;
    }
    return size->security_bits;
}

int EVP_PKEY_get_bn_param(const EVP_PKEY *pkey, const char *key_name, BIGNUM **bn) {
    if (pkey == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, EVP_R_INVALID_KEY, NULL);
        return 0;
    }
    if (key_name == NULL || bn == NULL || pkey->kind != EVP_PKEY_KIND_RSA) {
        return 0;
    }
    int exponent = strcmp(key_name, OSSL_PKEY_PARAM_RSA_E) == 0;
    if (!exponent && strcmp(key_name, OSSL_PKEY_PARAM_RSA_N) != 0) {
        return 0; // a name that an RSA key of the layer has no number under
    }
    uint8_t *value = NULL;
    size_t value_len = 0;
    if (!rsa_number(pkey, exponent, &value, &value_len)) {
        return 0;
    }
    BIGNUM *number = *bn != NULL ? *bn : OPENSSL_zalloc(sizeof *number);
    if (number == NULL) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE, NULL);
        OPENSSL_free(value);
        return 0;
    }
    // The caller's BIGNUM keeps its place and takes the new number.
    OPENSSL_free(number->bytes);
    number->bytes = value;
    number->len = value_len;
    number->negative = 0;
    *bn = number;
    return 1;
}
