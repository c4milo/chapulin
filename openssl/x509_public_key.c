// A certificate's public key: as an EVP_PKEY, through X509_get0_pubkey
// and X509_get_pubkey, and as its SubjectPublicKeyInfo, an X509_PUBKEY.
// Contracts in openssl/x509.h and x509_object.h.
//
// chapulin's readers find the key and judge it (x509_fields.h): the key
// check holds it to its algorithm, as OpenSSL's decoder does, and this
// file names its kind from its algorithm and its curve. It compares whole
// identifiers with named constants, and reads inside no key: chapulin's
// readers give an RSA key's two numbers.
#include <stdint.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include "error_queue.h"
#include "evp_pkey.h"
#include "x509_object.h"

// The parameters of an id-ecPublicKey key: the whole TLV of its
// namedCurve, an OBJECT IDENTIFIER (RFC 5480 section 2.1.1.1).
static const uint8_t curve_p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t curve_p384[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
static const uint8_t curve_p521[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23};

static int range_is(const ch_x509_range *range, const uint8_t *bytes, size_t len) {
    return range->len == len && memcmp(range->bytes, bytes, len) == 0;
}

// The kind of an id-ecPublicKey key that chapulin's check took, by its
// curve.
static evp_pkey_kind curve_kind(const ch_x509_range *parameters) {
    if (range_is(parameters, curve_p256, sizeof curve_p256)) {
        return EVP_PKEY_KIND_ECDSA_P256;
    }
    if (range_is(parameters, curve_p384, sizeof curve_p384)) {
        return EVP_PKEY_KIND_ECDSA_P384;
    }
    return range_is(parameters, curve_p521, sizeof curve_p521) ? EVP_PKEY_KIND_ECDSA_P521
                                                               : EVP_PKEY_KIND_NONE;
}

// The kind of key, which chapulin's check took, by its algorithm.
static evp_pkey_kind key_kind(const ch_x509_public_key *key) {
    switch (object_nid(key->algorithm.bytes, key->algorithm.len)) {
    case NID_rsaEncryption:
        return EVP_PKEY_KIND_RSA;
    case NID_X9_62_id_ecPublicKey:
        return curve_kind(&key->parameters);
    case NID_ED25519:
        return EVP_PKEY_KIND_ED25519;
    case NID_ML_DSA_87:
        return EVP_PKEY_KIND_MLDSA87;
    default:
        return EVP_PKEY_KIND_NONE;
    }
}

EVP_PKEY *X509_get0_pubkey(const X509 *x) {
    if (x == NULL) {
        return NULL;
    }
    if (x->key.kind == EVP_PKEY_KIND_NONE) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "chapulin's key check takes RSA, ECDSA P-256, P-384 and P-521, Ed25519 and "
                 "ML-DSA-87 keys, and refuses this one");
        return NULL;
    }
    // OpenSSL gives the key of a const certificate without that word.
    return (EVP_PKEY *)&x->key;
}

EVP_PKEY *X509_get_pubkey(CH_OPENSSL_API_CONST X509 *x) {
    EVP_PKEY *pkey = X509_get0_pubkey(x);
    if (pkey != NULL) {
        // The key lives in the certificate, so the caller's key holds
        // the certificate until EVP_PKEY_free.
        X509_up_ref(pkey->certificate);
    }
    return pkey;
}

void x509_public_key_fill(X509 *x, const ch_x509_public_key *key) {
    x509_algorithm_fill(&x->public_key.algorithm, &key->algorithm, &key->parameters);
    x->public_key.key = key->key;
    x->public_key.info = x->fields.public_key_info;
    x->key.kind = ch_x509_public_key_check(key) == CH_OK ? key_kind(key) : EVP_PKEY_KIND_NONE;
    x->key.certificate = x;
}

int x509_rsa_number_read(const X509 *x, int exponent, uint8_t **value, size_t *value_len) {
    ch_x509_public_key key;
    ch_x509_range modulus;
    ch_x509_range public_exponent;
    if (ch_x509_public_key_read(&x->fields.public_key_info, &key) != CH_OK ||
        ch_x509_rsa_public_key_read(&key, &modulus, &public_exponent) != CH_OK) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED, "chapulin's readers take no RSA key here");
        return 0;
    }
    const ch_x509_range *number = exponent != 0 ? &public_exponent : &modulus;
    uint8_t negative = 0;
    uint8_t *buffer = OPENSSL_malloc(number->len);
    if (buffer == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    // The key check took each number as an INTEGER above 0, which this
    // call takes.
    if (ch_x509_integer_read(number, buffer, number->len, value_len, &negative) != CH_OK) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED, "chapulin's readers take no RSA key here");
        OPENSSL_free(buffer);
        return 0;
    }
    *value = buffer;
    return 1;
}

CH_OPENSSL_API_CONST X509_PUBKEY *X509_get_X509_PUBKEY(const X509 *x) {
    return x != NULL ? (CH_OPENSSL_API_CONST X509_PUBKEY *)&x->public_key : NULL;
}

int X509_PUBKEY_get0_param(ASN1_OBJECT **ppkalg, const unsigned char **pk, int *ppklen,
                           X509_ALGOR **pa, const X509_PUBKEY *pub) {
    if (pub == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    // OpenSSL gives the identifier and the algorithm of a const key
    // without that word, and a program changes neither.
    if (ppkalg != NULL) {
        *ppkalg = (ASN1_OBJECT *)&pub->algorithm.algorithm;
    }
    if (pk != NULL) {
        *pk = pub->key.bytes;
    }
    if (ppklen != NULL) {
        // A key that chapulin's reader gives holds 65,535 bytes at most.
        *ppklen = (int)pub->key.len;
    }
    if (pa != NULL) {
        *pa = (X509_ALGOR *)&pub->algorithm;
    }
    return 1;
}

int i2d_X509_PUBKEY(const X509_PUBKEY *a, unsigned char **out) {
    if (a == NULL) {
        return 0;
    }
    int len = (int)a->info.len;
    if (out == NULL) {
        return len;
    }
    if (*out == NULL) {
        // The caller frees the copy, as with OpenSSL, and *out stays at
        // its first byte.
        *out = OPENSSL_memdup(a->info.bytes, a->info.len);
        if (*out == NULL) {
            ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
            return -1;
        }
        return len;
    }
    memcpy(*out, a->info.bytes, a->info.len);
    *out += a->info.len;
    return len;
}
