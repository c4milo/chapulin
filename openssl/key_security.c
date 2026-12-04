// Contract in key_security.h.
#include "key_security.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/sslerr.h>

#include "chapulin_object.h"
#include "error_queue.h"

#define BITS_PER_BYTE 8

// The bits of a positive value of value_len bytes, whose first byte is
// not 0 (x509_fields.h, ch_x509_integer_read).
static size_t value_bits(const uint8_t *value, size_t value_len) {
    size_t bits = (value_len - 1) * BITS_PER_BYTE;
    for (uint8_t first = value[0]; first != 0; first >>= 1) {
        bits++;
    }
    return bits;
}

// Whether the modulus of an RSA key, the content of its INTEGER, has
// KEY_SECURITY_RSA_BITS_MIN bits or more.
static int rsa_bits_met(const ch_x509_range *modulus) {
    uint8_t *value = OPENSSL_malloc(modulus->len);
    size_t value_len = 0;
    uint8_t negative = 1;
    int met = value != NULL &&
              ch_x509_integer_read(modulus, value, modulus->len, &value_len, &negative) == CH_OK &&
              negative == 0 && value_bits(value, value_len) >= KEY_SECURITY_RSA_BITS_MIN;
    OPENSSL_free(value);
    return met;
}

static int key_met(const uint8_t *der, size_t der_len) {
    ch_x509_fields fields;
    ch_x509_public_key key;
    if (ch_x509_fields_read(der, der_len, &fields) != CH_OK ||
        ch_x509_public_key_read(&fields.public_key_info, &key) != CH_OK ||
        ch_x509_public_key_check(&key) != CH_OK) {
        return 0;
    }
    ch_x509_range modulus;
    ch_x509_range exponent;
    if (ch_x509_rsa_public_key_read(&key, &modulus, &exponent) != CH_OK) {
        return 1; // a key of an algorithm with no size to judge, which the check took
    }
    return rsa_bits_met(&modulus);
}

int key_security_level_met(const uint8_t *der, size_t der_len, int end_entity) {
    if (key_met(der, der_len)) {
        return 1;
    }
    ERRQ_PUT(ERR_LIB_SSL, end_entity ? SSL_R_EE_KEY_TOO_SMALL : SSL_R_CA_KEY_TOO_SMALL, NULL);
    return 0;
}
