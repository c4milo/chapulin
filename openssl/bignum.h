// What a BIGNUM holds: a whole number as its sign and its absolute
// value. ASN1_INTEGER_to_BN (x509_serial.c) and EVP_PKEY_get_bn_param
// (evp_pkey_numbers.c) make one, and bignum.c reads it. A program sees
// none of it.
#ifndef CHAPULIN_OPENSSL_BIGNUM_H
#define CHAPULIN_OPENSSL_BIGNUM_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

struct bignum_st {
    int negative;   // 1 for a number below zero
    size_t len;     // 1 or more
    uint8_t *bytes; // the absolute value, most significant byte first
};

// The bits of the number in the len bytes at value, most significant
// byte first: 0 for zero, and 9 for the bytes 01 00. Bytes of 0 before
// the first other byte count for nothing.
size_t bignum_value_bits(const uint8_t *value, size_t len);

#endif
