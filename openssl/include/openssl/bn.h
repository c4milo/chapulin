// libcrypto's whole numbers of any length, as far as a program prints
// one: the BIGNUM that ASN1_INTEGER_to_BN makes of a certificate's serial
// number (openssl/asn1.h) and that EVP_PKEY_get_bn_param makes of an RSA
// key's modulus or exponent (openssl/evp.h), its length in bits, its
// text in decimal and in hexadecimal digits, and the calls that free it.
//
// The layer has no arithmetic on a BIGNUM and no call that makes one
// from a program's bytes (docs/openssl.md, "A certificate's serial number
// and a server's own certificate").
#ifndef OPENSSL_BN_H
#define OPENSSL_BN_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// The number in decimal digits, with a '-' first for a number below
// zero, and a terminator. The caller frees the text with OPENSSL_free.
// Returns NULL with an error queued for a NULL a and when an allocation
// fails.
char *BN_bn2dec(const BIGNUM *a);

// Frees a BIGNUM. Takes NULL.
void BN_free(BIGNUM *a);

// Frees a BIGNUM as BN_free does, and writes zero to its bytes first.
// Takes NULL.
void BN_clear_free(BIGNUM *a);

// The bits of the number's absolute value: 0 for zero, and 17 for
// 65,537. Returns 0 for a NULL a, where OpenSSL's program stops.
int BN_num_bits(const BIGNUM *a);
#define BN_num_bytes(a) ((BN_num_bits(a) + 7) / 8)

// Writes the number to bio in hexadecimal digits, the letters in upper
// case, with a '-' first for a number below zero and no digit 0 before
// the first other digit: "0" for zero and "10001" for 65,537. Returns 1,
// or 0 for a NULL bio or a, when an allocation fails, and when the BIO
// does not take the whole text, which goes in one write.
int BN_print(BIO *bio, const BIGNUM *a);

#ifdef __cplusplus
}
#endif
#endif
