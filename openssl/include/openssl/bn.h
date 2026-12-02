// libcrypto's whole numbers of any length, as far as a program prints
// one: the BIGNUM that ASN1_INTEGER_to_BN makes of a certificate's serial
// number (openssl/asn1.h), its decimal text, and the call that frees it.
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

#ifdef __cplusplus
}
#endif
#endif
