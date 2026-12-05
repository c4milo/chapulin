// RSA keys, of which the layer holds no number (docs/openssl.md, "A
// key's type"). EVP_PKEY_get1_RSA (openssl/evp.h) gives an
// RSA, and a program reads its flags, as curl reads whether to check a
// private key.
#ifndef OPENSSL_RSA_H
#define OPENSSL_RSA_H

#include <openssl/macros.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef OPENSSL_NO_DEPRECATED_3_0
// The flag of an RSA method whose private key a program does not check
// against its certificate. The layer's RSA carries no flag: chapulin
// checks each key against its certificate as it reads the key.
#define RSA_METHOD_FLAG_NO_CHECK 0x0001

// Frees the object. Takes NULL.
OSSL_DEPRECATEDIN_3_0 void RSA_free(RSA *r);

// The flags of the RSA's method: 0, and 0 for a NULL r. OpenSSL 3.6.5 and
// 4.0.3 give RSA_FLAG_FIPS_METHOD for a key of their default provider,
// and the layer states no FIPS method.
OSSL_DEPRECATEDIN_3_0 int RSA_flags(const RSA *r);
#endif

#ifdef __cplusplus
}
#endif
#endif
