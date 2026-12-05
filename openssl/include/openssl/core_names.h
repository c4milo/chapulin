// The names a program asks a key for a number by (openssl/evp.h,
// EVP_PKEY_get_bn_param). OpenSSL's header names each parameter of each
// of its algorithms. The layer has the six names below.
//
// The layer gives a number under OSSL_PKEY_PARAM_RSA_N and
// OSSL_PKEY_PARAM_RSA_E alone, for the RSA key of a certificate. No key
// of the layer has a number under the other four, which a program asks a
// DSA or a DH key for: chapulin's key check takes neither key.
#ifndef OPENSSL_CORE_NAMES_H
#define OPENSSL_CORE_NAMES_H

#ifdef __cplusplus
extern "C" {
#endif

#define OSSL_PKEY_PARAM_FFC_G "g"
#define OSSL_PKEY_PARAM_FFC_P "p"
#define OSSL_PKEY_PARAM_FFC_Q "q"
#define OSSL_PKEY_PARAM_PUB_KEY "pub"
#define OSSL_PKEY_PARAM_RSA_E "e"
#define OSSL_PKEY_PARAM_RSA_N "n"

#ifdef __cplusplus
}
#endif
#endif
