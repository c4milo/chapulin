// Diffie-Hellman parameters, as far as a server of TLS 1.2 or older
// takes them: the object that PEM_read_bio_DHparams and PEM_read_DHparams
// make (openssl/pem.h), the check of it and the call that frees it.
//
// TLS 1.3 negotiates no group from a program's parameters, and chapulin
// speaks TLS 1.3 alone. So the layer keeps nothing of the parameters,
// SSL_CTX_set_tmp_dh changes no connection (openssl/ssl_ctx.h), and
// DH_check calls no parameters good (docs/openssl.md, "DH parameters").
// OpenSSL 3.0 deprecated each call here: a program that asks for the
// level of 1.1.1 with OPENSSL_API_COMPAT reads them with no mark.
#ifndef OPENSSL_DH_H
#define OPENSSL_DH_H

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/macros.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef OPENSSL_NO_DEPRECATED_3_0
// The bits DH_check writes to *codes. The layer writes none of them.
#define DH_CHECK_P_NOT_PRIME 0x01
#define DH_CHECK_P_NOT_SAFE_PRIME 0x02
#define DH_NOT_SUITABLE_GENERATOR 0x08

// Frees the object. Takes NULL.
OSSL_DEPRECATEDIN_3_0 void DH_free(DH *dh);

// Writes 0 to *codes and returns 0 with an error queued: the layer calls
// no parameters good, because no connection uses them.
OSSL_DEPRECATEDIN_3_0 int DH_check(const DH *dh, int *codes);
#endif

#ifdef __cplusplus
}
#endif
#endif
