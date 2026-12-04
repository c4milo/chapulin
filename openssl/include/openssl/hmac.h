// HMAC (RFC 2104) through OpenSSL's HMAC_ calls, over chapulin's ch_hmac
// (docs/openssl.md, "Digests and HMAC").
#ifndef OPENSSL_HMAC_H
#define OPENSSL_HMAC_H

#include <stddef.h>

#include <openssl/evp.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// An HMAC context. HMAC_CTX_new returns NULL when the allocation fails.
// HMAC_CTX_free wipes the key and the message the context holds, frees
// them, and takes NULL.
HMAC_CTX *HMAC_CTX_new(void);
void HMAC_CTX_free(HMAC_CTX *ctx);

// One HMAC: an init, any number of updates, and a final. Each returns 1,
// or 0 with an error queued.
//  - HMAC_Init_ex starts a message. A key that is not NULL replaces the
//    context's key with a copy of its len bytes, and a NULL key keeps the
//    key of the last init. md names the hash, EVP_sha256, EVP_sha384 or
//    EVP_sha512, and a NULL md keeps the hash of the last init. impl must
//    be NULL. EVP_sha512_256 fails with ERR_R_UNSUPPORTED, where OpenSSL
//    computes it: chapulin has no HMAC over SHA-512/256.
//  - HMAC_Update adds the len bytes at data.
//  - HMAC_Final writes the HMAC to md, which holds the hash's length or
//    more, and that length to *len where len is not NULL. A next message
//    starts with an init.
//
// The layer differs from OpenSSL in one cost. chapulin computes an HMAC
// in one call over the whole message, so the context keeps each update's
// bytes until the final, and its memory grows with the message.
// HMAC_Update returns 0 when that allocation fails.
int HMAC_Init_ex(HMAC_CTX *ctx, const void *key, int len, const EVP_MD *md, ENGINE *impl);
int HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len);
int HMAC_Final(HMAC_CTX *ctx, unsigned char *md, unsigned int *len);

#ifdef __cplusplus
}
#endif
#endif
