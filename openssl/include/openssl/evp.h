// Message digests through OpenSSL's EVP calls, over chapulin's hashes
// (docs/openssl.md, "Digests and HMAC").
//
// The layer has SHA-256, SHA-384, SHA-512 and SHA-512/256, which are
// chapulin's. It has no cipher and no signature here: a program that
// names one fails to compile. EVP_CIPHER_INFO names a cipher, which stays
// opaque. An EVP_PKEY is a private key that a program loads into a
// context, and the layer has one call of its own for it.
#ifndef OPENSSL_EVP_H
#define OPENSSL_EVP_H

#include <stddef.h>

#include <openssl/objects.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// The most bytes a digest is long: SHA-512's.
#define EVP_MAX_MD_SIZE 64
// The most bytes a cipher's IV is long.
#define EVP_MAX_IV_LENGTH 16

// The cipher and the IV that an encrypted PEM block's header names, as
// an X509_INFO holds them (openssl/x509.h). The layer reads no block
// under a password, so each one that it writes is zero.
struct evp_cipher_info_st {
    const EVP_CIPHER *cipher;
    unsigned char iv[EVP_MAX_IV_LENGTH];
};

// The digests a program names. Each call returns a constant object, never
// NULL. chapulin has no MD5, SHA-1 or SHA-224. The layer declares those
// three because programs name them, and EVP_DigestInit_ex and
// HMAC_Init_ex fail for each with ERR_R_UNSUPPORTED, as OpenSSL fails a
// digest that no loaded provider has. chapulin has no HMAC over
// SHA-512/256, so HMAC_Init_ex fails for EVP_sha512_256 the same way.
const EVP_MD *EVP_md5(void);
const EVP_MD *EVP_sha1(void);
const EVP_MD *EVP_sha224(void);
const EVP_MD *EVP_sha256(void);
const EVP_MD *EVP_sha384(void);
const EVP_MD *EVP_sha512(void);
const EVP_MD *EVP_sha512_256(void);

// The digest with the short or the long name OpenSSL gives it, such as
// "SHA256" or "sha256", in any letter case, or NULL for a name of no
// digest above. EVP_get_digestbynid takes the digest's number
// (openssl/objects.h).
const EVP_MD *EVP_get_digestbyname(const char *name);
#define EVP_get_digestbynid(a) EVP_get_digestbyname(OBJ_nid2sn(a))

// The length of md's digest in bytes, for each of the six.
int EVP_MD_get_size(const EVP_MD *md);
#define EVP_MD_size EVP_MD_get_size

// A digest context: one allocation, which EVP_MD_CTX_free wipes and
// frees. EVP_MD_CTX_new returns NULL when the allocation fails, and
// EVP_MD_CTX_free takes NULL.
EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
#define EVP_MD_CTX_create() EVP_MD_CTX_new()
#define EVP_MD_CTX_destroy(ctx) EVP_MD_CTX_free((ctx))

// One digest: an init, any number of updates, and a final. Each returns
// 1, or 0 with an error queued.
//  - EVP_DigestInit_ex starts ctx under type, or under the digest of
//    ctx's last init where type is NULL. impl must be NULL: the layer
//    has no engine.
//  - EVP_DigestUpdate adds the cnt bytes at d.
//  - EVP_DigestFinal_ex writes the digest to md, which holds
//    EVP_MD_get_size bytes or more, and that length to *s where s is not
//    NULL. It wipes the hash state. A next digest starts with an init.
// An update or a final on a context that no init started returns 0.
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);

// A private key that chapulin signs with: ECDSA P-256, RSA of 2048 to
// 4096 bits, or ML-DSA-87 (pem_files.h). PEM_read_bio_PrivateKey
// (openssl/pem.h) and d2i_PrivateKey_bio (openssl/x509.h) make one, after
// chapulin read the key whole, and SSL_CTX_use_PrivateKey
// (openssl/ssl_ctx.h) takes it. An EVP_PKEY has one owner. EVP_PKEY_free
// wipes the key and frees it, and takes NULL.
void EVP_PKEY_free(EVP_PKEY *pkey);

#ifdef __cplusplus
}
#endif
#endif
