// Message digests through OpenSSL's EVP calls, over chapulin's hashes
// (docs/openssl.md, "Digests and HMAC").
//
// The layer has SHA-256, SHA-384, SHA-512 and SHA-512/256, which are
// chapulin's. It has no cipher and no signature here: a program that
// names one fails to compile. EVP_CIPHER_INFO names a cipher, which stays
// opaque. An EVP_PKEY is a private key that a program loads into a
// context, or a certificate's public key, and the layer reads its type.
#ifndef OPENSSL_EVP_H
#define OPENSSL_EVP_H

#include <stddef.h>

#include <openssl/evperr.h>
#include <openssl/macros.h>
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
// configuration.h defines OPENSSL_NO_MD5, under which OpenSSL declares no
// EVP_md5. The layer declares it all the same, for a program that names
// it under no test of the macro (docs/decisions.md 290).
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

// The length of md's digest in bytes, for each of the seven.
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

// One digest in one call: an init, an update and a final on a context on
// its own stack, whose final wipes the hash state. Returns 1, or 0 with
// the error of the call that failed queued.
int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size,
               const EVP_MD *type, ENGINE *impl);

// The digest named algorithm, by a name in any letter case that OpenSSL's
// provider gives one of chapulin's four digests: "SHA2-256", "SHA-256" or
// "SHA256", the same three forms for SHA-384 and SHA-512, and
// "SHA2-512/256", "SHA-512/256" or "SHA512-256". ctx must be NULL and
// properties NULL or "": the layer has no library context and no provider.
// Returns NULL with ERR_R_UNSUPPORTED queued for every other name, and so
// for MD5, SHA-1 and SHA-224, as OpenSSL does when no loaded provider has
// the algorithm (docs/decisions.md 300). Returns NULL with an error queued
// for a ctx, a properties or a NULL algorithm too. The digest is a
// constant object, which EVP_MD_free takes and leaves as it is.
EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties);
void EVP_MD_free(EVP_MD *md);

// Writes the n bytes at f to t as base64 text (RFC 4648 section 4), with
// '=' after a last group of 1 or 2 bytes, no line break, and a NUL after
// the text. t holds 4 bytes for each group of 3 bytes of f, a last group
// of 1 or 2 bytes counted as 3, and 1 byte for the NUL. Returns the
// text's length without the NUL, and 0 with a NUL alone for an n of 0 or
// less. Returns -1 with an error queued and nothing written for a NULL t,
// for a NULL f where n is above 0, and for an n whose text is longer than
// INT_MAX.
int EVP_EncodeBlock(unsigned char *t, const unsigned char *f, int n);

// A private key that chapulin signs with: ECDSA P-256, RSA of 2048 to
// 4096 bits, or ML-DSA-87 (pem_files.h). PEM_read_bio_PrivateKey
// (openssl/pem.h) and d2i_PrivateKey_bio (openssl/x509.h) make one, after
// chapulin read the key whole, and SSL_CTX_use_PrivateKey
// (openssl/ssl_ctx_identity.h) takes it. An EVP_PKEY has one owner.
// EVP_PKEY_free wipes the key and frees it, and takes NULL.
//
// X509_get_pubkey and X509_get0_pubkey (openssl/x509.h) give a
// certificate's public key, which is a part of its certificate. A key
// from X509_get_pubkey holds one reference to the certificate, which
// EVP_PKEY_free gives back. SSL_get_privatekey (openssl/ssl.h) gives the
// key of a connection's identity, which the identity owns. Neither holds
// a key that SSL_CTX_use_PrivateKey takes.
void EVP_PKEY_free(EVP_PKEY *pkey);

// The types of key that EVP_PKEY_get_id gives. EVP_PKEY_EC is an ECDSA
// key of any curve. No key of the layer has EVP_PKEY_RSA_PSS, which
// SSL_get_peer_signature_type_nid gives for an RSA-PSS signature
// (openssl/tls1.h). EVP_PKEY_KEYMGMT is an ML-DSA-87 key, as OpenSSL 3.6.5
// and 4.0.3 give it: only a provider holds such a key, and it has no
// type of its own.
#define EVP_PKEY_NONE NID_undef
#define EVP_PKEY_RSA NID_rsaEncryption
#define EVP_PKEY_RSA_PSS NID_rsassaPss
#define EVP_PKEY_EC NID_X9_62_id_ecPublicKey
#define EVP_PKEY_ED25519 NID_ED25519
#define EVP_PKEY_KEYMGMT -1
// The type of a Diffie-Hellman key, which a program compares a type
// with. No key of the layer has it: chapulin's key check takes no such
// key (openssl/x509.h, X509_get_pubkey).
#define EVP_PKEY_DH NID_dhKeyAgreement

// The type of pkey's key, one of the values above, or EVP_PKEY_NONE for a
// NULL pkey.
int EVP_PKEY_get_id(const EVP_PKEY *pkey);
#define EVP_PKEY_id EVP_PKEY_get_id

// Whether to and from share their parameters. The type and the curve of
// a key fix its parameters, so the layer writes none to to. Returns 1
// for two keys of one type, and of one curve where each is an ECDSA key.
// Returns 0 with EVP_R_DIFFERENT_PARAMETERS queued for two curves, with
// EVP_R_DIFFERENT_KEY_TYPES queued before it for two types, as OpenSSL
// does, and with ERR_R_PASSED_NULL_PARAMETER for a NULL key.
int EVP_PKEY_copy_parameters(EVP_PKEY *to, const EVP_PKEY *from);

// What a program reads of a key beside its type. Each answer but an RSA
// key's follows from the key's type and curve. The layer reads the
// modulus of an RSA key through chapulin's readers, for the key of a
// certificate alone: it keeps no number of a private key and of the key
// that SSL_get_privatekey gives.
//
//  - EVP_PKEY_get_bits gives the key's length in bits as OpenSSL counts
//    it: an RSA key's modulus, 256, 384 or 521 for an ECDSA key, 256 for
//    an Ed25519 key and 20,736 for an ML-DSA-87 key. It returns 0 with an
//    error queued for a NULL pkey, for an RSA key that is not a
//    certificate's, and when an allocation fails.
//  - EVP_PKEY_get_security_bits gives the key's strength in bits: 128,
//    192 and 256 for the three curves, 128 for Ed25519, 256 for
//    ML-DSA-87, and for an RSA key what OpenSSL 3.6.5 and 4.0.3 give its
//    modulus, such as 112 for 2,048 bits. A modulus of 17,321 bits or
//    more reads as 272, where OpenSSL gives more. It returns 0 as
//    EVP_PKEY_get_bits does.
//  - EVP_PKEY_get0_type_name gives "RSA", "EC", "ED25519" or "ML-DSA-87",
//    or NULL for a NULL key, where OpenSSL's program stops.
//  - EVP_PKEY_is_a answers whether name is a name of the key's type, in
//    any letter case: the type's name above, its other names in OpenSSL,
//    such as "rsaEncryption" and "id-ecPublicKey", or its identifier in
//    numbers. It returns 0 for a NULL pkey or name.
int EVP_PKEY_get_bits(const EVP_PKEY *pkey);
#define EVP_PKEY_bits EVP_PKEY_get_bits
int EVP_PKEY_get_security_bits(const EVP_PKEY *pkey);
#define EVP_PKEY_security_bits EVP_PKEY_get_security_bits
const char *EVP_PKEY_get0_type_name(const EVP_PKEY *key);
int EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name);

// Writes the name of an ECDSA key's curve, "prime256v1", "secp384r1" or
// "secp521r1", and a terminator to the name_sz bytes at name, and the
// name's length to *gname_len where it is not NULL. A NULL name asks for
// the length alone. Returns 1. Returns 0 with nothing queued for a key
// of another type, as OpenSSL does, and 0 with an error queued for a
// NULL pkey and for a buffer that does not hold the name and its
// terminator. OpenSSL reads a name_sz of 0 as the length of the text at
// name, and the layer reads it as no buffer.
int EVP_PKEY_get_group_name(const EVP_PKEY *pkey, char *name, size_t name_sz, size_t *gname_len);

// Writes the name of the digest a signature under pkey takes to the
// mdname_sz bytes at mdname, cut to that buffer, with a terminator where
// the buffer is 1 byte or more. Returns 1 with "SHA256" for an RSA and an
// ECDSA key, a digest the program may replace, and 2 with "UNDEF" for an
// Ed25519 and an ML-DSA-87 key, which sign with no digest of the
// program's. Returns 0 with an error queued for a NULL pkey, where
// OpenSSL's program stops.
int EVP_PKEY_get_default_digest_name(EVP_PKEY *pkey, char *mdname, size_t mdname_sz);

// Gives a number of pkey's key under the name key_name (openssl/
// core_names.h): OSSL_PKEY_PARAM_RSA_N, the modulus, or
// OSSL_PKEY_PARAM_RSA_E, the public exponent, of the RSA key of a
// certificate. It writes the number to the BIGNUM at *bn, or makes one
// there where *bn is NULL, which the caller frees with BN_free or
// BN_clear_free. Returns 1. Returns 0 with nothing written for a NULL
// key_name or bn, for a name that the key has no number under, and with
// an error queued for a NULL pkey and when an allocation fails. OpenSSL
// also gives the numbers of a private key and of an ECDSA key's point
// and curve, and the layer gives none of them: it returns 0 with
// ERR_R_UNSUPPORTED queued for an RSA key that is not a certificate's,
// and 0 for each other name.
int EVP_PKEY_get_bn_param(const EVP_PKEY *pkey, const char *key_name, BIGNUM **bn);

#ifndef OPENSSL_NO_DEPRECATED_3_0
// pkey's RSA key as an RSA (openssl/rsa.h), which the caller frees with
// RSA_free. Returns NULL with EVP_R_EXPECTING_AN_RSA_KEY queued for a key
// of another type and for a NULL pkey.
OSSL_DEPRECATEDIN_3_0 struct rsa_st *EVP_PKEY_get1_RSA(EVP_PKEY *pkey);
#endif

#ifdef __cplusplus
}
#endif
#endif
