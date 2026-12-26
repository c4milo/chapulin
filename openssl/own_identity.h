// The identities a side presents: for each kind of key, the certificate
// chain and the key pair that chapulin's ch_identity takes, read from the
// PEM files a program names. A server holds three kinds (srv_cfg.h), and
// a client presents the ECDSA P-256 and the RSA-PSS ones (webpki_cfg.h,
// docs/decisions.md 257). The layer reads the files and chapulin decodes
// them and checks that each key is its certificate's.
#ifndef CHAPULIN_OPENSSL_OWN_IDENTITY_H
#define CHAPULIN_OPENSSL_OWN_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/stack.h>
#include <openssl/types.h>

#include "chapulin_object.h"
#include "evp_pkey.h"

// The lengths of an ECDSA P-256 private scalar and public point, and of
// an ML-DSA-87 secret key and public key (srv_cfg.h, srv_cfg_types.h).
#define IDENTITY_ECDSA_PRIVATE_LEN 32
#define IDENTITY_ECDSA_PUBLIC_LEN 64
#define IDENTITY_MLDSA_SECRET_LEN 4896
#define IDENTITY_MLDSA_PUBLIC_LEN 2592

// One chain: its certificates' DER in one buffer, the entries that point
// into it, and its first certificate as an X509, which
// SSL_get_certificate gives.
typedef struct {
    uint8_t *der;
    ch_cert *certificates;
    X509 *leaf;
    uint8_t count; // 0: no chain
} identity_chain;

typedef struct {
    identity_chain waiting; // the chain loaded last, until its key arrives
    identity_chain ecdsa_chain;
    identity_chain rsa_chain;
    identity_chain mldsa_chain;
    uint8_t ecdsa_private[IDENTITY_ECDSA_PRIVATE_LEN];
    uint8_t ecdsa_public[IDENTITY_ECDSA_PUBLIC_LEN];
    ch_rsa_priv rsa_key;
    uint8_t *mldsa_keys; // the secret key, then the public key
    // The key of each kind as SSL_get_privatekey gives it: its kind alone
    // (evp_pkey.h), set when the identity takes the key.
    EVP_PKEY ecdsa_pkey;
    EVP_PKEY rsa_pkey;
    EVP_PKEY mldsa_pkey;
} own_identity;

// Reads a PEM chain file into the chain that waits for its key, in place
// of one that waited. Returns 1, or 0 with an error queued: for a file
// that is no PEM chain, for a certificate whose key is under OpenSSL's
// level 2 (key_security.h), and for a first certificate that
// x509_from_der refuses (x509_object.h).
int own_identity_load_chain(own_identity *identity, const char *path);

// Reads the key of the chain that waits, as a P-256, an RSA or an
// ML-DSA-87 key, and makes the two the identity of that kind. The file
// holds a PEM key, or where der is 1 the DER of a PKCS #8 or a SEC 1 key,
// which the layer writes as a block of each label in turn, as
// d2i_PrivateKey_bio does (evp_pkey.c). cpu is the ch_cfg.cpu value of the
// sessions that sign with it. Returns 1. Returns 0 with an error queued,
// and every identity as it was, when no chain waits or chapulin refuses
// the key as each of the three: ERR_R_PEM_LIB for a PEM file and
// ERR_R_ASN1_LIB for a DER file, as OpenSSL queues them.
int own_identity_load_key(own_identity *identity, const char *path, int der, uint32_t cpu);

// Takes the PEM key in pem as the key of the chain that waits, as
// own_identity_load_key takes a file's, which is an EVP_PKEY's text
// (evp_pkey.h). Returns 1. Returns 0 with an error queued, and every
// identity as it was: SSL_R_NO_CERTIFICATE_ASSIGNED when no chain waits,
// and SSL_R_PRIVATE_KEY_MISMATCH when chapulin refuses the key as each of
// the three, which for a key that chapulin read alone means a key that
// is not the certificate's.
int own_identity_take_key(own_identity *identity, const uint8_t *pem, size_t pem_len, uint32_t cpu);

// x as a chain of one that waits for its key, in place of one that
// waited, with a reference of its own to x. Returns 1, or 0 with an error
// queued: SSL_R_EE_KEY_TOO_SMALL for a key under OpenSSL's level 2
// (key_security.h), and ERR_R_MALLOC_FAILURE.
int own_identity_use_certificate(own_identity *identity, X509 *x);

// Makes x, the certificates of chain after it, and key an identity of
// the kind of x's key, as SSL_CTX_use_cert_and_key does. key holds a
// private key (evp_pkey.h), and chain is NULL or a stack of X509. A chain
// that waits for its key of another kind waits on. Returns 1. Returns 0
// with an error queued, and every identity as it was: the reasons of
// own_identity_use_certificate and own_identity_add_chain_certificate,
// SSL_R_PRIVATE_KEY_MISMATCH for a key that is not x's, and
// SSL_R_NOT_REPLACING_CERTIFICATE where override is 0 and the identity
// holds a chain of that kind, or one waits for its key.
int own_identity_use_pair(own_identity *identity, X509 *x, const EVP_PKEY *key,
                          const OPENSSL_STACK *chain, int override, uint32_t cpu);
// Drops every certificate of the chain that waits but its first. Returns
// 1, or 0 with SSL_R_NO_CERTIFICATE_ASSIGNED queued when no chain waits.
int own_identity_clear_chain(own_identity *identity);

// Puts a copy of x's DER at the end of the chain that waits. Returns 1,
// or 0 with an error queued and the chain as it was:
// SSL_R_NO_CERTIFICATE_ASSIGNED when no chain waits,
// SSL_R_CA_KEY_TOO_SMALL for a key under OpenSSL's level 2, and
// ERR_R_UNSUPPORTED for a chain that holds 255 certificates already.
int own_identity_add_chain_certificate(own_identity *identity, const X509 *x);

// 1 when identity holds a chain with its key.
int own_identity_is_set(const own_identity *identity);

// The first certificate of the one chain that identity holds with its
// key. NULL when identity holds no such chain, and when it holds chains
// of two kinds of key or of three.
X509 *own_identity_certificate(const own_identity *identity);

// The key of that chain, as an EVP_PKEY that holds its kind alone and
// that identity owns. NULL where own_identity_certificate gives NULL.
EVP_PKEY *own_identity_private_key(own_identity *identity);

// Copies the chain that waits in from into identity, in place of the
// chain that waits there, so that identity takes its key next. Returns 1,
// or 0 with an error queued when from holds no chain that waits, or a
// buffer cannot be allocated.
int own_identity_copy_waiting(own_identity *identity, const own_identity *from);

// 1 when identity holds an ML-DSA-87 chain with its key.
int own_identity_has_mldsa(const own_identity *identity);

// Writes identity's chains and keys into the three slots of srv. The
// slots point into identity, which stays where it is while a session
// uses them.
void own_identity_fill_server(const own_identity *identity, ch_srv_cfg *srv);

// Writes identity's ECDSA P-256 and RSA-PSS chains and keys into a
// client's two slots in cfg, under the same rule. Returns 1 when it wrote
// a slot, and 0 when identity holds neither.
int own_identity_fill_client(const own_identity *identity, ch_cfg *cfg);

// The most bytes of certificates one flight carries: the longest of the
// chains, the one that waits for its key among them, DER alone.
size_t own_identity_chain_len_max(const own_identity *identity);

// Wipes the keys and frees the chains.
void own_identity_free(own_identity *identity);

#endif
