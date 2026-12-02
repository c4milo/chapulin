// A server's identities: for each kind of key, the certificate chain and
// the key pair that chapulin's ch_identity takes (srv_cfg.h), read from
// the PEM files a program names. The layer reads the files and chapulin
// decodes them and checks that each key is its certificate's.
#ifndef CHAPULIN_OPENSSL_SERVER_IDENTITY_H
#define CHAPULIN_OPENSSL_SERVER_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

#include "chapulin_object.h"

// The lengths of an ML-DSA-87 secret key and public key (srv_cfg.h).
#define IDENTITY_MLDSA_SECRET_LEN 4896
#define IDENTITY_MLDSA_PUBLIC_LEN 2592

// One chain: its certificates' DER in one room, the entries that point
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
    uint8_t ecdsa_private[32];
    uint8_t ecdsa_public[64];
    ch_rsa_priv rsa_key;
    uint8_t *mldsa_keys; // the secret key, then the public key
} server_identity;

// Reads a PEM chain file into the chain that waits for its key, in place
// of one that waited. Returns 1, or 0 with an error queued: for a file
// that is no PEM chain, and for a first certificate that x509_from_der
// refuses (x509_object.h).
int server_identity_load_chain(server_identity *identity, const char *path);

// Reads the PEM key of the chain that waits, as a P-256, an RSA or an
// ML-DSA-87 key, and makes the two the identity of that kind. cpu is the
// ch_cfg.cpu value of the sessions that sign with it. Returns 1. Returns
// 0 with an error queued, and every identity as it was, when no chain
// waits or chapulin refuses the key as each of the three.
int server_identity_load_key(server_identity *identity, const char *path, uint32_t cpu);

// 1 when identity holds a chain with its key.
int server_identity_is_set(const server_identity *identity);

// The first certificate of the one chain that identity holds with its
// key. NULL when identity holds no such chain, and when it holds chains
// of two kinds of key or of three.
X509 *server_identity_certificate(const server_identity *identity);

// Writes identity's chains and keys into the three slots of srv. The
// slots point into identity, which stays where it is while a session
// uses them.
void server_identity_fill(const server_identity *identity, ch_srv_cfg *srv);

// The most bytes of certificates one server flight carries: the longest
// of the chains, DER alone.
size_t server_identity_chain_len_max(const server_identity *identity);

// Wipes the keys and frees the chains.
void server_identity_free(server_identity *identity);

#endif
