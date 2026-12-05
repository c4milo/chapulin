// The chain a client sends to a server, under the key of the clients' CA:
// the verifier of decision 257's device arm (docs/decisions.md 257). An
// object with a server role outside PROFILE=cnsa2 holds it.
//
// The verifier is x509.c's text, compiled once more for each algorithm a
// clients' CA may have: x509_client_ecdsa.c for ECDSA P-256 and
// x509_client_rsa.c for RSA-PSS. A copy keeps every rule of x509.h but
// two:
//
//   - The leaf's extendedKeyUsage holds id-kp-clientAuth and no other
//     purpose (RFC 5280 §4.2.1.12), where a server's leaf holds
//     id-kp-serverAuth. So a certificate that the CA issued for a server
//     authenticates no client.
//   - An entry holds at most the default cap of the copy's algorithm,
//     CH_X509_DEFAULT_MAX_ECDSA or CH_X509_DEFAULT_MAX_RSA bytes, whatever
//     CH_X509_MAX the object's own trust mode has.
//
// The rules it keeps: one algorithm from the CA key to the leaf, the leaf
// alone or the leaf and the one intermediate that signed it, canonical
// DER on every decoded field, no name and no clock.
#ifndef CH_X509_CLIENT_H
#define CH_X509_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "x509.h"

// x509_der.h defines X509_CLIENT_ALGORITHMS for the objects above.
#ifdef X509_CLIENT_ALGORITHMS

// The algorithm of the clients' CA, which is the algorithm of each
// certificate of a client's chain and of the client's key.
#define X509_CLIENT_ECDSA_P256 1
#define X509_CLIENT_RSA_PSS 2

// The longest key of a client's leaf: an RSA modulus of 3,072 bits. A
// P-256 key is 64 bytes, X then Y.
#define X509_CLIENT_KEY_MAX 384

// The leaf of a client's chain. key and key_len are the leaf's key as
// x509.h's x509_leaf_info holds one, and algorithm is the
// X509_CLIENT_ value the chain verified under. ca_slot, epoch and
// epoch_ok are fields that x509.c's text writes. A client's chain has one
// CA key and no revocation epoch, so no caller reads them.
typedef struct {
    uint8_t key[X509_CLIENT_KEY_MAX];
    size_t key_len;
    uint8_t ca_slot;
    uint32_t epoch;
    uint8_t epoch_ok;
    uint8_t algorithm;
} x509_client_leaf_info;

// x509.c's x509_verify_leaf, compiled for one algorithm and for a client's
// leaf. x509_verify_client_leaf is their one caller.
int x509_client_chain_ecdsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                            size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len,
                            x509_client_leaf_info *out, uint8_t *alert);
int x509_client_chain_rsa(const uint8_t *list, size_t list_len, const uint8_t *ca_key_a,
                          size_t ca_a_len, const uint8_t *ca_key_b, size_t ca_b_len,
                          x509_client_leaf_info *out, uint8_t *alert);

// Verifies the CertificateEntry list of a client's Certificate message
// under ca_key, the key of the clients' CA, and copies the leaf's key into
// out. algorithm is X509_CLIENT_ECDSA_P256 or X509_CLIENT_RSA_PSS. ca_key
// has the form ch_cfg.server_pubkey has under a ca trust mode of that
// algorithm: the 64 bytes X then Y of a P-256 point, or an RSA modulus of
// 256 to 384 bytes.
//
// The caller seeds *alert, and the call overwrites it as x509_verify_leaf
// does (x509.h). A leaf whose extendedKeyUsage is not id-kp-clientAuth
// alone returns CH_EPROTO with ALERT_UNSUPPORTED_CERTIFICATE. So does a
// chain of the other algorithm whose entries fit the copy's cap, and one
// with a longer entry returns CH_EPROTO with the caller's seed. A chain
// whose head ca_key did not sign returns CH_EAUTH with ALERT_UNKNOWN_CA.
//
// Returns CH_OK, CH_EPROTO or CH_EAUTH. On CH_OK out->algorithm is
// algorithm. On any other result out holds nothing the caller may read.
int x509_verify_client_leaf(uint8_t algorithm, const uint8_t *ca_key, size_t ca_key_len,
                            const uint8_t *list, size_t list_len, x509_client_leaf_info *out,
                            uint8_t *alert);

#endif // X509_CLIENT_ALGORITHMS
#endif
