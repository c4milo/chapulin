// The chain a client sends to a server, under the key of the clients' CA:
// the verifier of decision 257's device arm (docs/decisions.md 257). Every
// object with a server role holds it.
//
// The verifier is x509.c's text, compiled once more for each algorithm a
// clients' CA may have: x509_client_ecdsa.c for ECDSA P-256 and
// x509_client_rsa.c for RSA-PSS outside PROFILE=cnsa2, and
// x509_client_mldsa.c for ML-DSA-87 in a server that signs ML-DSA-87, a
// host server or the profile's. A copy keeps every rule of x509.h but two:
//
//   - The leaf's extendedKeyUsage holds id-kp-clientAuth and no other
//     purpose (RFC 5280 §4.2.1.12), where a server's leaf holds
//     id-kp-serverAuth. So a certificate that the CA issued for a server
//     authenticates no client.
//   - An entry holds at most the default cap of the copy's algorithm,
//     CH_X509_DEFAULT_MAX_ECDSA, CH_X509_DEFAULT_MAX_RSA or
//     CH_X509_DEFAULT_MAX_MLDSA bytes, whatever CH_X509_MAX the object's
//     own trust mode has.
//
// The rules it keeps: one algorithm from the CA key to the leaf, the leaf
// alone or the leaf and the one intermediate that signed it, canonical
// DER on every decoded field, no name and no clock.
//
// A server may also pin its clients' keys. Outside the profile a pin is
// the SHA-256 of a SubjectPublicKeyInfo, and under it the whole ML-DSA-87
// key (docs/decisions.md 257, the ruling of 2026-12-06). So the two
// readers at the end give a server the SubjectPublicKeyInfo of a client's
// leaf and its key, and outside the profile the SHA-256 of the
// SubjectPublicKeyInfo. They verify nothing.
#ifndef CH_X509_CLIENT_H
#define CH_X509_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "public_sizes.h"
#include "srv_cfg_types.h"
#include "x509.h"

// x509_der.h defines X509_CLIENT_ALGORITHMS outside the profile, and
// X509_CLIENT_MLDSA in a server that signs ML-DSA-87. A host server has both.
#if defined(X509_CLIENT_ALGORITHMS) || defined(X509_CLIENT_MLDSA)

// The algorithm of the clients' CA, which is the algorithm of each
// certificate of a client's chain and of the client's key.
#define X509_CLIENT_ECDSA_P256 1
#define X509_CLIENT_RSA_PSS 2
#define X509_CLIENT_MLDSA87 3

// The longest key of a client's leaf: an ML-DSA-87 public key of
// MLDSA87_PK_LEN bytes (mldsa.h) in a server that signs ML-DSA-87, or else
// an RSA modulus of 3,072 bits. A P-256 key is 64 bytes, X then Y.
#ifdef X509_CLIENT_MLDSA
#define X509_CLIENT_KEY_MAX 2592
#else
#define X509_CLIENT_KEY_MAX 384
#endif
_Static_assert(X509_CLIENT_KEY_MAX == CH_CLIENT_KEY_MAX,
               "the caller's buffer holds the longest key");

// The leaf of a client's chain, in the buffer the caller gives
// (srv_cfg_types.h's ch_client_leaf). key and key_len are the leaf's key
// as x509.h's x509_leaf_info holds one, and algorithm is the
// X509_CLIENT_ value the chain verified under. ca_slot, epoch and
// epoch_ok are fields that x509.c's text writes. A client's chain has one
// CA key and no revocation epoch, so no caller reads them.
typedef ch_client_leaf x509_client_leaf_info;

// x509.c's x509_verify_leaf, for one algorithm and a client's leaf: x509_verify_client_leaf's.
#ifdef X509_CLIENT_MLDSA
int x509_client_chain_mldsa(uint32_t cpu, const uint8_t *list, size_t list_len,
                            const uint8_t *ca_key_a, size_t ca_a_len, const uint8_t *ca_key_b,
                            size_t ca_b_len, x509_client_leaf_info *out, uint8_t *alert);
#endif
#ifdef X509_CLIENT_ALGORITHMS
int x509_client_chain_ecdsa(uint32_t cpu, const uint8_t *list, size_t list_len,
                            const uint8_t *ca_key_a, size_t ca_a_len, const uint8_t *ca_key_b,
                            size_t ca_b_len, x509_client_leaf_info *out, uint8_t *alert);
int x509_client_chain_rsa(uint32_t cpu, const uint8_t *list, size_t list_len,
                          const uint8_t *ca_key_a, size_t ca_a_len, const uint8_t *ca_key_b,
                          size_t ca_b_len, x509_client_leaf_info *out, uint8_t *alert);
#endif

// Verifies the CertificateEntry list of a client's Certificate message
// under ca_key, the key of the clients' CA, and copies the leaf's key into
// out. algorithm is X509_CLIENT_ECDSA_P256 or X509_CLIENT_RSA_PSS outside
// the profile, or X509_CLIENT_MLDSA87 in a server that signs ML-DSA-87. ca_key
// has the form ch_cfg.server_pubkey has under a ca trust mode of that
// algorithm: the 64 bytes X then Y of a P-256 point, an RSA modulus of 256
// to 384 bytes, or the 2,592 bytes of an ML-DSA-87 key.
//
// The caller seeds *alert, and the call overwrites it as x509_verify_leaf
// does (x509.h). A leaf whose extendedKeyUsage is not id-kp-clientAuth
// alone returns CH_EPROTO with ALERT_UNSUPPORTED_CERTIFICATE. So does a
// chain of another algorithm whose entries fit the copy's cap, and one
// with a longer entry returns CH_EPROTO with the caller's seed. A chain
// whose head ca_key did not sign returns CH_EAUTH with ALERT_UNKNOWN_CA.
//
// cpu is the session's ch_cfg.cpu, which the call hands to the copy
// (docs/decisions.md 334). A device object passes 0.
//
// Returns CH_OK, CH_EPROTO or CH_EAUTH. On CH_OK out->algorithm is
// algorithm. On any other result out holds nothing the caller may read.
int x509_verify_client_leaf(uint32_t cpu, uint8_t algorithm, const uint8_t *ca_key,
                            size_t ca_key_len, const uint8_t *list, size_t list_len,
                            x509_client_leaf_info *out, uint8_t *alert);

// What x509_client_read_leaf gives of a client's list: the leaf's
// SubjectPublicKeyInfo, a whole TLV inside the list, and how many entries
// the list frames. Outside the profile it gives the SHA-256 of the
// SubjectPublicKeyInfo too, which is the value a pin holds. A pin of the
// profile is the key itself, so a reader of the profile hashes nothing.
typedef struct {
    const uint8_t *spki;
    size_t spki_len;
    size_t entries;
#ifdef X509_CLIENT_ALGORITHMS
    uint8_t spki_sha256[SHA256_LEN];
#endif
} x509_client_leaf_read;

// Reads the CertificateEntry list of a client's Certificate message as
// far as the key of its leaf, and verifies nothing: no signature, date,
// name or extension of a certificate.
//
// It frames each entry: a certificate of 1 byte or more behind its 3-byte
// length, then per-entry extensions, which must be empty (RFC 9846
// §4.5.1). It reads the first certificate, the leaf, through
// x509_pem_read_subject_key (x509_pem.h): its outer fields as far as its
// subjectPublicKeyInfo, each length in canonical DER.
//
// Returns CH_OK with *out written. Returns CH_EPROTO, with *out holding
// nothing the caller may read: with ALERT_BAD_CERTIFICATE for a list that
// frames no entry, for an entry whose bytes the list does not hold, and
// for a leaf that does not read as far as its key, and with
// ALERT_UNSUPPORTED_EXTENSION for an entry with extensions.
//
// cpu is the session's ch_cfg.cpu, and the SHA-256 runs where it puts the
// session's SHA-256 (docs/decisions.md 334). A device object passes 0,
// and the reader of the profile hashes nothing, so no code there reads it.
int x509_client_read_leaf(uint32_t cpu, const uint8_t *list, size_t list_len,
                          x509_client_leaf_read *out, uint8_t *alert);

// Reads the key of spki, a whole SubjectPublicKeyInfo TLV, as a key a
// client signs with, as x509_der.h's readers take one. Outside the profile
// it is a P-256 point, or an RSA modulus of 256 to 384 bytes with the
// exponent 65537, or in a host server an ML-DSA-87 key, in that order.
// Under the profile it is an ML-DSA-87 key. Returns 1 with out->key,
// out->key_len and out->algorithm written, and the other fields 0. Returns
// 0 for any other key, and then out holds nothing the caller may read.
int x509_client_read_key(const uint8_t *spki, size_t spki_len, x509_client_leaf_info *out);

#endif // X509_CLIENT_ALGORITHMS || X509_CLIENT_MLDSA
#endif
