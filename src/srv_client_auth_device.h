// The device arm of a server's authentication of its client
// (docs/decisions.md 257): the key of the clients' CA, pins of client
// keys, or both (srv_cfg.h). srv_client_auth.c holds the order of the
// flight and calls this file for a server that names no anchor.
//
// The check reads no clock and no name, as the device modes do. A client
// passes one of two ways:
//
//   - A pin names the key of its leaf. The leaf is read as far as its key
//     (x509_client.h's x509_client_read_leaf), and nothing else is checked.
//   - Its chain verifies under the CA key, by x509.c's text compiled for
//     a client's chain (x509_client.h's x509_verify_client_leaf).
//
// A server that names both compares the pins first. Either way the
// client's CertificateVerify must verify under the leaf's key.
//
// Every object with a server role holds these calls. Outside PROFILE=cnsa2
// srv_client_auth_device.c defines them: the CA key is ECDSA P-256, RSA-PSS,
// or in a host server ML-DSA-87 (docs/decisions.md 297), and a pin is the
// SHA-256 of a SubjectPublicKeyInfo. Under the profile srv_client_auth_mldsa.c
// defines them: the CA key is ML-DSA-87, a pin is the client's whole key, and
// the one scheme is mldsa87 (docs/decisions.md 257, the ruling of 2026-12-06).
// Where the two differ, each call below says so.
#ifndef CH_SRV_CLIENT_AUTH_DEVICE_H
#define CH_SRV_CLIENT_AUTH_DEVICE_H

#include <stddef.h>
#include <stdint.h>

#ifdef CH_ROLE_SERVER

#include "handshake_record.h"

// The most code points srv_client_device_schemes writes.
#ifdef CH_PROFILE_CNSA2
#define SRV_CLIENT_DEVICE_SCHEMES_MAX 1
#elif defined(CH_SIGN_MLDSA)
#define SRV_CLIENT_DEVICE_SCHEMES_MAX 3
#else
#define SRV_CLIENT_DEVICE_SCHEMES_MAX 2
#endif

// Whether srv sets no field of the device arm: no CA key, no key length, no
// algorithm outside the profile, no pin, no pin count and no client_leaf
// buffer. Returns 1 or 0.
int srv_client_device_unset(const ch_srv_cfg *srv);

// Whether cfg's device arm holds one of the configurations srv_cfg.h
// admits for a server that asks: a CA key, pins, or both.
//
//   - A CA key has an algorithm, CH_CLIENT_CA_ECDSA_P256 or
//     CH_CLIENT_CA_RSA_PSS, and that algorithm's length: 64 bytes, or 256
//     to 384 bytes, a multiple of 8, with an odd last byte, or in a host
//     server CH_CLIENT_CA_MLDSA87 and MLDSA87_PK_LEN bytes. No key has no
//     length and CH_CLIENT_CA_NONE. cfg->buf_len holds the longest Certificate
//     message the key admits: two entries at the algorithm's cap, and in a
//     TCP object the record that completes it. Under the profile a CA key is
//     MLDSA87_PK_LEN bytes, and there is no algorithm.
//   - Pins have a count of 1 or more, and no pins have a count of 0.
//   - srv.client_leaf is a buffer, where the arm keeps the client's leaf
//     (docs/decisions.md 324).
//
// Returns 1 or 0. It reads no byte of a pin, and of the key its last byte
// alone, which the profile's rule does not read.
int srv_client_device_config_ok(const ch_cfg *cfg);

// The schemes of the CertificateRequest of a server on the device arm:
// the scheme of the CA key's algorithm for a CA key alone, and every
// scheme of the object where the server holds a pin, because a pin names a
// key of any algorithm: mldsa87 first in a host server, then ECDSA P-256,
// then RSA-PSS. Under the profile it is mldsa87 alone. Writes 1 to
// SRV_CLIENT_DEVICE_SCHEMES_MAX code points to schemes and returns the
// count. Requires a srv that srv_client_device_config_ok took.
size_t srv_client_device_schemes(const ch_srv_cfg *srv,
                                 uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX]);

// Checks list, the CertificateEntry list of a client's Certificate message,
// against the pins and the CA key of the session's configuration.
//
// On CH_OK ch_srv_cfg.client_leaf holds the leaf's key and its algorithm, for
// srv_client_device_verify_signature. The session holds what matched,
// CH_CLIENT_MATCHED_PIN or CH_CLIENT_MATCHED_CA_KEY, the pin's index, and
// outside the profile the SHA-256 of the leaf's SubjectPublicKeyInfo.
// *path_entries is the count of entries the check read: 1 for a pin, and
// 1 or 2 for a chain.
//
// A list that x509_client.h's x509_client_read_leaf refuses returns that
// reader's code and alert, under pins and under a CA key alike: CH_EPROTO
// with ALERT_UNSUPPORTED_EXTENSION for an entry with extensions, and with
// ALERT_BAD_CERTIFICATE for any other list it cannot frame and for a leaf
// it cannot read as far as its key. Outside the profile a pin that names a
// key which is neither a P-256 key nor an RSA key of 2,048 to 3,072 bits, nor
// in a host server an ML-DSA-87 key, returns CH_EPROTO with
// ALERT_UNSUPPORTED_CERTIFICATE. Under the profile a pin is a key, so a leaf
// whose key is not an ML-DSA-87 key matches no pin. A leaf that no pin names
// returns CH_EAUTH with ALERT_BAD_CERTIFICATE under pins alone, and under a
// CA key the verifier's code and alert for the chain (x509_client.h). On
// every error the session reports no client.
int srv_client_device_verify_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                                   uint8_t *path_entries);

// Checks body, the body of a client's CertificateVerify (RFC 9846 §4.5.2),
// under the key srv_client_device_verify_chain kept. transcript_hash is the
// transcript hash through the client's Certificate, hash_len bytes.
//
// Returns CH_OK with *scheme the message's SignatureScheme. Returns
// CH_EPROTO with ALERT_DECODE_ERROR for a body that is not a scheme and a
// signature that fills the rest. Returns CH_EAUTH with
// ALERT_HANDSHAKE_FAILURE for a scheme that srv_client_device_schemes did
// not list, with ALERT_ILLEGAL_PARAMETER for a listed scheme that is not
// the one of the leaf's key, and with ALERT_DECRYPT_ERROR for a signature
// that does not verify. Under an ML-DSA-87 key the signature is ML-DSA-87's
// over the whole signed content of RFC 9846 §4.5.2, with an empty context,
// as a server's own is (srv_mldsa.h).
int srv_client_device_verify_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                       const uint8_t *transcript_hash, size_t hash_len,
                                       uint16_t *scheme);

#endif // CH_ROLE_SERVER
#endif
