// The device arm of a server's authentication of its client
// (docs/decisions.md 257): the key of the clients' CA, pins of client
// keys, or both (srv_cfg.h). srv_client_auth.c holds the order of the
// flight and calls this file for a server that names no anchor.
//
// The check reads no clock and no name, as the device modes do. A client
// passes one of two ways:
//
//   - A pin names the key of its leaf. The leaf is read as far as its key
//     (x509_client.h's x509_client_read_leaf), and nothing else of it is
//     checked.
//   - Its chain verifies under the CA key, by x509.c's text compiled for
//     a client's chain (x509_client.h's x509_verify_client_leaf).
//
// A server that names both compares the pins first. Either way the
// client's CertificateVerify must verify under the leaf's key.
//
// Every object with a server role outside PROFILE=cnsa2 holds this file.
#ifndef CH_SRV_CLIENT_AUTH_DEVICE_H
#define CH_SRV_CLIENT_AUTH_DEVICE_H

#include <stddef.h>
#include <stdint.h>

#if defined(CH_ROLE_SERVER) && !defined(CH_PROFILE_CNSA2)

#include "handshake_record.h"

// The most code points srv_client_device_schemes writes.
#define SRV_CLIENT_DEVICE_SCHEMES_MAX 2

// Whether srv sets no field of the device arm: no CA key, no key length,
// no algorithm, no pin and no pin count. Returns 1 or 0.
int srv_client_device_unset(const ch_srv_cfg *srv);

// Whether cfg's device arm holds one of the configurations srv_cfg.h
// admits for a server that asks: a CA key, pins, or both.
//
//   - A CA key has an algorithm, CH_CLIENT_CA_ECDSA_P256 or
//     CH_CLIENT_CA_RSA_PSS, and that algorithm's length: 64 bytes, or 256
//     to 384 bytes, a multiple of 8, with an odd last byte. No key has no
//     length and CH_CLIENT_CA_NONE. cfg->buf_len holds the longest
//     Certificate message the key admits: two entries at the algorithm's
//     cap, and in a TCP object the record that completes it.
//   - Pins have a count of 1 or more, and no pins have a count of 0.
//
// Returns 1 or 0. It reads no byte of a pin, and of the key its last byte
// alone.
int srv_client_device_config_ok(const ch_cfg *cfg);

// The schemes of the CertificateRequest of a server on the device arm:
// the scheme of the CA key's algorithm for a CA key alone, and both
// schemes where the server holds a pin, because a pin names a key of
// either algorithm. Writes 1 or 2 code points to schemes and returns the
// count. Requires a srv that srv_client_device_config_ok took.
size_t srv_client_device_schemes(const ch_srv_cfg *srv,
                                 uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX]);

// Checks list, the CertificateEntry list of a client's Certificate
// message, against the pins and the CA key of the session's
// configuration.
//
// On CH_OK h->client_leaf holds the leaf's key and its algorithm, for
// srv_client_device_verify_signature. The session holds the SHA-256 of
// the leaf's SubjectPublicKeyInfo, what matched,
// CH_CLIENT_MATCHED_PIN or CH_CLIENT_MATCHED_CA_KEY, and the pin's index.
// *path_entries is the count of entries the check read: 1 for a pin, and
// 1 or 2 for a chain.
//
// A list that x509_client.h's x509_client_read_leaf refuses returns that
// reader's code and alert, under pins and under a CA key alike: CH_EPROTO
// with ALERT_UNSUPPORTED_EXTENSION for an entry with extensions, and with
// ALERT_BAD_CERTIFICATE for any other list it cannot frame and for a leaf
// it cannot read as far as its key. A pin that names a key which is
// neither a P-256 key nor an RSA key of 2,048 to 3,072 bits returns
// CH_EPROTO with ALERT_UNSUPPORTED_CERTIFICATE. A leaf that no pin names
// returns CH_EAUTH with ALERT_BAD_CERTIFICATE under pins alone, and under
// a CA key the verifier's code and alert for the chain (x509_client.h).
// On every error the session reports no client.
int srv_client_device_verify_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                                   uint8_t *path_entries);

// Checks body, the body of a client's CertificateVerify (RFC 9846
// §4.5.2), under the key srv_client_device_verify_chain kept.
// transcript_hash is the transcript hash through the client's
// Certificate, hash_len bytes.
//
// Returns CH_OK with *scheme the message's SignatureScheme. Returns
// CH_EPROTO with ALERT_DECODE_ERROR for a body that is not a scheme and a
// signature that fills the rest. Returns CH_EAUTH with
// ALERT_HANDSHAKE_FAILURE for a scheme that srv_client_device_schemes did
// not list, with ALERT_ILLEGAL_PARAMETER for a listed scheme that is not
// the one of the leaf's key, and with ALERT_DECRYPT_ERROR for a signature
// that does not verify.
int srv_client_device_verify_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                       const uint8_t *transcript_hash, size_t hash_len,
                                       uint16_t *scheme);

#endif // CH_ROLE_SERVER && !CH_PROFILE_CNSA2
#endif
