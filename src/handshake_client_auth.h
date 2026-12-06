// What a client proves itself with when a server asks it for a certificate
// (RFC 9846 §4.4.2, §4.5.1 and §4.5.2, docs/decisions.md 257): the rule of
// ch_cfg's identity slots, two in a TRUST=webpki object and one in a raw or
// ca client (srv_cfg_types.h), the scheme a request lets the client sign
// with, the frame of the Certificate that carries a slot's chain, and the
// CertificateVerify signed with the slot's key.
//
// The calls write bytes and send none. Each driver writes the flight its
// own way (handshake_flight.h), and adds each message to the transcript as
// it writes it.
#ifndef CH_HANDSHAKE_CLIENT_AUTH_H
#define CH_HANDSHAKE_CLIENT_AUTH_H

#include "cfg.h"

#ifdef CH_CLIENT_PRESENTS

#include <stddef.h>
#include <stdint.h>

#include "handshake_message.h"
#include "p256_sign.h"
#include "rsa_key.h"

// The bytes of a Certificate message before its first entry: the type and
// the 3-byte length of the handshake header, the empty
// certificate_request_context, and the certificate_list's 3-byte length
// (RFC 9846 §4.5.1).
#define HCA_CERTIFICATE_HEAD_LEN 8

// The frame around each entry's certificate: its 3-byte length before it,
// and its empty 2-byte extensions vector after it (RFC 9846 §4.5.1).
#define HCA_ENTRY_PREFIX_LEN 3
#define HCA_ENTRY_SUFFIX_LEN 2

// The most a 3-byte length field states (RFC 9846 §4.5.1's
// certificate_list<0..2^24-1> and the handshake header's uint24).
#define HCA_U24_MAX 0xffffffU

// The longest signature this client writes: an RSA-PSS signature is as long
// as its modulus, at most CH_RSA_MODULUS_MAX bytes, and a DER ECDSA P-256
// signature at most P256_SIG_MAX. A client with no RSA-PSS slot writes the
// second alone.
#ifdef CH_CLIENT_SLOT_RSA_PSS
#define HCA_SIG_MAX CH_RSA_MODULUS_MAX
#else
#define HCA_SIG_MAX P256_SIG_MAX
#endif
_Static_assert(HCA_SIG_MAX >= P256_SIG_MAX, "the room holds an ECDSA signature");

// A whole CertificateVerify message: the handshake header, the scheme, the
// signature's 2-byte length and the signature (RFC 9846 §4.5.2).
#define HCA_CERTIFICATE_VERIFY_MAX (4 + 2 + 2 + HCA_SIG_MAX)

// Whether ch_cfg's identity slots follow srv_cfg_types.h's rule. A slot
// whose chain_count is 0 must hold no other field. A provisioned slot needs
// a chain of 1 or more certificates, each non-empty, whose Certificate
// message a 3-byte length states; the key lengths of its scheme; and a
// private key the scheme's signer takes. A tcp-nonblocking object also
// needs on_record_out beside a provisioned slot, and a QUIC object
// on_crypto_out, and each object leaves its sink NULL beside two empty
// slots. Every init call of a TRUST=webpki client refuses a configuration
// this answers 0 for, with CH_EINVAL.
int hca_config_ok(const ch_cfg *cfg);

// Whether both slots are empty, as a server's configuration must leave
// them: a server proves itself with ch_srv_cfg's identities (srv.c).
int hca_slots_empty(const ch_cfg *cfg);

// The scheme this client signs with for a request that offers offered, a
// set of HSP_OFFERED_ bits (handshake_parser.h): ecdsa_secp256r1_sha256
// when that slot is provisioned and offered, then rsa_pss_rsae_sha256 under
// the same rule. 0 when neither: the client then sends an empty
// Certificate (RFC 9846 §4.5.1).
uint16_t hca_select(const ch_cfg *cfg, uint8_t offered);

// The slot of a scheme hca_select returned. Requires one of the two.
const ch_identity *hca_identity(const ch_cfg *cfg, uint16_t sigalg);

// Writes the first HCA_CERTIFICATE_HEAD_LEN bytes of the Certificate
// message that carries id's chain to out: the handshake header, the empty
// context and the certificate_list's length. Returns 1, or 0 with out
// untouched for a chain whose message the 3-byte length fields cannot
// state. hca_config_ok refuses such a chain at init, so 0 means the slot
// changed after the init call. Requires a chain_count of 1 or more and a
// chain that names chain_count certificates.
int hca_certificate_head(const ch_identity *id, uint8_t out[HCA_CERTIFICATE_HEAD_LEN]);

// Writes one entry's 3-byte length prefix to out. Requires a certificate of
// a slot hca_config_ok accepted.
void hca_entry_prefix(size_t cert_len, uint8_t out[HCA_ENTRY_PREFIX_LEN]);

// Writes the CertificateVerify message of the slot of sigalg to out, which
// holds cap bytes, and its length to *out_len: the signature over RFC 9846
// §4.5.2's content with the client's context string, under transcript_hash,
// hash_len bytes of the transcript through the client's Certificate.
// Returns CH_OK, or CH_ECAP when cap is under the message's length, or
// CH_EAUTH when the signer refused, each with *alert internal_error: a
// client that cannot sign with a key it selected has a local fault (RFC
// 9846 §6.2). A refusal leaves *out_len 0 and wipes out.
int hca_write_certificate_verify(const ch_cfg *cfg, uint16_t sigalg, const uint8_t *transcript_hash,
                                 size_t hash_len, uint8_t *out, size_t cap, size_t *out_len,
                                 uint8_t *alert);

#endif
#endif
