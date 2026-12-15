// Server authentication: the Certificate and CertificateVerify flight,
// and the CA build's monotonic revocation rule. Split out of
// handshake.c, which owns the state machine that calls this; the two
// entry points below are the only ones it needs. The rest stays
// private here, except hsa_hash_signed_content, which the differential
// calls, and hsa_signed_content, which bin/cnsa2_test calls.
// handshake_auth_content.c defines those two and their client twins. A
// CH_TRANSPORT_QUIC_NONBLOCKING build declares a third, because its driver reads one handshake
// message per call and the flight is two messages.
#ifndef CH_HANDSHAKE_AUTH_H
#define CH_HANDSHAKE_AUTH_H

#include "handshake_record.h"

// Reads the server's Certificate and CertificateVerify and authenticates
// the peer: against the pinned key in a raw-pin build, or against a
// chain up to the pinned CA key in a CA-mode build. Returns CH_OK, or
// an error with h->alert set.
//
// A CertificateRequest may come first (RFC 9846 §4.4.2). The call checks
// it with hsp_parse_certificate_request, adds it to the transcript, sets
// h->certificate_requested and reads the Certificate after it. A second
// request is CH_EPROTO with unexpected_message. Under the two
// non-blocking transports a request is a call of its own: the call
// returns CH_OK once it has taken the request, with
// h->certificate_requested newly set, and the driver calls again for
// the Certificate.
//
// Under CH_TRANSPORT_QUIC_NONBLOCKING it stops one message earlier. It reads the
// Certificate, verifies the chain the trust mode asks for, adds the raw
// message to the transcript and returns CH_OK there, with h->leaf
// written under a CA mode and TRUST=webpki, h->t->pin_slot written under
// a CA mode and h->t->epoch_status written under a CA mode. It has not
// read the CertificateVerify, and the peer is not authenticated yet:
// hsa_read_certificate_verify does that in the next step. The split
// exists because the QUIC driver returns to its caller between
// handshake messages, so one call may read one message
// (docs/quic.md, "Entry points and their contracts").
int hsa_server_auth(handshake_state *h);

#if defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_TRANSPORT_TCP_NONBLOCKING)
// Reads the server's CertificateVerify and verifies its signature over
// the handshake transcript, which authenticates the peer (RFC 9846
// §4.5.2). It takes the transcript hash as it stands, rebuilds §4.5.2's
// signed content from it, and verifies: against h->leaf.key under
// a CA mode and TRUST=webpki, the leaf key hsa_server_auth copied out,
// and against cfg.server_pubkey and then cfg.server_pubkey2 under
// a raw mode. On success it adds the raw message to the transcript.
//
// Requires an hsa_server_auth that returned CH_OK in the same session,
// and no write to h->t->transcript between the two calls: this call
// recomputes the hash rather than carrying it, so anything hashed in
// between would change the content it verifies. Requires a whole
// message to be readable, which the driver checks with
// hsr_peek_message before it runs the step.
//
// Returns CH_OK, with the peer authenticated and h->t->pin_slot set to
// 1 or 2 under a raw mode, naming the pin that verified the signature.
//
// Returns CH_EAUTH with ALERT_DECRYPT_ERROR when no key verified the
// signature, which RFC 9846 §4.5.2 requires (rfc9846.txt:3106-3107).
// Returns CH_EAUTH with ALERT_ILLEGAL_PARAMETER under TRUST=webpki when
// the message names a signature scheme the leaf's own key cannot
// produce. Returns CH_EPROTO with ALERT_UNEXPECTED_MESSAGE for any
// other handshake type, and CH_EPROTO with ALERT_DECODE_ERROR for a
// body that is not the one offered algorithm and then the signature,
// exact-fill. It also returns what hsr_next_msg returns, which under
// this transport is CH_EPROTO with ALERT_DECODE_ERROR for a header
// naming a body above 0x4000 bytes, or CH_EINVAL when no whole message
// is unread.
//
// On every error the transcript holds what hsa_server_auth added and
// nothing more, and the caller turns the error into quic_fail.
int hsa_read_certificate_verify(handshake_state *h);
#endif

// The length of the empty Certificate: the handshake header, one byte of
// certificate_request_context length and three of certificate_list length.
#define HSA_EMPTY_CERTIFICATE_LEN 8

// Writes the Certificate this client answers a CertificateRequest with:
// an empty certificate_request_context, which echoes the request's, and
// an empty certificate_list, because this client has no certificate to
// send (RFC 9846 §4.5.1). It adds the message to the transcript and
// returns HSA_EMPTY_CERTIFICATE_LEN. hsf_complete calls it after it
// derives the application traffic secrets and before it computes the
// Finished, which covers the message (§4.5).
//
// Requires h->certificate_requested and HSA_EMPTY_CERTIFICATE_LEN
// writable bytes at out. Cannot fail.
size_t hsa_write_empty_certificate(handshake_state *h, uint8_t out[HSA_EMPTY_CERTIFICATE_LEN]);

// Writes to out the digest a server's CertificateVerify signs (RFC 9846
// §4.5.2): the hash of 64 bytes of 0x20, the context string "TLS 1.3,
// server CertificateVerify", one 0x00 byte, and the hash_len-byte
// transcript hash. The cipher suite fixes the transcript hash, and
// scheme fixes the hash over the content: SHA-384 for
// ecdsa_secp384r1_sha384, which only a TRUST=webpki build accepts, and
// SHA-256 for rsa_pss_rsae_sha256 and ecdsa_secp256r1_sha256.
// check_certificate_verify calls it in every trust mode.
// test/diff_handshake_certificate.h compares its digest with the
// spec's `hs_verify_content` content hashed under the same scheme. cpu
// is the session's ch_cfg.cpu, and the hash runs where it puts the
// session's hash of that name (docs/decisions.md 334). A device object
// passes 0, and no code there reads it.
//
// Requires hash pointing at hash_len readable bytes, hash_len from
// SHA256_LEN to HKDF_HASH_MAX, scheme naming a scheme the build
// accepts, and out pointing at SHA384_LEN writable bytes under
// ecdsa_secp384r1_sha384 and SHA256_LEN under the other two. Writes the
// digest and cannot fail.
void hsa_hash_signed_content(uint32_t cpu, uint16_t scheme, const uint8_t *hash, size_t hash_len,
                             uint8_t *out);

#if defined(CH_CLIENT_PRESENTS) && !defined(CH_CLIENT_SLOT_MLDSA87)
// hsa_hash_client_signed_content is hsa_hash_signed_content with the
// context string of RFC 9846 §4.5.2's other direction, "TLS 1.3, client
// CertificateVerify", under the same requirements. A client that presents
// a chain signs this digest (handshake_client_auth.c), and a TRUST=webpki
// server that asked for it checks it (srv_client_auth.c,
// docs/decisions.md 257).
void hsa_hash_client_signed_content(uint32_t cpu, uint16_t scheme, const uint8_t *hash,
                                    size_t hash_len, uint8_t *out);
#endif

#if defined(CH_TRUST_WEBPKI) && defined(CH_ROLE_SERVER)
// What a server needs to check the CertificateVerify of a client that
// presented a chain (srv_client_auth.c, docs/decisions.md 257). The two
// calls are the ones this file's own check of a server's CertificateVerify
// runs, so one copy of each rule serves both directions.

// The one CertificateVerify scheme a leaf key of family alg, a WEBPKI_KEY_
// value, can produce: rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256 or
// ecdsa_secp384r1_sha384 (RFC 9846 §4.3.3).
uint16_t hsa_leaf_scheme(uint8_t alg);

// Verifies sig, sig_len bytes, over signed_hash under the leaf key the
// chain walk copied out. signed_hash is the digest
// hsa_hash_signed_content or hsa_hash_client_signed_content wrote for the
// scheme hsa_leaf_scheme names for leaf->alg. cpu is the session's
// ch_cfg.cpu, as cpu.h's CH_CFG_CPU gives it. Returns 1 or 0. Every input
// is public.
int hsa_verify_leaf_signature(uint32_t cpu, const webpki_leaf_info *leaf,
                              const uint8_t *signed_hash, const uint8_t *sig, size_t sig_len);
#endif

#ifdef CH_PIN_MLDSA
// The bytes of the signed content above: 64 + 34 + hash_len. ML-DSA-87
// signs them whole, with an empty context (draft-ietf-tls-mldsa), so a
// TRUST=raw-mldsa or TRUST=ca-mldsa build hashes nothing before it
// verifies. hsa_hash_signed_content's digest is the hash of these bytes,
// and bin/cnsa2_test holds the two calls to that.
#define HSA_SIGNED_CONTENT_MAX (64 + 34 + HKDF_HASH_MAX)

// Writes the signed content to out and returns its length. Requires hash
// pointing at hash_len readable bytes and hash_len from SHA256_LEN to
// HKDF_HASH_MAX. Cannot fail.
size_t hsa_signed_content(const uint8_t *hash, size_t hash_len,
                          uint8_t out[HSA_SIGNED_CONTENT_MAX]);

#ifdef CH_CLIENT_SLOT_MLDSA87
// hsa_signed_content with the context string of RFC 9846 §4.5.2's other
// direction, "TLS 1.3, client CertificateVerify", under the same
// requirements: the content a client of the profile signs with its
// ML-DSA-87 slot (handshake_client_auth.c, docs/decisions.md 257).
size_t hsa_client_signed_content(const uint8_t *hash, size_t hash_len,
                                 uint8_t out[HSA_SIGNED_CONTENT_MAX]);
#endif
#endif

// Raises the stored revocation epoch to the leaf's, once the peer has
// proved it holds the leaf key. A no-op unless the caller configured
// the epoch callbacks. Runs after the server Finished, never before:
// the epoch outlives the session, so an unauthenticated certificate
// must not move it (docs/ca.md, INV-21).
void hsa_epoch_commit(handshake_state *h);

#endif
