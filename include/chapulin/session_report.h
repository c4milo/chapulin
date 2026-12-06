// What a session reports to its caller: one read call for each field of ch_tls_priv that a caller
// reads. tls.h, tcp_nonblocking.h and quic.h include this header. A tcp-nonblocking session
// passes ch_tcp_tls(r) and a QUIC session ch_quic_tls(q), as alert.h's two calls take them.
//
// A caller reads a session through these calls and alert.h's. Its ch_tls is storage whose bytes
// are the library's (session_storage.h): the keys, the secrets, the transcript and the state the
// handshake writes. The caller allocates it, because chapulin allocates nothing.
//
// Each call reads its field and nothing else, in session_report.c. Each takes a session that an
// init call started, or one that ch_tls's zero bytes fill.
#ifndef CH_SESSION_REPORT_H
#define CH_SESSION_REPORT_H

#include <stddef.h>
#include <stdint.h>

#include "result.h"
#include "session_storage.h"

// Every object exports these calls, so their symbol names carry the object's transport, as
// alert.h's do: an image that links a tcp-nonblocking object and a QUIC object holds one of
// each (docs/decisions.md 61 and 185).
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_state ch_state_quic_nonblocking
#define ch_group ch_group_quic_nonblocking
#define ch_suite ch_suite_quic_nonblocking
#define ch_psk_selected ch_psk_selected_quic_nonblocking
#define ch_pin_slot ch_pin_slot_quic_nonblocking
#define ch_epoch ch_epoch_quic_nonblocking
#define ch_epoch_seen ch_epoch_seen_quic_nonblocking
#define ch_epoch_status ch_epoch_status_quic_nonblocking
#define ch_epoch_store_failed ch_epoch_store_failed_quic_nonblocking
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
#define ch_alpn_selected ch_alpn_selected_quic_nonblocking
#endif
#ifdef CH_TRUST_WEBPKI
#define ch_server_cert_type ch_server_cert_type_quic_nonblocking
#define ch_peer_certificate ch_peer_certificate_quic_nonblocking
#define ch_peer_scheme ch_peer_scheme_quic_nonblocking
#endif
#ifdef CH_ROLE_SERVER
#define ch_sni_len ch_sni_len_quic_nonblocking
#define ch_client_auth ch_client_auth_quic_nonblocking
#endif
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_read_closed ch_read_closed_quic_nonblocking
#define ch_peer_limit ch_peer_limit_quic_nonblocking
#endif
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_state ch_state_tcp_nonblocking
#define ch_group ch_group_tcp_nonblocking
#define ch_suite ch_suite_tcp_nonblocking
#define ch_psk_selected ch_psk_selected_tcp_nonblocking
#define ch_pin_slot ch_pin_slot_tcp_nonblocking
#define ch_epoch ch_epoch_tcp_nonblocking
#define ch_epoch_seen ch_epoch_seen_tcp_nonblocking
#define ch_epoch_status ch_epoch_status_tcp_nonblocking
#define ch_epoch_store_failed ch_epoch_store_failed_tcp_nonblocking
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
#define ch_alpn_selected ch_alpn_selected_tcp_nonblocking
#endif
#ifdef CH_TRUST_WEBPKI
#define ch_server_cert_type ch_server_cert_type_tcp_nonblocking
#define ch_peer_certificate ch_peer_certificate_tcp_nonblocking
#define ch_peer_scheme ch_peer_scheme_tcp_nonblocking
#endif
#ifdef CH_ROLE_SERVER
#define ch_sni_len ch_sni_len_tcp_nonblocking
#define ch_client_auth ch_client_auth_tcp_nonblocking
#endif
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_read_closed ch_read_closed_tcp_nonblocking
#define ch_peer_limit ch_peer_limit_tcp_nonblocking
#endif
#else
#define ch_state ch_state_tcp_blocking
#define ch_group ch_group_tcp_blocking
#define ch_suite ch_suite_tcp_blocking
#define ch_psk_selected ch_psk_selected_tcp_blocking
#define ch_pin_slot ch_pin_slot_tcp_blocking
#define ch_epoch ch_epoch_tcp_blocking
#define ch_epoch_seen ch_epoch_seen_tcp_blocking
#define ch_epoch_status ch_epoch_status_tcp_blocking
#define ch_epoch_store_failed ch_epoch_store_failed_tcp_blocking
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
#define ch_alpn_selected ch_alpn_selected_tcp_blocking
#endif
#ifdef CH_TRUST_WEBPKI
#define ch_server_cert_type ch_server_cert_type_tcp_blocking
#define ch_peer_certificate ch_peer_certificate_tcp_blocking
#define ch_peer_scheme ch_peer_scheme_tcp_blocking
#endif
#ifdef CH_ROLE_SERVER
#define ch_sni_len ch_sni_len_tcp_blocking
#define ch_client_auth ch_client_auth_tcp_blocking
#endif
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_read_closed ch_read_closed_tcp_blocking
#define ch_peer_limit ch_peer_limit_tcp_blocking
#endif
#endif

// CH_ST_START, CH_ST_CONNECTED, CH_ST_CLOSED or CH_ST_FAILED (session.h).
uint8_t ch_state(const ch_tls *t);

// The NamedGroup the key exchange ran, a CH_GROUP_ value (cfg.h), and 0 before the handshake
// accepts a ServerHello's key_share.
uint16_t ch_group(const ch_tls *t);

// The cipher suite the session runs, a CH_TLS_ value (public_sizes.h). A build with the AES-GCM
// suites answers 0 until a ServerHello or a HelloRetryRequest names one. A build that holds
// ChaCha20 alone runs it in every session, so it answers CH_TLS_CHACHA20_POLY1305_SHA256.
uint16_t ch_suite(const ch_tls *t);

// 1 when a PSK authenticated the handshake, so the session resumed, and 0 for a full handshake
// and before a ServerHello is accepted.
uint8_t ch_psk_selected(const ch_tls *t);

// Which pin authenticated the server: 1 for cfg.server_pubkey, 2 for cfg.server_pubkey2, and 0
// before a pinned handshake completes and in every build without pins (docs/rotation.md).
uint8_t ch_pin_slot(const ch_tls *t);

// The revocation epoch of a CA build (docs/ca.md): the stored epoch, the epoch the peer's
// certificate carried, how the rule judged it (CH_EPOCH_ in cfg.h), and 1 when the store of a
// raised epoch failed and the caller owes a retry. Each answers 0 outside a CA build.
uint32_t ch_epoch(const ch_tls *t);
uint32_t ch_epoch_seen(const ch_tls *t);
uint8_t ch_epoch_status(const ch_tls *t);
uint8_t ch_epoch_store_failed(const ch_tls *t);

#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
// The index in cfg.alpn_protocols of the protocol ALPN selected, or CH_ALPN_NONE (cfg.h) when
// none was selected. A build without ALPN declares no such call.
uint8_t ch_alpn_selected(const ch_tls *t);
#endif

#ifdef CH_TRUST_WEBPKI
// The certificate type the server's EncryptedExtensions selected, CH_CERT_TYPE_X509 or
// CH_CERT_TYPE_RAW_PUBLIC_KEY (webpki_cfg.h), and CH_CERT_TYPE_X509 when it sent none.
uint8_t ch_server_cert_type(const ch_tls *t);

// The SignatureScheme of the peer's CertificateVerify, a CH_SCHEME_ value (webpki_cfg.h): the
// server's in a client's session, and in a server's session the client's, where it asked for a
// certificate (srv_cfg.h's client_auth). The session writes it once the signature verified, and
// answers 0 before that and in a session that a PSK authenticated (docs/decisions.md 282).
uint16_t ch_peer_scheme(const ch_tls *t);

// One certificate of the path this client's session verified (docs/decisions.md 259): index 0
// is the server's leaf, and each next index the certificate that issued the one before it, as
// far as the walk read. A session with anchors verified each of them: its signature, its dates
// at the session's instant, and for the leaf the hostname. A session under pins alone read the
// leaf alone, so it has index 0 alone.
//
// Returns CH_OK with *der and *der_len naming the certificate's DER inside cfg.peer_chain,
// which the caller owns. Returns CH_EINVAL, with neither written, when der or der_len is NULL,
// when the configuration gave no peer_chain, when the session is not connected, when a PSK or
// a raw public key authenticated the server, so that the session read no certificate, and for
// an index past the path's last certificate. A session that is not connected never answers
// CH_OK: a chain is reported only once the server's CertificateVerify and Finished verified.
// A server's session that asked its client for a certificate answers the same way for the
// client's path, and CH_EINVAL for a client that presented none (srv_cfg.h's client_auth).
// Defined in peer_chain.c, which does more than read one field.
int CH_MUST_USE ch_peer_certificate(const ch_tls *t, size_t index, const uint8_t **der,
                                    size_t *der_len);
#endif

#ifdef CH_ROLE_SERVER
// How many bytes of the client's server_name the handshake copied into cfg.srv.sni_buf, and 0
// when the client sent none or the name did not fit sni_cap (srv_cfg.h).
size_t ch_sni_len(const ch_tls *t);

// What a client's certificate matched in the server's configuration (ch_client_auth_info.matched,
// docs/decisions.md 257): an anchor of cfg.srv.client_anchors, which a TRUST=webpki object alone
// holds, the key of the clients' CA, cfg.srv.client_ca_key, or a pin of cfg.srv.client_pins.
#define CH_CLIENT_MATCHED_ANCHOR 1
#define CH_CLIENT_MATCHED_CA_KEY 2
#define CH_CLIENT_MATCHED_PIN 3

// What a server learned of a client that authenticated with a certificate
// (srv_cfg.h's client_auth, docs/decisions.md 257). matched is one of the CH_CLIENT_MATCHED_
// values above. anchor_index is the index in cfg.srv.client_anchors of the anchor the client's
// chain reached, and 0 where matched names no anchor. pin_index is the index in
// cfg.srv.client_pins of the pin that names the client's key, and 0 where matched names no pin.
// spki_sha256 is the SHA-256 of the DER SubjectPublicKeyInfo of the client's certificate, the
// value an SPKI pin holds (srv_cfg.h), so one key has one value across the certificates a CA
// issues for it. A PROFILE=cnsa2 server holds no spki_sha256: its pin is the client's whole
// ML-DSA-87 key, and the profile decides with no SHA-256 (docs/decisions.md 257, the ruling of
// 2026-12-06). anchor_index is 0 there, as the profile holds no anchor.
typedef struct {
    size_t anchor_index;
#ifndef CH_PROFILE_CNSA2
    uint8_t spki_sha256[CH_SPKI_PIN_LEN];
#endif
    size_t pin_index;
    uint8_t matched;
} ch_client_auth_info;

// Reports the client of a connected server session. Returns CH_OK with *out written for a session
// whose client presented a certificate that the server's configuration took, and whose
// CertificateVerify and Finished verified. Returns CH_EINVAL, with nothing written, for a NULL
// out, for a session that is not connected, and for one whose client presented no certificate:
// the server asked for none, the client answered with none, or a ticket resumed the session. A
// client's session never answers CH_OK. In a TRUST=webpki object ch_peer_certificate reads the
// client's certificates where cfg.peer_chain gave a room.
// Defined in srv_client_auth.c, which does more than read one field.
int CH_MUST_USE ch_client_auth(const ch_tls *t, ch_client_auth_info *out);
#endif

#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// 1 once ch_read has returned 0 for the peer's close_notify: the peer's direction is closed,
// and this side may still write (tls.h).
uint8_t ch_read_closed(const ch_tls *t);

// The most plaintext one record carries toward the peer: the peer's record_size_limit, less
// the inner content type, and 0 before the handshake reads it. ch_writable_len reads it.
uint16_t ch_peer_limit(const ch_tls *t);
#endif

#endif
