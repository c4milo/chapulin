// A server's authentication of its client with a certificate
// (docs/decisions.md 257; RFC 9846 §4.4.2, §4.5.1 and §4.5.2): the rules
// of the configuration that asks for one, the CertificateRequest, and the
// reading of the client's Certificate and CertificateVerify. docs/server.md,
// "Client certificates", states what a caller sees.
//
// The flight of a server that asks, after its EncryptedExtensions:
//
//   CertificateRequest, Certificate, CertificateVerify, Finished   ->
//   <-   Certificate, CertificateVerify, Finished
//
// A client with no certificate sends a Certificate with an empty list and
// no CertificateVerify. The three drivers, srv_handshake.c,
// srv_tcp_nonblocking.c and srv_quic.c, call the handlers below in that
// order, and each handler reads one message, so a message out of turn is
// refused by the handler whose turn it is.
//
// Every object with a server role holds this file. A server checks its
// client on one of the two arms of decision 257:
//
//   - The device arm, in every such object: the key of the clients' CA,
//     pins of client keys, or both (srv_client_auth_device.h). Its verdict
//     on a chain is x509.c's, compiled for a client's chain. Under
//     PROFILE=cnsa2 the key and each pin are ML-DSA-87 keys
//     (srv_client_auth_mldsa.c).
//   - The host arm, in a TRUST=webpki object alone: the clients' anchors,
//     at the session's clock. Its verdict on a chain is webpki.c's.
//
// A server on the host arm names anchors, and any other server that asks
// is on the device arm.
#ifndef CH_SRV_CLIENT_AUTH_H
#define CH_SRV_CLIENT_AUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef CH_ROLE_SERVER
#define CH_SRV_CLIENT_AUTH 1

#include "handshake_record.h"
#include "srv_message.h"

// Whether cfg's client-certificate fields hold one of the configurations
// srv_cfg.h admits. A server that asks nothing, CH_CLIENT_AUTH_NONE, sets
// no field of either arm and no peer_chain buffer. A server that asks,
// CH_CLIENT_AUTH_OPTIONAL or CH_CLIENT_AUTH_REQUIRED, names one arm:
//
//   - The device arm: a CA key, pins, or both, by
//     srv_client_device_config_ok's rules, and no anchor and no CRL.
//   - The host arm: 1 or more anchors, each with a non-empty name and a
//     non-empty key, CRLs by webpki_crl.h's rule or none, and no field of
//     the device arm.
//
// In a TRUST=webpki object it has either no peer_chain buffer or one of
// cfg->buf_len bytes or more, which holds any Certificate message the
// session takes. Returns 1 or 0. srv_config_ok calls it for every server
// init call.
int srv_client_auth_config_ok(const ch_cfg *cfg);

// The clock rule, which each init call checks once it has read the
// session's instant: a server that asks on the host arm needs a clock
// that answers an instant other than 0, because the walk judges each
// certificate's dates. The device arm reads no clock. Returns 1 or 0.
int srv_client_auth_clock_ok(const ch_cfg *cfg, uint64_t now_seconds);

// Whether this handshake asks the client for a certificate: the
// configuration asks, and no ticket was selected. RFC 9846 §4.4.2 lets a
// server that authenticates with a PSK send no CertificateRequest, and a
// server that requires a certificate selects no ticket (srv_resume.h).
// Requires a sel that srv_select or srv_check_retry_hello wrote.
int srv_client_auth_asks(const handshake_state *h, const selection *sel);

// Sends the CertificateRequest (srv_message.h), after the
// EncryptedExtensions and before the server's Certificate (RFC 9846
// §4.4.2), and adds it to the transcript. In a handshake that does not
// ask, where srv_client_auth_asks answers 0, it sends nothing, adds
// nothing and returns CH_OK, so each driver calls it at one place.
//
// Returns CH_OK. Returns CH_EIO for a failed send and CH_ECAP when the
// builder refused, each with ALERT_INTERNAL_ERROR (srv_out.h).
int srv_send_certificate_request(handshake_state *h, const selection *sel);

// Reads the client's Certificate (RFC 9846 §4.5.1), the first message
// after the server's Finished in a handshake that asked.
//
// A message that carries a list verifies it. On the host arm
// webpki_verify_client_chain judges the chain against
// cfg.srv.client_anchors at the session's instant, and h->leaf then holds
// the leaf's key. On the device arm srv_client_device_verify_chain checks
// the list against the pins and the CA key, and ch_srv_cfg.client_leaf then holds
// the leaf's key. On CH_OK the session holds what matched, its index and
// the hash of the leaf's SubjectPublicKeyInfo, cfg.peer_chain holds the
// path when the caller of a TRUST=webpki object gave a buffer, *presented
// is 1, and the message is in the transcript.
//
// A message with an empty list is the client's answer that it has no
// certificate. Under CH_CLIENT_AUTH_OPTIONAL it returns CH_OK with
// *presented 0 and the message in the transcript, and the client's
// Finished comes next. Under CH_CLIENT_AUTH_REQUIRED it returns CH_EAUTH
// with ALERT_CERTIFICATE_REQUIRED (RFC 9846 §6.2).
//
// Returns CH_EPROTO with ALERT_UNEXPECTED_MESSAGE for any other message,
// with ALERT_ILLEGAL_PARAMETER for a certificate_request_context that is
// not the empty one this server sent, and with ALERT_DECODE_ERROR for a
// list that does not fill the message. A chain the arm's check refuses
// returns that check's code and alert (webpki.h,
// srv_client_auth_device.h). hsr_next_msg's failures pass
// through, CH_ECAP with ALERT_INTERNAL_ERROR. On every error the
// transcript is as it was and *presented holds nothing the caller may
// read.
int srv_read_client_certificate(handshake_state *h, int *presented);

// Reads the client's CertificateVerify (RFC 9846 §4.5.2), the message
// after a Certificate that carried a list, and verifies its signature
// under the leaf's key over the transcript through that Certificate.
//
// Requires a srv_read_client_certificate that returned CH_OK with
// *presented 1 in the same handshake, and nothing added to the transcript
// since.
//
// On CH_OK the message is in the transcript and the session records that
// its client presented a certificate, which ch_client_auth reports once
// the session is connected (session_report.h).
//
// Returns CH_EPROTO with ALERT_UNEXPECTED_MESSAGE for any other message
// and with ALERT_DECODE_ERROR for a body that does not parse. Returns
// CH_EAUTH with ALERT_HANDSHAKE_FAILURE for a scheme this server did not
// list for CertificateVerify, with ALERT_ILLEGAL_PARAMETER for a scheme
// the leaf's key cannot produce, and with ALERT_DECRYPT_ERROR for a
// signature that does not verify. On every error the transcript is as it
// was.
int srv_read_client_certificate_verify(handshake_state *h);

#endif // CH_ROLE_SERVER
#endif
