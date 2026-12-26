// The calls the ssl_ files of the layer make of each other. A program
// sees none of them.
#ifndef CHAPULIN_OPENSSL_SSL_CALLS_H
#define CHAPULIN_OPENSSL_SSL_CALLS_H

#include "ssl_types.h"

// What a move of bytes through a BIO answers (ssl_transport.c).
#define TRANSPORT_DONE 1      // the bytes moved
#define TRANSPORT_AGAIN 0     // the BIO would block: s->want and s->last_error say on what
#define TRANSPORT_END (-1)    // the input ended: the BIO read 0 bytes
#define TRANSPORT_FAILED (-2) // the BIO failed: the error is queued, s->last_error is set

// Writes every byte of s's output to its write BIO.
int transport_flush(SSL *s);
// Reads bytes from s's read BIO behind the input s holds, after it has
// moved that input to the front of its buffer.
int transport_fill(SSL *s);
// Puts len bytes behind the output s holds, for the next flush. Returns
// 0 when they do not fit.
int transport_queue(SSL *s, const uint8_t *bytes, size_t len);

// Fails the connected session of s with a fatal alert, which goes out
// behind the client's Finished as far as the BIO takes it now. The caller
// marks s failed with failure_refuse after it.
void failure_alert(SSL *s, uint8_t alert);
// Marks s failed for the reason an SSL_R_ value names, with detail for
// the error line, and returns 0 (ssl_failure.c). It moves no byte: a
// refusal on entry has sent nothing, and a caller that fails a connected
// session sends that session's alert first.
int failure_refuse(SSL *s, int reason, const char *detail);
// Marks s failed after chapulin's call returned rc and left the session
// dead: it queues the error the alerts name, and writes a client's
// verdict. Returns -1.
int failure_record(SSL *s, int rc);
// Marks s failed after its BIO failed or its input ended in the
// handshake. Returns -1.
int failure_transport(SSL *s, int moved);

// Calls the info callback of s's context, where it has one, with type
// and val (ssl_info.c, openssl/ssl_ctx.h).
void info_report(const SSL *s, int type, int val);
// The val of an alert for the info callback: its level, 1 for a warning
// and 2 for a fatal alert, and its description (RFC 9846 section 6).
#define INFO_ALERT_WARNING(description) ((1 << 8) | (description))
#define INFO_ALERT_FATAL(description) ((2 << 8) | (description))

// SSL_get_negotiated_group's answer for s (openssl/ssl.h, ssl_report.c).
long report_negotiated_group(const SSL *s);

// Checks s's settings and starts chapulin's session (ssl_config.c).
// Returns CONFIG_STARTED, or CONFIG_REFUSED after failure_refuse. A
// client whose context's store holds no root that ends a path gets
// CONFIG_WAITS on its first handshake call instead, with s->last_error
// SSL_ERROR_WANT_WRITE: OpenSSL reads its store only when the server's
// Certificate arrives, and a program may load its roots after its first
// SSL_connect returns, as curl does (docs/openssl.md). The next call
// starts the session or refuses it.
#define CONFIG_REFUSED 0
#define CONFIG_STARTED 1
#define CONFIG_WAITS 2
int config_start(SSL *s);

// Runs s's handshake as far as its BIOs carry it (ssl_handshake.c).
// Returns 1 once it is complete, and 0 or -1 otherwise with s->last_error
// set.
int handshake_run(SSL *s);

// The identity s presents (ssl_identity.c): the one SSL_use_PrivateKey_file
// made for s, or else its context's. SSL_get_privatekey gives a key object
// inside it, so the identity is not const where s is.
own_identity *ssl_identity(const SSL *s);
// Wipes and frees the identity SSL_use_PrivateKey_file made for s, where
// it made one (ssl_identity.c).
void ssl_identity_free(SSL *s);
// 1 for SSL_FILETYPE_PEM. 0 with an error queued for any other type: the
// layer reads a certificate from a PEM file alone (ssl_ctx.c).
int ssl_filetype_is_pem(int type);
// 1 for SSL_FILETYPE_PEM and SSL_FILETYPE_ASN1. 0 with an error queued for
// any other type, which OpenSSL refuses too (ssl_ctx.c).
int ssl_key_filetype_is_known(int type);

// Keeps a ticket chapulin handed over, as cfg.on_ticket (ssl_session.c).
void session_on_ticket(void *io, const ch_ticket *ticket);
// A session with one reference and no ticket, or NULL with an error
// queued (ssl_session.c).
SSL_SESSION *session_new(void);
// Makes the session of the ticket session_on_ticket kept last, once
// chapulin's call returned, and gives it to the context's new-session
// callback. Returns 1, or 0 with s failed after an allocation failed.
int session_announce(SSL *s);
// The session OpenSSL's s->session would be: the newest ticket's, else
// the one SSL_set_session gave, unless a handshake completed without
// resuming it. NULL where there is none.
SSL_SESSION *session_current(const SSL *s);
// Marks session_current's session not resumable, as OpenSSL marks a
// session whose connection sent or received a fatal alert, or was freed
// after its handshake with no close_notify sent.
void session_mark_not_resumable(SSL *s);
// Marks the offered session not resumable once a client's handshake
// resumed it under SSL_SESS_CACHE_CLIENT, as OpenSSL uses a TLS 1.3
// ticket once there.
void session_mark_resumed(SSL *s);

// Carries chapulin's question to the ALPN callback of the context of
// the SSL at io, as cfg.srv.choose_alpn (ssl_alpn.c). It keeps a copy of
// the name the callback selected in the SSL, and returns what srv_cfg.h
// asks: 0 with *choice the copy, 0 with *choice untouched for
// SSL_TLSEXT_ERR_NOACK, and 1 for any other answer.
int alpn_choose(void *io, const uint8_t *offered, size_t offered_len,
                const ch_alpn_protocol **choice);

// Keeps the certificates that the connected session of s verified, for
// SSL_get1_peer_certificate, and gives back the buffer they came in
// (ssl_peer.c): a client's server, or the client of a server that asked
// for a certificate. A client's session that a ticket resumed takes the
// certificates of the session the program offered. Returns 1. Returns 0
// where it could not keep them, after an allocation failed: it then
// failed the session with a fatal alert and marked s failed.
int peer_take(SSL *s);

// Tells the verify callback of s, where it has one, that chapulin
// refused the peer's certificate, with s->verify_result as the error
// (ssl_verify.c). The callback of s is the one SSL_set_verify or its
// context gave it, or else its store's. The callback's answer changes
// nothing.
void verify_report(SSL *s);
// Tells the verify callback of s, where it has one, that chapulin
// verified the peer, with the peer's certificate that peer_take kept.
// Returns 1 when s has no callback or the callback answers other than 0.
// For a 0 it fails the connected session with a fatal alert, writes the
// callback's verdict, marks s failed and returns 0.
int verify_accepts(SSL *s);

// The flags X509_STORE_set_flags and X509_VERIFY_PARAM_set_flags take.
#define STORE_FLAGS_TAKEN                                                                          \
    (X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL | X509_V_FLAG_TRUSTED_FIRST |               \
     X509_V_FLAG_PARTIAL_CHAIN)

// Frees the objects that X509_STORE_get0_objects made of xs, with their
// certificates and their lists (x509_store_objects.c).
void store_objects_free(X509_STORE *xs);

#endif
