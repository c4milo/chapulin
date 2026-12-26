// The callbacks that receive what the connections of an SSL_CTX do, and the
// text of an alert. ssl.h includes this header, and a program includes
// ssl.h.
//
// chapulin reports a session's state, its alerts and no step of its
// handshake (session_report.h). So the layer calls the info callback at
// four events, and it calls neither the message callback nor the key log
// callback: it has no record and no secret to give them. A client calls
// the new-session callback with each ticket.
#ifndef OPENSSL_SSL_CTX_EVENTS_H
#define OPENSSL_SSL_CTX_EVENTS_H

#include <stddef.h>

#include <openssl/macros.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// A callback that gets what each connection of the context does.
// chapulin reports no step of a handshake, so the layer calls it at
// four events alone, and never with SSL_CB_LOOP or SSL_CB_EXIT:
//  - SSL_CB_HANDSHAKE_START, with val 1, when the handshake starts;
//  - SSL_CB_HANDSHAKE_DONE, with val 1, when it is complete;
//  - SSL_CB_READ_ALERT when the peer's alert was read, and
//    SSL_CB_WRITE_ALERT when this side chose one. val is the alert's
//    level in its second byte, 1 for a warning and 2 for a fatal alert,
//    and its description in its first (RFC 9846 section 6).
#define SSL_ST_CONNECT 0x1000
#define SSL_ST_ACCEPT 0x2000
#define SSL_CB_LOOP 0x01
#define SSL_CB_EXIT 0x02
#define SSL_CB_READ 0x04
#define SSL_CB_WRITE 0x08
#define SSL_CB_ALERT 0x4000
#define SSL_CB_READ_ALERT (SSL_CB_ALERT | SSL_CB_READ)
#define SSL_CB_WRITE_ALERT (SSL_CB_ALERT | SSL_CB_WRITE)
#define SSL_CB_ACCEPT_LOOP (SSL_ST_ACCEPT | SSL_CB_LOOP)
#define SSL_CB_ACCEPT_EXIT (SSL_ST_ACCEPT | SSL_CB_EXIT)
#define SSL_CB_CONNECT_LOOP (SSL_ST_CONNECT | SSL_CB_LOOP)
#define SSL_CB_CONNECT_EXIT (SSL_ST_CONNECT | SSL_CB_EXIT)
#define SSL_CB_HANDSHAKE_START 0x10
#define SSL_CB_HANDSHAKE_DONE 0x20
void SSL_CTX_set_info_callback(SSL_CTX *ctx, void (*cb)(const SSL *ssl, int type, int val));

// The text of an info callback's val: the level of the alert in its
// second byte, "warning", "fatal" or "unknown", and the description in
// its first, such as "unknown CA". Each text is OpenSSL's, and a
// description OpenSSL has no text for, such as TLS 1.3's
// certificate_required, reads "unknown".
const char *SSL_alert_type_string_long(int value);
const char *SSL_alert_desc_string_long(int value);

// The message callback. OpenSSL calls it with each record's header and
// each handshake message. chapulin hands the layer neither, so the layer
// keeps the callback and its argument and never calls them. A program
// that traces a handshake with it sees no line.
void SSL_CTX_set_msg_callback(SSL_CTX *ctx,
                              void (*cb)(int write_p, int version, int content_type,
                                         const void *buf, size_t len, SSL *ssl, void *arg));
#define SSL_CTX_set_msg_callback_arg(ctx, arg)                                                     \
    SSL_CTX_ctrl((ctx), SSL_CTRL_SET_MSG_CALLBACK_ARG, 0, (arg))

// The key log callback. OpenSSL calls it with each secret of a
// handshake, as a line of the NSS key log format. chapulin gives its
// caller no secret outside a KEYLOG=on object (docs/decisions.md 44),
// and the layer's object is not one. So the layer keeps the callback and
// never calls it, and a program that names SSLKEYLOGFILE writes no line.
typedef void (*SSL_CTX_keylog_cb_func)(const SSL *ssl, const char *line);
void SSL_CTX_set_keylog_callback(SSL_CTX *ctx, SSL_CTX_keylog_cb_func cb);
SSL_CTX_keylog_cb_func SSL_CTX_get_keylog_callback(const SSL_CTX *ctx);

// The new-session callback. A client of the context whose cache mode
// holds SSL_SESS_CACHE_CLIENT calls it with the session of each ticket
// it receives, inside the SSL_read or SSL_peek that read the ticket. The
// session holds a reference for the callback: a callback that keeps it
// returns 1, and one that returns 0 gives the reference back. A server
// never calls it: chapulin's server keeps no session, since each ticket
// holds its own (openssl/ssl_ctx.h, "Sessions").
void SSL_CTX_sess_set_new_cb(SSL_CTX *ctx, int (*new_session_cb)(SSL *ssl, SSL_SESSION *sess));

#ifdef __cplusplus
}
#endif
#endif
