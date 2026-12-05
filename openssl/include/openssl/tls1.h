// The TLS names libssl's API carries: the version bounds, the server
// name, the cipher suites' names and the exporter.
#ifndef OPENSSL_TLS1_H
#define OPENSSL_TLS1_H

#include <openssl/prov_ssl.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TLS_MAX_VERSION TLS1_3_VERSION
#define TLS_ANY_VERSION 0x10000

// The one NameType of the server_name extension (RFC 6066 §3), and the
// longest name the extension holds.
#define TLSEXT_NAMETYPE_host_name 0
#define TLSEXT_MAXLEN_host_name 255

// What SSL_get_negotiated_group sets beside the code point of a group
// that has no NID (ssl.h).
#define TLSEXT_nid_unknown 0x1000000

// What an extension callback answers (SSL_CTX_set_alpn_select_cb).
#define SSL_TLSEXT_ERR_OK 0
#define SSL_TLSEXT_ERR_ALERT_WARNING 1
#define SSL_TLSEXT_ERR_ALERT_FATAL 2
#define SSL_TLSEXT_ERR_NOACK 3

// The three cipher suites of this layer, by their RFC 9846 names.
#define TLS1_3_RFC_AES_128_GCM_SHA256 "TLS_AES_128_GCM_SHA256"
#define TLS1_3_RFC_AES_256_GCM_SHA384 "TLS_AES_256_GCM_SHA384"
#define TLS1_3_RFC_CHACHA20_POLY1305_SHA256 "TLS_CHACHA20_POLY1305_SHA256"

// The name a client sends as server_name. Returns 1, or 0 for a name of
// 0 bytes or more than 253. A NULL name sends none. chapulin judges the
// name's shape when the handshake starts: SSL_connect fails before it
// sends a byte for a name with a byte outside letters, digits, '.' and
// '-', with an empty label, or for an IP address.
//
// A client that verifies needs one name, and chapulin sends the name it
// verifies. So where the program gives SSL_set1_host no name, the layer
// verifies this one, and where it gives both they must be equal
// (docs/openssl.md, "Verification").
#define SSL_set_tlsext_host_name(s, name)                                                          \
    SSL_ctrl(s, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, (void *)name)

// On a server, the server_name the client sent, once the handshake has
// read it, and NULL when it sent none or one longer than 255 bytes. On a
// client, the name the program set. type is TLSEXT_NAMETYPE_host_name.
const char *SSL_get_servername(const SSL *s, int type);
// TLSEXT_NAMETYPE_host_name when SSL_get_servername has a name, else -1.
int SSL_get_servername_type(const SSL *s);

// The type of key that signed the peer's CertificateVerify, as OpenSSL
// numbers it (openssl/evp.h): EVP_PKEY_EC for an ECDSA signature of
// either curve, and EVP_PKEY_RSA_PSS for an RSA-PSS one. Returns 1 and
// writes *pnid once the handshake is complete and chapulin verified that
// signature (session_report.h, ch_peer_scheme). Returns 0, writes nothing
// and queues no error where the peer signed nothing: before the
// handshake, after one that failed, in a session that a ticket resumed,
// on a server whose client sent no certificate, and for a NULL s. A NULL
// pnid returns 0, where OpenSSL's program stops.
int SSL_get_peer_signature_type_nid(const SSL *s, int *pnid);

// The exporter of RFC 9846 §7.5: writes olen bytes bound to label and
// context. Returns 1, or 0 with an error queued when the session is not
// connected or chapulin refuses the call: a label of 0 bytes or more than
// 32, or an olen of 0 or more than 255. TLS 1.3 gives no way to tell an
// empty context from none, so use_context changes nothing.
int SSL_export_keying_material(SSL *s, unsigned char *out, size_t olen, const char *label,
                               size_t llen, const unsigned char *context, size_t contextlen,
                               int use_context);

#ifdef __cplusplus
}
#endif
#endif
