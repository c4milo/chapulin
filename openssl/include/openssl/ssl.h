// OpenSSL's libssl API on chapulin (docs/openssl.md): a program written
// against <openssl/ssl.h> for OpenSSL 3 or 4 compiles against this
// header and runs TLS 1.3 on chapulin's client and server.
//
// The layer adds no TLS rule. It moves bytes between the program's BIOs
// and chapulin's calls, and turns chapulin's results into OpenSSL's. A
// call the layer has no part of is not declared here, so a program that
// makes it fails to compile, and configuration.h names each family that
// is left out. A call that stays and cannot do what the program asks
// fails, and none does less than it says (docs/decisions.md 256).
#ifndef OPENSSL_SSL_H
#define OPENSSL_SSL_H

#include <openssl/bio.h>
#include <openssl/configuration.h>
#include <openssl/crypto.h>
#include <openssl/e_os2.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl3.h>
#include <openssl/ssl_ctx.h>
#include <openssl/ssl_ctx_events.h>
#include <openssl/ssl_ctx_identity.h>
#include <openssl/sslerr.h>
#include <openssl/tls1.h>
#include <openssl/types.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OPENSSL_INIT_NO_LOAD_SSL_STRINGS 0x00100000L
#define OPENSSL_INIT_LOAD_SSL_STRINGS 0x00200000L
// The layer needs no start. Returns 1 for every opts value.
int OPENSSL_init_ssl(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings);
#define SSL_library_init() OPENSSL_init_ssl(0, NULL)
#define SSL_load_error_strings()                                                                   \
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL)
#define OpenSSL_add_ssl_algorithms() SSL_library_init()
#define SSLeay_add_ssl_algorithms() SSL_library_init()

// Makes one connection's object from ctx, with one reference, or returns
// NULL with an error queued. It holds the session, its buffers and a
// reference to ctx, in one block of memory. It has no role and no BIO
// yet.
SSL *SSL_new(SSL_CTX *ctx);
// Drops one reference. The last one wipes the session's keys, frees its
// BIOs and frees the object. It sends nothing: SSL_shutdown sends this
// side's close_notify.
void SSL_free(SSL *ssl);
int SSL_up_ref(SSL *s);
SSL_CTX *SSL_get_SSL_CTX(const SSL *ssl);

// The BIOs an SSL reads and writes through. SSL_set_bio takes the
// caller's reference to each, one reference for a BIO that serves both
// directions, and frees the BIOs it replaces. SSL_set_fd makes a socket
// BIO over fd with BIO_NOCLOSE, so the program closes fd. Each returns 1,
// or 0 with an error queued.
void SSL_set_bio(SSL *s, BIO *rbio, BIO *wbio);
void SSL_set0_rbio(SSL *s, BIO *rbio);
void SSL_set0_wbio(SSL *s, BIO *wbio);
BIO *SSL_get_rbio(const SSL *s);
BIO *SSL_get_wbio(const SSL *s);
int SSL_set_fd(SSL *s, int fd);
int SSL_set_rfd(SSL *s, int fd);
int SSL_set_wfd(SSL *s, int fd);
// The descriptor of the read BIO, or of the write BIO, or -1 when that
// BIO has none.
int SSL_get_fd(const SSL *s);
int SSL_get_rfd(const SSL *s);
int SSL_get_wfd(const SSL *s);

long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg);
uint64_t SSL_set_options(SSL *s, uint64_t op);
uint64_t SSL_clear_options(SSL *s, uint64_t op);
uint64_t SSL_get_options(const SSL *s);
// The read_ahead that SSL_new took from the context (ssl_ctx.h).
int SSL_get_read_ahead(const SSL *s);
#define SSL_set_mode(ssl, op) SSL_ctrl((ssl), SSL_CTRL_MODE, (op), NULL)
#define SSL_clear_mode(ssl, op) SSL_ctrl((ssl), SSL_CTRL_CLEAR_MODE, (op), NULL)
#define SSL_get_mode(ssl) SSL_ctrl((ssl), SSL_CTRL_MODE, 0, NULL)
#define SSL_set_min_proto_version(s, version)                                                      \
    SSL_ctrl(s, SSL_CTRL_SET_MIN_PROTO_VERSION, version, NULL)
#define SSL_set_max_proto_version(s, version)                                                      \
    SSL_ctrl(s, SSL_CTRL_SET_MAX_PROTO_VERSION, version, NULL)
#define SSL_get_min_proto_version(s) SSL_ctrl(s, SSL_CTRL_GET_MIN_PROTO_VERSION, 0, NULL)
#define SSL_get_max_proto_version(s) SSL_ctrl(s, SSL_CTRL_GET_MAX_PROTO_VERSION, 0, NULL)
// This connection's groups, with ssl_ctx.h's rules, before its handshake
// starts.
#define SSL_set1_groups_list(s, str) SSL_ctrl(s, SSL_CTRL_SET_GROUPS_LIST, 0, (char *)(str))
#define SSL_set1_curves_list SSL_set1_groups_list
// Refused, as SSL_CTX_set1_sigalgs_list is (ssl_ctx.h).
#define SSL_set1_sigalgs_list(s, str) SSL_ctrl(s, SSL_CTRL_SET_SIGALGS_LIST, 0, (char *)(str))

// This connection's verification mode, with ssl_ctx.h's rules.
void SSL_set_verify(SSL *s, int mode, SSL_verify_cb callback);
int SSL_get_verify_mode(const SSL *s);

// The name a client checks the server's certificate against. chapulin
// checks one DNS name, so each call sets that one name and returns 1,
// or returns 0 for a name SSL_set_tlsext_host_name refuses (tls1.h).
// The calls that add a second name, and SSL_set1_ipaddr, return 0:
// chapulin verifies no second name and no IP address. The 4.x line
// names the call SSL_set1_dnsname and keeps SSL_set1_host.
//
// A connection's names, its ALPN list and its suite list are fixed once
// its handshake starts: chapulin holds pointers to the ones the layer
// checked. From then on SSL_set1_host, SSL_set1_dnsname,
// SSL_set_tlsext_host_name and SSL_set_ciphersuites return 0, and
// SSL_set_alpn_protos returns 1, its answer for a list it did not set.
#if CH_OPENSSL_API >= 4
int SSL_set1_dnsname(SSL *s, const char *dnsname);
int SSL_add1_dnsname(SSL *s, const char *dnsname);
int SSL_set1_ipaddr(SSL *s, const char *ipaddr);
#endif
#if CH_OPENSSL_API < 4
int SSL_set1_host(SSL *s, const char *host);
int SSL_add1_host(SSL *s, const char *host);
#elif !defined(OPENSSL_NO_DEPRECATED_4_0)
OSSL_DEPRECATEDIN_4_0 int SSL_set1_host(SSL *s, const char *host);
OSSL_DEPRECATEDIN_4_0 int SSL_add1_host(SSL *s, const char *host);
#endif
// The name the server's certificate matched, once a client's handshake
// is complete, and NULL before that and on a server.
const char *SSL_get0_peername(SSL *s);

// This connection's ALPN list, with SSL_CTX_set_alpn_protos' rules and
// results. SSL_get0_alpn_selected points *data at the protocol the
// handshake selected, with its length in *len, or sets NULL and 0 when
// it selected none.
int SSL_set_alpn_protos(SSL *ssl, const unsigned char *protos, unsigned int protos_len);
void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *len);

// Selects a protocol from two lists in wire form, each name behind one
// byte of its length. It is the selection OpenSSL's guide gives an ALPN
// callback: server is the callback's own list, in its order of
// preference, and client is the list the callback was given.
//  - OPENSSL_NPN_NEGOTIATED: *out and *outlen are the first name of
//    server that client holds, and *out points into server.
//  - OPENSSL_NPN_NO_OVERLAP: no name is on both lists. *out and *outlen
//    are the first name of client, or NULL and 0 where client holds no
//    whole first name of one byte or more.
// A name whose length byte runs past its list ends that list.
int SSL_select_next_proto(unsigned char **out, unsigned char *outlen, const unsigned char *server,
                          unsigned int server_len, const unsigned char *client,
                          unsigned int client_len);
#define OPENSSL_NPN_UNSUPPORTED 0
#define OPENSSL_NPN_NEGOTIATED 1
#define OPENSSL_NPN_NO_OVERLAP 2
#if CH_OPENSSL_API >= 4
void SSL_get0_alpn_protos(SSL *ssl, const unsigned char **protos, unsigned int *protos_len);
#endif
int SSL_set_ciphersuites(SSL *s, const char *str);

// The role. A context of TLS_client_method or TLS_server_method gives
// each SSL its role. One of TLS_method takes it from these calls, or
// from SSL_connect or SSL_accept.
void SSL_set_connect_state(SSL *s);
void SSL_set_accept_state(SSL *s);
int SSL_is_server(const SSL *s);

// Runs the handshake as far as the BIOs carry it. SSL_connect is a
// client's, SSL_accept a server's, and SSL_do_handshake that of the role
// already set.
//
// Returns 1 once the handshake is complete. Returns 0 or less otherwise,
// and SSL_get_error says why. SSL_ERROR_WANT_READ and
// SSL_ERROR_WANT_WRITE mean the BIO would block: the program waits for
// the socket and makes the same call again. Any other error leaves the
// session dead, with the error queued and, where chapulin's failure
// chose a fatal alert, that alert written to the write BIO.
//
// The first call checks the configuration, and refuses before a byte is
// sent what ssl_ctx.h lists: a server that asks for a client
// certificate, no version left, a client with no roots or no name, and a
// server with no identity.
int SSL_connect(SSL *ssl);
int SSL_accept(SSL *ssl);
int SSL_do_handshake(SSL *s);
// 1 while the handshake is not complete, and 0 after.
int SSL_in_init(const SSL *s);
int SSL_is_init_finished(const SSL *s);
#define SSL_in_connect_init(a) (SSL_in_init(a) && !SSL_is_server(a))
#define SSL_in_accept_init(a) (SSL_in_init(a) && SSL_is_server(a))

// Reads up to num bytes of application data into buf. SSL_read returns
// the count, 1 or more, and SSL_read_ex returns 1 with the count in
// *readbytes. Each returns 0 or less when it read none, and
// SSL_get_error says why: SSL_ERROR_ZERO_RETURN for the peer's
// close_notify, a WANT value for a BIO that would block, or an error. A
// call on a session whose handshake has not run runs it first.
//
// One call returns bytes of one record at most. chapulin opens each
// record where the layer read it, and the call copies its plaintext to
// buf once. SSL_peek leaves the bytes for the next read. SSL_pending is
// the plaintext of the open record that no call has returned yet, and
// SSL_has_pending is 1 while the layer holds that or any byte it read
// from the BIO. Unless the context's read-ahead is set, the layer reads
// one record at a time, so a record that it has not opened stays in the
// BIO (openssl/ssl_ctx.h).
//
// An input that ends with no close_notify is an error, SSL_ERROR_SSL
// with SSL_R_UNEXPECTED_EOF_WHILE_READING: somebody may have cut the
// connection (RFC 9846 §6.1).
int SSL_read(SSL *ssl, void *buf, int num);
int SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes);
int SSL_peek(SSL *ssl, void *buf, int num);
int SSL_peek_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes);
int SSL_pending(const SSL *s);
int SSL_has_pending(const SSL *s);

// Writes num bytes of application data. SSL_write returns the count and
// SSL_write_ex returns 1 with the count in *written. Each returns 0 or
// less when it could not, and SSL_get_error says why.
//
// The call copies the bytes into the layer's buffer once, in pieces of
// up to 16 KiB, and chapulin seals each piece where it lies as one
// record. It returns once the write BIO has taken every record, so num
// is what it returns. Under SSL_MODE_ENABLE_PARTIAL_WRITE it returns
// the bytes whose records the BIO took.
//
// After a WANT result the program makes the call again with the same
// bytes and the same num: the layer holds records of some of them. A
// call with fewer bytes fails with SSL_R_BAD_WRITE_RETRY.
int SSL_write(SSL *ssl, const void *buf, int num);
int SSL_write_ex(SSL *s, const void *buf, size_t num, size_t *written);

// Closes this side's direction: writes this side's close_notify. Returns
// 1 when the peer's close_notify has arrived too, and 0 when it has
// not. A program that wants the peer's calls SSL_read until it returns
// 0 with SSL_ERROR_ZERO_RETURN before it calls SSL_shutdown. chapulin
// wipes the session's keys with this side's close_notify, so the layer
// reads nothing after it: a second SSL_shutdown that still lacks the
// peer's close_notify returns -1, and so does a read. Returns -1 with a
// WANT value when a BIO would block, and -1 with an error queued while
// the handshake still runs.
int SSL_shutdown(SSL *s);
#define SSL_SENT_SHUTDOWN 1
#define SSL_RECEIVED_SHUTDOWN 2
int SSL_get_shutdown(const SSL *ssl);

// Why the last call on s returned ret_code. Call it on the thread that
// made the call, before any other call on s.
#define SSL_ERROR_NONE 0
#define SSL_ERROR_SSL 1
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define SSL_ERROR_WANT_X509_LOOKUP 4
#define SSL_ERROR_SYSCALL 5
#define SSL_ERROR_ZERO_RETURN 6
#define SSL_ERROR_WANT_CONNECT 7
#define SSL_ERROR_WANT_ACCEPT 8
int SSL_get_error(const SSL *s, int ret_code);
#define SSL_NOTHING 1
#define SSL_WRITING 2
#define SSL_READING 3
int SSL_want(const SSL *s);
#define SSL_want_nothing(s) (SSL_want(s) == SSL_NOTHING)
#define SSL_want_read(s) (SSL_want(s) == SSL_READING)
#define SSL_want_write(s) (SSL_want(s) == SSL_WRITING)

// How far the connection is, in OpenSSL's words: "before SSL
// initialization" before the first handshake call, "SSL negotiation
// finished successfully" once the handshake is complete, and "error"
// after a failure. chapulin reports no step of a handshake, so inside one
// the text is "unknown state".
const char *SSL_state_string_long(const SSL *s);

// A program's own pointers in a connection, by CRYPTO_set_ex_data's and
// CRYPTO_get_ex_data's rules (openssl/crypto.h): idx 0 with no
// registration, and an index SSL_get_ex_new_index registered.
#define SSL_get_ex_new_index(l, p, newf, dupf, freef)                                              \
    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL, l, p, newf, dupf, freef)
int SSL_set_ex_data(SSL *ssl, int idx, void *data);
void *SSL_get_ex_data(const SSL *ssl, int idx);
#define SSL_set_app_data(s, arg) (SSL_set_ex_data(s, 0, (char *)(arg)))
#define SSL_get_app_data(s) (SSL_get_ex_data(s, 0))

// The index at which a verify callback's X509_STORE_CTX holds the SSL it
// verifies for (openssl/x509_vfy.h). The first call registers it, and
// each call gives the same index.
int SSL_get_ex_data_X509_STORE_CTX_idx(void);

// NULL: chapulin compresses nothing.
const COMP_METHOD *SSL_get_current_compression(const SSL *s);

// X509_V_OK once a client's handshake verified the server. Before that
// and after a failure a client answers a failure: the nearest
// X509_V_ERR_ value where chapulin refused the server's chain or name
// (x509_vfy.h), and X509_V_ERR_UNSPECIFIED otherwise. A server answers
// X509_V_OK, as OpenSSL does for a peer that sent no certificate, but
// after a handshake that failed because chapulin refused its client's
// chain: then it answers the nearest X509_V_ERR_ value.
long SSL_get_verify_result(const SSL *ssl);

// What the handshake selected. Each answers once the handshake is
// complete.
const char *SSL_get_version(const SSL *s);
int SSL_version(const SSL *ssl);
const SSL_CIPHER *SSL_get_current_cipher(const SSL *s);
const char *SSL_CIPHER_get_name(const SSL_CIPHER *c);
const char *SSL_CIPHER_standard_name(const SSL_CIPHER *c);
const char *SSL_CIPHER_get_version(const SSL_CIPHER *c);
int SSL_CIPHER_get_bits(const SSL_CIPHER *c, int *alg_bits);
uint32_t SSL_CIPHER_get_id(const SSL_CIPHER *c);
uint16_t SSL_CIPHER_get_protocol_id(const SSL_CIPHER *c);
#define SSL_get_cipher(s) SSL_CIPHER_get_name(SSL_get_current_cipher(s))
#define SSL_get_cipher_name(s) SSL_CIPHER_get_name(SSL_get_current_cipher(s))
#define SSL_get_cipher_bits(s, np) SSL_CIPHER_get_bits(SSL_get_current_cipher(s), np)
#define SSL_get_cipher_version(s) SSL_CIPHER_get_version(SSL_get_current_cipher(s))
// The group the key exchange ran, as OpenSSL numbers it: NID_X25519,
// NID_X9_62_prime256v1 or NID_secp521r1, or TLSEXT_nid_unknown with the
// group's code point in its low 16 bits for X25519MLKEM768 and
// MLKEM1024, which have no NID. NID_undef (0) before the key exchange.
#define SSL_get_negotiated_group(s) SSL_ctrl(s, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, NULL)
// The name of that group, as OpenSSL 3.6.5 and 4.0.3 give it: x25519,
// secp256r1, secp521r1, X25519MLKEM768 or MLKEM1024. Returns NULL, with
// no error queued, where SSL_get_negotiated_group returns NID_undef, and
// for a NULL s. OpenSSL's program stops for an SSL before its handshake.
const char *SSL_get0_group_name(SSL *s);

// Resumption, over chapulin's tickets. A client's SSL_SESSION holds one
// ticket and the instant it arrived. SSL_get1_session returns the
// newest ticket of this connection with a reference for the caller, or
// NULL when none has arrived: a server sends its ticket after the
// handshake, so a client reads once before it asks. SSL_set_session
// gives a new client SSL a ticket to offer, and returns 1. A ticket the
// server declines gives a full handshake, and SSL_session_reused says
// which one ran. A session of a context with other roots or another
// name is refused when the handshake starts. As OpenSSL's, a client
// offers no session that a resumed handshake used under
// SSL_SESS_CACHE_CLIENT, or whose connection failed, or was freed after
// its handshake with no close_notify sent.
SSL_SESSION *SSL_get1_session(SSL *ssl);
int SSL_set_session(SSL *to, SSL_SESSION *session);
int SSL_SESSION_up_ref(SSL_SESSION *ses);
void SSL_SESSION_free(SSL_SESSION *ses);
int SSL_session_reused(const SSL *s);

// The session of the newest ticket this connection received. Else the
// one SSL_set_session gave, until a handshake completes that did not
// resume it. Else NULL, where OpenSSL gives a new session with no
// ticket. It gives the caller no reference: the session lives as long
// as the SSL holds it.
SSL_SESSION *SSL_get_session(const SSL *ssl);
#define SSL_get0_session SSL_get_session

// How long a program's cache may keep the session, in seconds: the
// timeout of the client's context when the ticket arrived, or 7200 for
// a timeout of 0, as in OpenSSL. A new context's is 604800. No call
// reads it: chapulin offers no ticket past its lifetime.
long SSL_SESSION_get_timeout(const SSL_SESSION *s);
// 1 where a client may offer the session: no failure of its connection
// marked it, and a resumed handshake under SSL_SESS_CACHE_CLIENT did not
// use it. A session of the layer is a ticket's, and a server's
// connection gives none.
int SSL_SESSION_is_resumable(const SSL_SESSION *s);

// A session as bytes, which a program keeps and reads back in another
// connection or another process (docs/openssl.md, "Session export").
// The bytes are the layer's own format, which OpenSSL does not read,
// and they hold the ticket's PSK: a program keeps them as it keeps a
// key.
//  - i2d_SSL_SESSION returns the length of in's bytes, or 0 for a NULL
//    session, with an error queued where it fails. Where pp is not NULL
//    it writes them at *pp and moves *pp past them. Where *pp is NULL it
//    writes them into a buffer it allocates, which *pp then names and the
//    program frees with OPENSSL_free.
//  - d2i_SSL_SESSION reads one session from the length bytes at *pp,
//    moves *pp past it and returns it with one reference. It reads no
//    byte past the session's own length. Where a is not NULL it frees
//    *a and writes the session there. It returns NULL with an error
//    queued for bytes that this layer did not write, a ticket whose
//    fields no chapulin ticket holds, and a certificate that chapulin's
//    readers refuse. The bytes carry no mark of a session that the
//    client offers no more, as OpenSSL's carry none.
int i2d_SSL_SESSION(const SSL_SESSION *in, unsigned char **pp);
SSL_SESSION *d2i_SSL_SESSION(SSL_SESSION **a, const unsigned char **pp, long length);

// Early data (RFC 9846 section 4.3.10). chapulin's client sends none, and
// its server takes none. So a session's ticket allows none: the first
// call returns 0 for every session, which tells a program to send no
// early data. SSL_write_early_data returns 0 with ERR_R_UNSUPPORTED
// queued and sends nothing. SSL_get_early_data_status returns
// SSL_EARLY_DATA_NOT_SENT.
#define SSL_EARLY_DATA_NOT_SENT 0
#define SSL_EARLY_DATA_REJECTED 1
#define SSL_EARLY_DATA_ACCEPTED 2
uint32_t SSL_SESSION_get_max_early_data(const SSL_SESSION *s);
int SSL_write_early_data(SSL *s, const void *buf, size_t num, size_t *written);
int SSL_get_early_data_status(const SSL *s);

// The peer's certificate, once the handshake is complete: the leaf of
// the chain that chapulin verified. For a client it is the server's. For
// a server with SSL_VERIFY_PEER it is the client's, where the client
// presented one (ssl_ctx.h, "Verification"). A client's connection that
// a ticket resumed gives the certificate of the handshake that gave the
// ticket, where the program made its session after that handshake
// completed. Each call returns NULL for a server that asked for no
// certificate or whose client presented none, for a connection that is
// not complete, and for one a ticket resumed whose session holds no
// certificate.
//  - SSL_get0_peer_certificate returns the SSL's own reference, which
//    lives as long as the SSL.
//  - SSL_get1_peer_certificate adds a reference for the caller, which
//    X509_free gives up.
X509 *SSL_get0_peer_certificate(const SSL *s);
X509 *SSL_get1_peer_certificate(const SSL *s);
#define SSL_get_peer_certificate SSL_get1_peer_certificate

// The connection's own certificate: the first certificate of the chain
// of the connection's identity. That is the chain that the context
// loaded with its key (SSL_CTX_use_certificate_chain_file and
// SSL_CTX_use_PrivateKey_file, ssl_ctx_identity.h), or the identity that
// SSL_use_PrivateKey_file made for the connection. It belongs to the
// identity: take a reference with X509_up_ref to keep it. Returns NULL
// for an identity that holds no such chain. It also returns NULL for a
// context that holds chains of two kinds of key or of three, because
// chapulin does not report which one a handshake signed with
// (docs/openssl.md, "A certificate's serial number and a server's own
// certificate").
X509 *SSL_get_certificate(const SSL *ssl);
// The key of that certificate, as an EVP_PKEY (openssl/evp.h) that the
// identity owns: the program does not free it. It holds no number of the
// key, and a program reads its type and compares its parameters with
// another key's, as curl does. SSL_CTX_use_PrivateKey refuses it. Returns
// NULL where SSL_get_certificate gives NULL.
EVP_PKEY *SSL_get_privatekey(const SSL *ssl);
// A key for one connection, as libpq loads a client's key
// (docs/openssl.md, "A client that presents a certificate").
//  - SSL_use_PrivateKey_file gives the connection an identity of its
//    own: a copy of the chain that the context loaded with no key, and
//    the key of file. It returns 0 with an error queued for a context
//    that holds no such chain, for a handshake that has started, and for
//    a key that is not the chain's, and the connection stays as it was.
//  - SSL_check_private_key answers for the connection's own identity,
//    or else for its context, as SSL_CTX_check_private_key does.
int SSL_use_PrivateKey_file(SSL *ssl, const char *file, int type);
int SSL_check_private_key(const SSL *ctx);

// The certificates of the path that chapulin verified for the peer, the
// leaf first: each one's signature and dates verified, up to
// the one a root of the context signed. The root is not among them:
// chapulin holds a root's name and key, and no certificate of it. So
// SSL_get0_verified_chain is one entry shorter than OpenSSL's, and
// SSL_get_peer_cert_chain lacks any certificate the peer sent after
// the path. Each returns the SSL's own stack, which the caller never
// frees, or NULL where SSL_get0_peer_certificate returns NULL. A
// certificate that the caller takes off the stack with sk_X509_pop
// (openssl/x509.h) is the caller's to free, as with OpenSSL.
STACK_OF(X509) * SSL_get_peer_cert_chain(const SSL *s);
STACK_OF(X509) * SSL_get0_verified_chain(const SSL *s);

#ifdef __cplusplus
}
#endif
#endif
