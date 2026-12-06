// SSL_CTX: the configuration that many connections share. ssl.h includes
// this header, and a program includes ssl.h.
//
// A program sets a context up, makes each SSL from it, and changes the
// context no more once it has made one: an SSL reads its context's
// trust, identity and lists where they lie, and copies none of them.
#ifndef OPENSSL_SSL_CTX_H
#define OPENSSL_SSL_CTX_H

#include <openssl/macros.h>
#include <openssl/types.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

// The three methods. TLS 1.3 is the one version each speaks. A context
// of TLS_method makes clients and servers, and each SSL takes its role
// from SSL_connect, SSL_accept, SSL_set_connect_state or
// SSL_set_accept_state. The 4.x line removed the methods of one fixed
// version, and this layer has none in either line.
const SSL_METHOD *TLS_method(void);
const SSL_METHOD *TLS_client_method(void);
const SSL_METHOD *TLS_server_method(void);
#define SSLv23_method TLS_method
#define SSLv23_client_method TLS_client_method
#define SSLv23_server_method TLS_server_method

// Makes a context with one reference, or returns NULL with an error
// queued. It draws the keys a server's retry cookie and its tickets
// need from the operating system.
SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
// Drops one reference. The last one wipes the context's keys and frees
// it. Each SSL holds a reference, so a context outlives its connections.
void SSL_CTX_free(SSL_CTX *ctx);
int SSL_CTX_up_ref(SSL_CTX *ctx);
#if CH_OPENSSL_API >= 4
int SSL_CTX_is_server(const SSL_CTX *c);
#endif

// What SSL_CTX_ctrl and SSL_ctrl take as cmd. A program calls the macros
// below. A cmd outside this list returns 0.
#define SSL_CTRL_SET_MSG_CALLBACK_ARG 16
#define SSL_CTRL_MODE 33
#define SSL_CTRL_GET_READ_AHEAD 40
#define SSL_CTRL_SET_READ_AHEAD 41
#define SSL_CTRL_SET_SESS_CACHE_SIZE 42
#define SSL_CTRL_GET_SESS_CACHE_SIZE 43
#define SSL_CTRL_SET_SESS_CACHE_MODE 44
#define SSL_CTRL_GET_SESS_CACHE_MODE 45
#define SSL_CTRL_SET_TLSEXT_HOSTNAME 55
#define SSL_CTRL_CLEAR_MODE 78
#define SSL_CTRL_SET_MIN_PROTO_VERSION 123
#define SSL_CTRL_SET_MAX_PROTO_VERSION 124
#define SSL_CTRL_GET_MIN_PROTO_VERSION 130
#define SSL_CTRL_GET_MAX_PROTO_VERSION 131
#ifndef OPENSSL_NO_DEPRECATED_3_0
#define SSL_CTRL_SET_TMP_DH 3
#endif
#define SSL_CTRL_EXTRA_CHAIN_CERT 14
#define SSL_CTRL_CHAIN 88
#define SSL_CTRL_CHAIN_CERT 89
#define SSL_CTRL_SET_GROUPS_LIST 92
#define SSL_CTRL_SET_CURVES_LIST SSL_CTRL_SET_GROUPS_LIST
#define SSL_CTRL_SET_SIGALGS_LIST 98
#define SSL_CTRL_GET_NEGOTIATED_GROUP 134
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);

// The groups a server may select, OpenSSL's names between colons, such
// as "X25519:prime256v1". The names are X25519MLKEM768, MLKEM1024,
// X25519, and secp256r1, P-256 or prime256v1, in any case. A name with
// '?' before it that the layer does not know is dropped. chapulin's
// server selects among the groups in its own order: MLKEM1024,
// X25519MLKEM768, X25519, then P-256 (docs/openssl.md, "Groups"). A
// connection copies the context's list when SSL_new makes it. A client's
// handshake with a list fails before it sends a byte: chapulin's client
// offers its own groups. Returns 1, and 0 with an error queued for any
// other name, for a list of no group the layer knows, and for OpenSSL
// 3.5's '*', '-' and '/'.
#define SSL_CTX_set1_groups_list(ctx, s) SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, (char *)(s))
#define SSL_CTX_set1_curves_list SSL_CTX_set1_groups_list

// The signature schemes a side offers and takes. chapulin's are fixed:
// its client offers the schemes its chain walk verifies, and its server
// signs with the scheme its identity's key has (docs/webpki.md). So each
// returns 0 with ERR_R_UNSUPPORTED queued, for every list, and the
// context or the connection stays as it was.
#define SSL_CTX_set1_sigalgs_list(ctx, s)                                                          \
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SIGALGS_LIST, 0, (char *)(s))

#ifndef OPENSSL_NO_DEPRECATED_3_0
// The DH parameters of the DHE key exchange of TLS 1.2 and older. TLS 1.3
// reads none, in OpenSSL as here, so the layer keeps nothing of dh and no
// connection changes. Returns 1, and 0 with an error queued for a NULL dh.
#define SSL_CTX_set_tmp_dh(ctx, dh) SSL_CTX_ctrl(ctx, SSL_CTRL_SET_TMP_DH, 0, (char *)(dh))
#endif

// The version bounds. 0 is no bound. TLS 1.3 is the one version, so a
// floor at or under TLS1_3_VERSION and a ceiling at or over it return 1,
// and any other bound returns 0 with an error queued: the layer cannot
// serve it. The 4.x line refuses SSL3_VERSION as a floor, as OpenSSL 4
// does.
#define SSL_CTX_set_min_proto_version(ctx, version)                                                \
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, version, NULL)
#define SSL_CTX_set_max_proto_version(ctx, version)                                                \
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, version, NULL)
#define SSL_CTX_get_min_proto_version(ctx)                                                         \
    SSL_CTX_ctrl(ctx, SSL_CTRL_GET_MIN_PROTO_VERSION, 0, NULL)
#define SSL_CTX_get_max_proto_version(ctx)                                                         \
    SSL_CTX_ctrl(ctx, SSL_CTRL_GET_MAX_PROTO_VERSION, 0, NULL)

// The options. The layer keeps every bit a program sets and reads five:
//  - SSL_OP_CLEANSE_PLAINTEXT makes SSL_free wipe the SSL's two buffers,
//    which hold the plaintext of the last records. chapulin wipes the
//    session's keys in every case.
//  - SSL_OP_NO_TLSv1_3 leaves no version, so every handshake fails.
//  - SSL_OP_NO_TICKET makes a server issue no ticket and a client keep
//    none.
//  - SSL_OP_SERVER_PREFERENCE and SSL_OP_NO_RENEGOTIATION name what
//    chapulin always does: a server selects by its own order, and
//    nothing renegotiates.
// SSL_OP_IGNORE_UNEXPECTED_EOF is kept and changes nothing: an input
// that ends with no close_notify stays an error, because the layer does
// not check less than chapulin does (docs/decisions.md 256). No other
// bit changes what the layer does.
#define SSL_OP_BIT(n) ((uint64_t)1 << (uint64_t)n)
#define SSL_OP_NO_EXTENDED_MASTER_SECRET SSL_OP_BIT(0)
#define SSL_OP_CLEANSE_PLAINTEXT SSL_OP_BIT(1)
#define SSL_OP_LEGACY_SERVER_CONNECT SSL_OP_BIT(2)
#define SSL_OP_ENABLE_KTLS SSL_OP_BIT(3)
#define SSL_OP_TLSEXT_PADDING SSL_OP_BIT(4)
#define SSL_OP_SAFARI_ECDHE_ECDSA_BUG SSL_OP_BIT(6)
#define SSL_OP_IGNORE_UNEXPECTED_EOF SSL_OP_BIT(7)
#define SSL_OP_ALLOW_CLIENT_RENEGOTIATION SSL_OP_BIT(8)
#define SSL_OP_DISABLE_TLSEXT_CA_NAMES SSL_OP_BIT(9)
#define SSL_OP_ALLOW_NO_DHE_KEX SSL_OP_BIT(10)
#define SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS SSL_OP_BIT(11)
#define SSL_OP_NO_QUERY_MTU SSL_OP_BIT(12)
#define SSL_OP_COOKIE_EXCHANGE SSL_OP_BIT(13)
#define SSL_OP_NO_TICKET SSL_OP_BIT(14)
#define SSL_OP_CISCO_ANYCONNECT SSL_OP_BIT(15)
#define SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION SSL_OP_BIT(16)
#define SSL_OP_NO_COMPRESSION SSL_OP_BIT(17)
#define SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION SSL_OP_BIT(18)
#define SSL_OP_NO_ENCRYPT_THEN_MAC SSL_OP_BIT(19)
#define SSL_OP_ENABLE_MIDDLEBOX_COMPAT SSL_OP_BIT(20)
#define SSL_OP_PRIORITIZE_CHACHA SSL_OP_BIT(21)
#define SSL_OP_SERVER_PREFERENCE SSL_OP_BIT(22)
#define SSL_OP_CIPHER_SERVER_PREFERENCE SSL_OP_SERVER_PREFERENCE
#define SSL_OP_TLS_ROLLBACK_BUG SSL_OP_BIT(23)
#define SSL_OP_NO_ANTI_REPLAY SSL_OP_BIT(24)
#define SSL_OP_NO_SSLv3 SSL_OP_BIT(25)
#define SSL_OP_NO_TLSv1 SSL_OP_BIT(26)
#define SSL_OP_NO_TLSv1_2 SSL_OP_BIT(27)
#define SSL_OP_NO_TLSv1_1 SSL_OP_BIT(28)
#define SSL_OP_NO_TLSv1_3 SSL_OP_BIT(29)
#define SSL_OP_NO_RENEGOTIATION SSL_OP_BIT(30)
#define SSL_OP_CRYPTOPRO_TLSEXT_BUG SSL_OP_BIT(31)
#define SSL_OP_NO_SSL_MASK                                                                         \
    (SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2 | SSL_OP_NO_TLSv1_3)
#define SSL_OP_ALL                                                                                 \
    (SSL_OP_CRYPTOPRO_TLSEXT_BUG | SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS | SSL_OP_TLSEXT_PADDING |    \
     SSL_OP_SAFARI_ECDHE_ECDSA_BUG)
// Options of older releases, which OpenSSL 3 keeps as 0.
#define SSL_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG 0x0
#define SSL_OP_SINGLE_ECDH_USE 0x0
#define SSL_OP_SINGLE_DH_USE 0x0
#define SSL_OP_NO_SSLv2 0x0

// Each sets or clears bits and returns the bits now set.
uint64_t SSL_CTX_set_options(SSL_CTX *ctx, uint64_t op);
uint64_t SSL_CTX_clear_options(SSL_CTX *ctx, uint64_t op);
uint64_t SSL_CTX_get_options(const SSL_CTX *ctx);

// The modes of SSL_write and SSL_read. SSL_MODE_ENABLE_PARTIAL_WRITE
// lets SSL_write return after it sent some of its bytes.
// SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER lets a write that is made again
// name another buffer with the same bytes. SSL_MODE_AUTO_RETRY, which is
// on in a new context as in OpenSSL, makes a blocking read go on past a
// record that carried no data. The layer keeps the other bits unread.
#define SSL_MODE_ENABLE_PARTIAL_WRITE 0x00000001U
#define SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER 0x00000002U
#define SSL_MODE_AUTO_RETRY 0x00000004U
#define SSL_MODE_NO_AUTO_CHAIN 0x00000008U
#define SSL_MODE_RELEASE_BUFFERS 0x00000010U
#define SSL_MODE_SEND_FALLBACK_SCSV 0x00000080U
#define SSL_CTX_set_mode(ctx, op) SSL_CTX_ctrl((ctx), SSL_CTRL_MODE, (op), NULL)
#define SSL_CTX_clear_mode(ctx, op) SSL_CTX_ctrl((ctx), SSL_CTRL_CLEAR_MODE, (op), NULL)
#define SSL_CTX_get_mode(ctx) SSL_CTX_ctrl((ctx), SSL_CTRL_MODE, 0, NULL)

// How a connection reads its input. A new SSL takes the context's
// read_ahead. With it clear, the default, the connection reads one record
// at a time, as OpenSSL does, so a record it has not opened stays in the
// BIO. With it set, the connection reads what the BIO gives into a room
// of its own length, 17 KiB. OpenSSL reads ahead into a buffer of the
// length set, and the layer keeps nothing of the length.
#define SSL_CTX_get_read_ahead(ctx) SSL_CTX_ctrl(ctx, SSL_CTRL_GET_READ_AHEAD, 0, NULL)
#define SSL_CTX_set_read_ahead(ctx, m) SSL_CTX_ctrl(ctx, SSL_CTRL_SET_READ_AHEAD, m, NULL)
void SSL_CTX_set_default_read_buffer_len(SSL_CTX *ctx, size_t len);

// Verification. A client checks the server's chain against the
// context's roots, and the server's name, in every handshake. A server
// with SSL_VERIFY_PEER asks its client for a certificate and checks the
// client's chain against the same roots (docs/decisions.md 257).
//
// The layer differs from OpenSSL here, and each difference refuses
// where OpenSSL would go on (docs/openssl.md, "Verification"):
//  - A client verifies under every mode. chapulin has no client that
//    does not, so SSL_VERIFY_NONE, which is the mode of a new context,
//    changes no verdict: a chain or a name that does not verify fails
//    the handshake, and a client with no root or no name fails
//    SSL_connect before it sends a byte.
//  - A client's callback hears one verdict, chapulin's, in one call, and
//    can only refuse. For a server that chapulin verified,
//    preverify_ok is 1 and the error is X509_V_OK. A callback that
//    answers 0 fails the connection: the client sends the fatal alert
//    certificate_unknown, and SSL_get_verify_result gives the error the
//    callback set, or X509_V_ERR_UNSPECIFIED. For a server that chapulin
//    refused, preverify_ok is 0, the error is the verdict, and the
//    answer changes nothing: the session is dead before the call.
//    chapulin gives no certificate, so x509_ctx holds the error alone
//    (x509_vfy.h).
//  - A server with SSL_VERIFY_PEER needs a root, as a client does: one
//    with none fails SSL_accept before it reads a byte. With
//    SSL_VERIFY_FAIL_IF_NO_PEER_CERT a client that presents no
//    certificate fails the handshake, and without it that client
//    connects and SSL_get0_peer_certificate gives NULL. A certificate
//    that a client presents is verified under both: the chain, the dates
//    and the clientAuth purpose, which the leaf must name
//    (docs/openssl.md, "Client certificates"). SSL_VERIFY_CLIENT_ONCE
//    changes nothing, because TLS 1.3 has no second handshake.
//    SSL_VERIFY_POST_HANDSHAKE fails SSL_accept: chapulin's server asks
//    inside the handshake alone.
//  - A server's callback hears one verdict too, in one call. For a
//    client whose certificate chapulin verified, preverify_ok is 1, and
//    an answer of 0 fails the connection. For one that chapulin refused,
//    preverify_ok is 0 and the answer changes nothing. For a client that
//    presented no certificate the callback is not called.
//  - A server that asked issues no ticket to a client that presented a
//    certificate, and with SSL_VERIFY_FAIL_IF_NO_PEER_CERT it resumes no
//    ticket, so each such connection verifies the certificate anew.
#define SSL_VERIFY_NONE 0x00
#define SSL_VERIFY_PEER 0x01
#define SSL_VERIFY_FAIL_IF_NO_PEER_CERT 0x02
#define SSL_VERIFY_CLIENT_ONCE 0x04
#define SSL_VERIFY_POST_HANDSHAKE 0x08
typedef int (*SSL_verify_cb)(int preverify_ok, X509_STORE_CTX *x509_ctx);
void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb callback);
int SSL_CTX_get_verify_mode(const SSL_CTX *ctx);
// A client's consent to a server's request for a certificate after the
// handshake. OpenSSL's client then sends the post_handshake_auth
// extension (RFC 9846 section 4.3.6). chapulin's client sends it in no
// case, so a server never asks it after the handshake, and the layer
// keeps nothing of val.
void SSL_CTX_set_post_handshake_auth(SSL_CTX *ctx, int val);

// The roots a client trusts. Each call reads PEM certificates and adds
// them to the context's store, and returns 1, or 0 with an error queued
// and the roots as they were. Each refuses once a session started on the
// store (openssl/x509_vfy.h).
//  - SSL_CTX_load_verify_file reads one bundle file.
//  - SSL_CTX_load_verify_dir reads every regular file of a directory.
//    It needs no hashed names, and it skips a file that holds no
//    certificate.
//  - SSL_CTX_load_verify_locations reads CAfile, then CApath. Either
//    may be NULL, and not both.
//  - SSL_CTX_set_default_verify_paths reads the file SSL_CERT_FILE names
//    and the directory SSL_CERT_DIR names, or else the first system
//    bundle it finds (docs/openssl.md lists the paths). It returns 1
//    when it read one root or more.
int SSL_CTX_load_verify_file(SSL_CTX *ctx, const char *CAfile);
int SSL_CTX_load_verify_dir(SSL_CTX *ctx, const char *CApath);
int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *CAfile, const char *CApath);
int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx);
// The context's store, which holds the roots above (openssl/x509_vfy.h).
// SSL_CTX_new makes one. SSL_CTX_get_cert_store gives it with no new
// reference. SSL_CTX_set_cert_store frees the context's store and takes
// the program's reference to store in its place, and
// SSL_CTX_set1_cert_store takes a reference of its own. A session reads
// the store its context holds when its handshake starts, and keeps a
// reference to it. After SSL_CTX_set_cert_store took NULL, the context
// holds no store: it loads no root, and a session that needs one fails.
X509_STORE *SSL_CTX_get_cert_store(const SSL_CTX *ctx);
void SSL_CTX_set_cert_store(SSL_CTX *ctx, X509_STORE *store);
void SSL_CTX_set1_cert_store(SSL_CTX *ctx, X509_STORE *store);

// The names of the CAs whose client certificates a server takes, which
// OpenSSL sends in its CertificateRequest. chapulin's request names no
// CA, so the layer keeps the list and sends none of it: a client that
// holds several certificates cannot choose one by its issuer. The roots
// above are what a client's certificate is verified against.
//  - SSL_load_client_CA_file reads one PEM bundle and returns the
//    subject of each certificate in it, each name once. The caller owns
//    the list, and frees it with sk_X509_NAME_pop_free and
//    X509_NAME_free (openssl/x509.h) or gives it to the call below. It
//    returns NULL with an error queued for a file that cannot be read or
//    that chapulin does not take as a bundle of certificates.
//  - SSL_CTX_set_client_CA_list gives name_list to the context, which
//    frees it with itself, and frees the list it held before.
//  - SSL_CTX_get_client_CA_list returns the context's own list, which
//    the caller never frees: a list of no name for a new context, and
//    NULL after SSL_CTX_set_client_CA_list took NULL.
//  - SSL_CTX_add_client_CA puts a copy of x's subject behind the last
//    name, in a new list where the context holds none. It adds a name
//    that the list holds already, and the subject of a certificate that
//    is no CA's, as OpenSSL does. The program still frees x. It returns
//    1, or 0: with no error queued for a NULL x, and with one when an
//    allocation fails.
STACK_OF(X509_NAME) * SSL_load_client_CA_file(const char *file);
void SSL_CTX_set_client_CA_list(SSL_CTX *ctx, STACK_OF(X509_NAME) * name_list);
STACK_OF(X509_NAME) * SSL_CTX_get_client_CA_list(const SSL_CTX *s);
int SSL_CTX_add_client_CA(SSL_CTX *ctx, X509 *x);

// A server's identity. Load the chain first, and then its key.
//  - SSL_CTX_use_certificate_chain_file reads a PEM file of one
//    certificate or more, the server's own first. It replaces a chain
//    that waits for its key.
//  - SSL_CTX_use_certificate_file reads the same file. type is
//    SSL_FILETYPE_PEM.
//  - SSL_CTX_use_PrivateKey_file reads the PEM key of the chain loaded
//    last: ECDSA P-256, RSA of 2048 to 4096 bits, or ML-DSA-87. chapulin
//    checks that the key is the certificate's, so a key of another
//    certificate returns 0. A context holds one identity for each of
//    the three, and a second chain and key of one kind replace the
//    first.
// Each returns 1, or 0 with an error queued. SSL_FILETYPE_ASN1 returns
// 0: the layer reads PEM. A key with a password returns 0 too. So does a
// chain whose first certificate chapulin's readers do not take
// (x509_fields.h), because the context makes its X509 from it.
#define SSL_FILETYPE_PEM X509_FILETYPE_PEM
#define SSL_FILETYPE_ASN1 X509_FILETYPE_ASN1
int SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *file);
int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *file, int type);
int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type);
// 1 when the context holds an identity, whose key SSL_CTX_use_PrivateKey_file
// checked against its certificate. 0, with an error queued, when it holds none.
int SSL_CTX_check_private_key(const SSL_CTX *ctx);

// The same identity from objects that a program read from memory
// (docs/openssl.md, "Keys and certificates from memory"). A chain waits
// for its key, as a chain that SSL_CTX_use_certificate_chain_file read
// does.
//  - SSL_CTX_use_certificate makes x a chain of one that waits, in place
//    of one that waited. The context holds a reference to x, and
//    SSL_get_certificate gives x once the key arrived. OpenSSL keeps the
//    chain that the context held for that kind of key. The layer starts
//    a new one.
//  - SSL_CTX_clear_chain_certs drops every certificate of the chain that
//    waits but its first. SSL_CTRL_CHAIN takes no stack.
//  - SSL_CTX_add0_chain_cert puts x at the end of the chain that waits,
//    and frees x on success. SSL_CTX_add1_chain_cert does the same and
//    leaves the program's reference to x.
//  - SSL_CTX_use_PrivateKey takes pkey as the key of the chain that
//    waits, as SSL_CTX_use_PrivateKey_file takes a file's key, and
//    copies it: the program still frees pkey. OpenSSL takes a key before
//    its certificate, and the layer refuses it. It also refuses a key
//    that holds no private key with ERR_R_UNSUPPORTED: X509_get_pubkey's
//    key, and SSL_get_privatekey's (openssl/ssl.h). OpenSSL takes a public
//    key that matches the certificate, and fails at the first signature.
// Each returns 1, or 0 with an error queued: SSL_R_NO_CERTIFICATE_ASSIGNED
// where no chain waits, and SSL_R_PRIVATE_KEY_MISMATCH for a key that is
// not the certificate's. A chain holds 255 certificates at most.
//
// Each certificate of a chain meets OpenSSL's default security level, 2,
// as SSL_CTX_use_certificate_chain_file's do too: an RSA key of 2048
// bits or more, or another key of an algorithm that chapulin's reader
// takes (x509_fields.h, ch_x509_public_key_check). A key under that
// returns 0 with SSL_R_EE_KEY_TOO_SMALL for the first certificate, and
// with SSL_R_CA_KEY_TOO_SMALL for the others. The layer has no other
// level.
int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *x);
int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *pkey);
#define SSL_CTX_set0_chain(ctx, sk) SSL_CTX_ctrl(ctx, SSL_CTRL_CHAIN, 0, (char *)(sk))
#define SSL_CTX_clear_chain_certs(ctx) SSL_CTX_set0_chain(ctx, NULL)
#define SSL_CTX_add0_chain_cert(ctx, x509) SSL_CTX_ctrl(ctx, SSL_CTRL_CHAIN_CERT, 0, (char *)(x509))
#define SSL_CTX_add1_chain_cert(ctx, x509) SSL_CTX_ctrl(ctx, SSL_CTRL_CHAIN_CERT, 1, (char *)(x509))
// OpenSSL sends an extra chain certificate behind each leaf of the
// context that has no chain of its own. The layer keeps no such list:
// the call returns 0 with ERR_R_UNSUPPORTED queued, for a NULL x509 too,
// and the program keeps x509 (docs/decisions.md 286).
// SSL_CTX_add0_chain_cert gives a chain its certificates.
#define SSL_CTX_add_extra_chain_cert(ctx, x509)                                                    \
    SSL_CTX_ctrl(ctx, SSL_CTRL_EXTRA_CHAIN_CERT, 0, (char *)(x509))

// The callback that gives the password of a key file, and the argument
// it gets. The layer reads no key under a password, so it keeps both and
// calls neither: SSL_CTX_use_PrivateKey_file returns 0 for such a key.
void SSL_CTX_set_default_passwd_cb(SSL_CTX *ctx, pem_password_cb *cb);
void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX *ctx, void *u);

// The protocols a client offers through ALPN (RFC 7301), in the order it
// prefers them: protos holds each name behind one byte of its length.
// Returns 0 when the layer took the list, and 1 when it did not, as
// OpenSSL returns them. chapulin offers at most 8 names of at most 32
// bytes, and no name twice, so a list outside that returns 1. A
// protos_len of 0 offers none.
//
// A server with no ALPN callback takes the same list: it selects the
// first of its own names that the client offers. OpenSSL's server reads
// no such list.
int SSL_CTX_set_alpn_protos(SSL_CTX *ctx, const unsigned char *protos, unsigned int protos_len);

// A server's choice from the list a client offered. The server calls cb
// once in a handshake, when the client offers a list: in holds the
// client's names, each behind one byte of its length, inlen bytes in
// all, and arg is the pointer given here. cb answers:
//  - SSL_TLSEXT_ERR_OK with *out and *outlen one name. The layer keeps a
//    copy. chapulin sends the name where the client offered it, and
//    fails the handshake with internal_error where the client did not,
//    or where the name is longer than 32 bytes. OpenSSL sends what cb
//    selected.
//  - SSL_TLSEXT_ERR_NOACK for no protocol.
//  - Any other value to end the handshake with no_application_protocol.
// A context with a cb selects by it alone, and its list above is not
// read. cb must not call a function of the SSL's handshake.
typedef int (*SSL_CTX_alpn_select_cb_func)(SSL *ssl, const unsigned char **out,
                                           unsigned char *outlen, const unsigned char *in,
                                           unsigned int inlen, void *arg);
void SSL_CTX_set_alpn_select_cb(SSL_CTX *ctx, SSL_CTX_alpn_select_cb_func cb, void *arg);
#if CH_OPENSSL_API >= 4
void SSL_CTX_get0_alpn_protos(SSL_CTX *ctx, const unsigned char **protos, unsigned int *protos_len);
#endif

// The TLS 1.3 cipher suites, as names with ':' between them, in the
// order the program prefers: TLS_AES_256_GCM_SHA384,
// TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256. Returns 1, or
// 0 with an error queued for a name outside those three, a name twice,
// or an empty list. A CPU where chapulin runs no AES-GCM refuses a list
// that names an AES-GCM suite when the handshake starts.
int SSL_CTX_set_ciphersuites(SSL_CTX *ctx, const char *str);
// The cipher list of TLS 1.2 and older. The layer runs no such version,
// so the list selects nothing. Returns 1 for a list that is not empty,
// and 0 for NULL or an empty one.
int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *str);

// Sessions. A client that sets SSL_SESS_CACHE_CLIENT keeps the ticket
// each connection receives, for SSL_get1_session. A server resumes from
// the tickets it issues, with no cache: each ticket holds its session,
// sealed under the context's ticket key. So the cache size and the
// session id context are kept and change nothing.
#define SSL_SESS_CACHE_OFF 0x0000
#define SSL_SESS_CACHE_CLIENT 0x0001
#define SSL_SESS_CACHE_SERVER 0x0002
#define SSL_SESS_CACHE_BOTH (SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER)
#define SSL_SESS_CACHE_NO_AUTO_CLEAR 0x0080
#define SSL_SESS_CACHE_NO_INTERNAL_LOOKUP 0x0100
#define SSL_SESS_CACHE_NO_INTERNAL_STORE 0x0200
#define SSL_SESS_CACHE_NO_INTERNAL                                                                 \
    (SSL_SESS_CACHE_NO_INTERNAL_LOOKUP | SSL_SESS_CACHE_NO_INTERNAL_STORE)
#define SSL_SESSION_CACHE_MAX_SIZE_DEFAULT (1024 * 20)
#define SSL_MAX_SID_CTX_LENGTH 32
#define SSL_CTX_set_session_cache_mode(ctx, m)                                                     \
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE, m, NULL)
#define SSL_CTX_get_session_cache_mode(ctx) SSL_CTX_ctrl(ctx, SSL_CTRL_GET_SESS_CACHE_MODE, 0, NULL)
#define SSL_CTX_sess_set_cache_size(ctx, t) SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_SIZE, t, NULL)
#define SSL_CTX_sess_get_cache_size(ctx) SSL_CTX_ctrl(ctx, SSL_CTRL_GET_SESS_CACHE_SIZE, 0, NULL)
// Returns 1, or 0 with an error queued for more than
// SSL_MAX_SID_CTX_LENGTH bytes.
int SSL_CTX_set_session_id_context(SSL_CTX *ctx, const unsigned char *sid_ctx,
                                   unsigned int sid_ctx_len);

// How long a server's session may resume, in seconds. Returns the value
// before the call. A new context holds 604800, chapulin's ticket
// lifetime of 7 days. chapulin issues tickets of that one lifetime, so a
// server whose program asks for less issues no ticket: every handshake
// is then a full one, and no session resumes longer than the program
// allowed.
long SSL_CTX_set_timeout(SSL_CTX *ctx, long t);
long SSL_CTX_get_timeout(const SSL_CTX *ctx);

// How many tickets a server sends after a handshake. chapulin sends
// one. 0 sends none, and any other count sends one. Returns 1.
int SSL_CTX_set_num_tickets(SSL_CTX *ctx, size_t num_tickets);
size_t SSL_CTX_get_num_tickets(const SSL_CTX *ctx);

// A program's own pointers in a context, by CRYPTO_set_ex_data's and
// CRYPTO_get_ex_data's rules (openssl/crypto.h).
#define SSL_CTX_get_ex_new_index(l, p, newf, dupf, freef)                                          \
    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL_CTX, l, p, newf, dupf, freef)
int SSL_CTX_set_ex_data(SSL_CTX *ssl, int idx, void *data);
void *SSL_CTX_get_ex_data(const SSL_CTX *ssl, int idx);
#define SSL_CTX_get_app_data(ctx) (SSL_CTX_get_ex_data(ctx, 0))
#define SSL_CTX_set_app_data(ctx, arg) (SSL_CTX_set_ex_data(ctx, 0, (char *)(arg)))

#ifdef __cplusplus
}
#endif
#endif
