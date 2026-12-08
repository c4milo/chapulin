// The identity that the connections of an SSL_CTX present: a chain of
// certificates and its key, and the security level of the context. ssl.h
// includes this header, and a program includes ssl.h.
#ifndef OPENSSL_SSL_CTX_IDENTITY_H
#define OPENSSL_SSL_CTX_IDENTITY_H

#include <openssl/types.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif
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
// x509, the certificates of chain after it and privatekey as one
// identity of the kind of x509's key, as the four calls above make it
// (docs/openssl.md, "Keys and certificates from memory"). chain is NULL
// or a stack of X509, and the context copies each certificate's DER:
// the program frees x509, privatekey and chain. A chain that waits for
// its key of another kind waits on. Returns 1. Returns 0 with an error
// queued and every identity as it was:
//  - SSL_R_EE_KEY_TOO_SMALL and SSL_R_CA_KEY_TOO_SMALL under the level
//    above;
//  - SSL_R_PRIVATE_KEY_MISMATCH for a key that is not x509's, and for
//    a certificate of a key that chapulin signs with none of, since the
//    layer reads no private key of that kind;
//  - SSL_R_NOT_REPLACING_CERTIFICATE where override is 0 and the context
//    holds an identity of that kind, or a chain of that kind waits;
//  - ERR_R_PASSED_NULL_PARAMETER for a NULL x509 or privatekey, which
//    OpenSSL takes as the certificate's own key, and ERR_R_UNSUPPORTED
//    for a key that holds no private key, as SSL_CTX_use_PrivateKey does.
int SSL_CTX_use_cert_and_key(SSL_CTX *ctx, X509 *x509, EVP_PKEY *privatekey, STACK_OF(X509) * chain,
                             int override);
// OpenSSL's security level of the context's connections, which SSL_new
// copies. The layer checks each certificate a context presents at level
// 2 at every level, and chapulin checks each peer's keys at that level
// too (docs/openssl.md, "Security levels"). A level of 2 or less makes no
// change. A connection whose level is higher fails its handshake before
// it sends a byte, with SSL_R_INVALID_CONFIG.
void SSL_CTX_set_security_level(SSL_CTX *ctx, int level);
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

#ifdef __cplusplus
}
#endif
#endif
