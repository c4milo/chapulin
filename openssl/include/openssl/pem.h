// The PEM reads (RFC 7468): DH parameters, certificates, a bundle of
// certificates and revocation lists, and a private key, in a BIO or in a
// file a program opened. The layer has one write, of a certificate.
//
// Each read takes text up to the end of the first block whose label it
// reads, by the line rules of OpenSSL 3's PEM_read_bio_ex. It reads each
// block before that one whole, decodes its base64 and drops it, and fails
// where one does not decode, as OpenSSL does. It stops after the block's
// end line, so the next read of the same BIO finds the next block. The
// block's text must be base64 with no header line: the layer reads no
// block under a password, and cb and u are unread. A read takes 16 MiB of
// text at most. Where x is not NULL, the call frees *x and writes the
// new object there. Each returns NULL with an error queued: reason
// PEM_R_NO_START_LINE for a text that ends before such a block, and
// another reason for a block the read refuses and an allocation that
// fails.
#ifndef OPENSSL_PEM_H
#define OPENSSL_PEM_H

#include <stdio.h>

#include <openssl/bio.h>
#include <openssl/dh.h>
#include <openssl/e_os2.h>
#include <openssl/macros.h>
#include <openssl/pemerr.h>
#include <openssl/types.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PEM_STRING_X509_OLD "X509 CERTIFICATE"
#define PEM_STRING_X509 "CERTIFICATE"
#define PEM_STRING_X509_TRUSTED "TRUSTED CERTIFICATE"
#define PEM_STRING_X509_CRL "X509 CRL"
#define PEM_STRING_DHPARAMS "DH PARAMETERS"
#define PEM_STRING_PUBLIC "PUBLIC KEY"
#define PEM_STRING_RSA "RSA PRIVATE KEY"
#define PEM_STRING_PKCS8 "ENCRYPTED PRIVATE KEY"
#define PEM_STRING_PKCS8INF "PRIVATE KEY"
#define PEM_STRING_ECPARAMETERS "EC PARAMETERS"
#define PEM_STRING_ECPRIVATEKEY "EC PRIVATE KEY"

// A certificate: a block of the label PEM_STRING_X509 or
// PEM_STRING_X509_OLD, whose bytes are one certificate that chapulin's
// readers take (openssl/x509.h). The AUX read takes a block of the label
// PEM_STRING_X509_TRUSTED too, and refuses it: the layer keeps no trust
// settings.
X509 *PEM_read_bio_X509(BIO *out, X509 **x, pem_password_cb *cb, void *u);
X509 *PEM_read_bio_X509_AUX(BIO *out, X509 **x, pem_password_cb *cb, void *u);

// A certificate as one block of the label PEM_STRING_X509, written to a
// BIO: its begin line, its DER in base64 on lines of 64 characters, and
// its end line. The layer hands the BIO the whole text in one write.
// Returns 1. Returns 0 with an error queued for a NULL out or x and when
// the allocation fails. Returns 0 where the BIO does not take the whole
// text, with the error that the BIO queued: it may then hold a part.
int PEM_write_bio_X509(BIO *out, const X509 *x);

// The certificates and the revocation lists of a text, such as a bundle
// of roots in memory (docs/openssl.md, "Roots from memory"). The read
// takes every block up to the end of the text, by the rules above, and
// fills entries as OpenSSL's PEM_X509_INFO_read_bio does:
//  - A block of the label PEM_STRING_X509 or PEM_STRING_X509_OLD gives
//    an entry's certificate (openssl/x509.h), and a block of the label
//    PEM_STRING_X509_CRL its list. A block of a field that the entry
//    holds already starts the next entry.
//  - A block of another label is decoded and dropped.
// The read refuses three kinds of block that OpenSSL takes: a block whose
// label holds "PRIVATE KEY", because the layer reads no key here; a block
// of the label PEM_STRING_X509_TRUSTED, because it keeps no trust
// settings; and a list that chapulin's server does not apply. It appends
// the entries to sk, or to a new stack where sk is NULL, and returns
// that stack, which holds no new entry for a text with no such block.
// It returns NULL with an error queued where a block does not read or
// the read refuses one. The entries it added are then freed and out of
// sk, and sk holds what it held. OpenSSL then also frees the entries
// that sk held, and leaves them in sk.
STACK_OF(X509_INFO) *
    PEM_X509_INFO_read_bio(BIO *bp, STACK_OF(X509_INFO) * sk, pem_password_cb *cb, void *u);

// A private key (docs/openssl.md, "Keys and certificates from memory"):
// a block of the label PEM_STRING_PKCS8INF, a PKCS #8 PrivateKeyInfo
// (RFC 5958), or of the label PEM_STRING_ECPRIVATEKEY, a SEC 1
// ECPrivateKey (RFC 5915), whose key chapulin signs with
// (openssl/evp.h). Before it, the read skips the blocks of a
// certificate, a trusted certificate, a revocation list and a public key,
// as OpenSSL skips them in a file that holds a certificate and its key.
// It refuses the text at a block of any other label, where OpenSSL skips
// some and refuses others: PEM_STRING_ECPARAMETERS, which OpenSSL
// refuses too; PEM_STRING_RSA, a PKCS #1 RSAPrivateKey, because chapulin
// reads RSA keys in PKCS #8 alone; and PEM_STRING_PKCS8, a key under a
// password. It reads a key of another algorithm, such as P-384 or
// Ed25519, and refuses it.
EVP_PKEY *PEM_read_bio_PrivateKey(BIO *out, EVP_PKEY **x, pem_password_cb *cb, void *u);

#ifndef OPENSSL_NO_DEPRECATED_3_0
// DH parameters: a block of the label PEM_STRING_DHPARAMS, whose bytes
// are one DER SEQUENCE. The read returns a new DH object, which keeps
// nothing of the block. OpenSSL also takes an X9.42 block, which the
// layer reads as a block of another label.
OSSL_DEPRECATEDIN_3_0 DH *PEM_read_bio_DHparams(BIO *out, DH **x, pem_password_cb *cb, void *u);

// The same read from a file the program opened. It reads with getc.
OSSL_DEPRECATEDIN_3_0 DH *PEM_read_DHparams(FILE *out, DH **x, pem_password_cb *cb, void *u);
#endif

#ifdef __cplusplus
}
#endif
#endif
