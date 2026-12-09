// Certificates through OpenSSL's X509 calls (docs/openssl.md, "The
// peer's certificate"), and what libssl's headers take from x509.h: the
// file types of the calls that read a certificate or a key, and the
// verdicts of x509_vfy.h.
//
// An X509 is a copy of a certificate in DER: one that chapulin's session
// verified, or one that a program's text or bytes hold (openssl/pem.h and
// the two d2i calls below). The layer has no call that changes one.
// chapulin's readers find its fields (x509_fields.h): the layer reads no
// byte of it itself.
#ifndef OPENSSL_X509_H
#define OPENSSL_X509_H

#include <openssl/asn1.h>
#include <openssl/buffer.h>
#include <openssl/chapulin_line.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/safestack.h>
#include <openssl/types.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509err.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct X509_name_entry_st X509_NAME_ENTRY;
typedef struct X509_extension_st X509_EXTENSION;

// A stack of a certificate's extensions, which X509_get0_extensions
// gives. It belongs to its X509: a program reads it with the two macros
// below and frees nothing.
// clang-format off
SKM_DEFINE_STACK_OF_INTERNAL(X509_EXTENSION, X509_EXTENSION, X509_EXTENSION)
#define sk_X509_EXTENSION_num(sk) OPENSSL_sk_num(ossl_check_const_X509_EXTENSION_sk_type(sk))
#define sk_X509_EXTENSION_value(sk, idx) ((X509_EXTENSION *)OPENSSL_sk_value(ossl_check_const_X509_EXTENSION_sk_type(sk), (idx)))
// clang-format on

// A stack of certificates. A program makes one with sk_X509_new_null,
// and SSL_get_peer_cert_chain gives one that belongs to its connection
// (openssl/ssl.h): a program frees no stack that a connection gave.
//  - sk_X509_push puts a certificate behind the last. The stack then
//    holds the program's reference to it.
//  - sk_X509_pop takes the last certificate off and returns it, or NULL
//    for a stack of none. The program then frees that certificate, which
//    holds for a connection's stack too.
//  - sk_X509_free frees a stack and none of its certificates.
//    sk_X509_pop_free frees each certificate with freefunc first.
// clang-format off
SKM_DEFINE_STACK_OF_INTERNAL(X509, X509, X509)
#define sk_X509_num(sk) OPENSSL_sk_num(ossl_check_const_X509_sk_type(sk))
#define sk_X509_value(sk, idx) ((X509 *)OPENSSL_sk_value(ossl_check_const_X509_sk_type(sk), (idx)))
#if CH_OPENSSL_API >= 4
#define sk_X509_new_null() \
    ((STACK_OF(X509) *)OPENSSL_sk_set_thunks( \
        OPENSSL_sk_set_copy_thunks( \
            OPENSSL_sk_set_cmp_thunks( \
                OPENSSL_sk_new_null(), \
                sk_X509_cmpfunc_thunk), \
            sk_X509_copyfunc_thunk), \
        sk_X509_freefunc_thunk))
#else
#define sk_X509_new_null() ((STACK_OF(X509) *)OPENSSL_sk_new_null())
#endif
#define sk_X509_free(sk) OPENSSL_sk_free(ossl_check_X509_sk_type(sk))
#define sk_X509_push(sk, ptr) OPENSSL_sk_push(ossl_check_X509_sk_type(sk), ossl_check_X509_type(ptr))
#define sk_X509_pop(sk) ((X509 *)OPENSSL_sk_pop(ossl_check_X509_sk_type(sk)))
#if CH_OPENSSL_API >= 4
#define sk_X509_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_X509_sk_type(sk), ossl_check_X509_freefunc_type(freefunc))
#else
#define sk_X509_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_X509_sk_type(sk),ossl_check_X509_freefunc_type(freefunc))
#endif
// clang-format on

#define X509_FILETYPE_PEM 1
#define X509_FILETYPE_ASN1 2
#define X509_FILETYPE_DEFAULT 3

// An X509 counts its references. X509_up_ref adds one and returns 1.
// X509_free gives one up, frees the object with the last, and takes
// NULL.
int X509_up_ref(X509 *x);
void X509_free(X509 *a);

// The certificate in DER. Returns its length, or a negative value with
// an error queued.
//  - out NULL: the call writes nothing.
//  - *out NULL: the call allocates the bytes and points *out at them.
//    The caller frees them with OPENSSL_free.
//  - else: the call writes at *out, which holds that many bytes or more,
//    and moves *out past them.
int i2d_X509(const X509 *a, unsigned char **out);

// A certificate from DER that a program holds, as an X509 with one
// reference (docs/openssl.md, "Keys and certificates from memory").
// chapulin's readers must take the bytes as one certificate, as
// PEM_read_bio_X509 requires of a block's bytes (openssl/pem.h).
//  - d2i_X509 reads the len bytes at *in, and moves *in past them.
//  - d2i_X509_bio reads what bp holds up to its end, 16 MiB at most.
// Each must hold one certificate and no byte after it: OpenSSL reads the
// first certificate and leaves the rest, and the layer refuses the
// bytes. Where the first argument is not NULL, the call frees the X509
// that it points at and writes the new one there. Each returns NULL with
// an error queued, and leaves *in, and an X509 that the first argument
// points at, as they were.
X509 *d2i_X509(X509 **a, const unsigned char **in, long len);
X509 *d2i_X509_bio(BIO *bp, X509 **x509);

// A private key from DER that a program holds, as d2i_X509_bio reads a
// certificate: a PKCS #8 PrivateKeyInfo (RFC 5958) or a SEC 1
// ECPrivateKey (RFC 5915), of a key that chapulin signs with
// (openssl/evp.h). OpenSSL also takes PKCS #1's RSAPrivateKey, which the
// layer refuses: chapulin reads RSA keys in PKCS #8 alone. Where a is not
// NULL, the call frees the key that it points at and writes the new one
// there. Returns NULL with an error queued.
EVP_PKEY *d2i_PrivateKey_bio(BIO *bp, EVP_PKEY **a);

// The digest of the certificate's DER under type, in md, which holds
// EVP_MD_get_size bytes or more, with that length in *len where len is
// not NULL. Returns 1, or 0 with an error queued: for a digest that
// EVP_DigestInit_ex refuses, and when an allocation fails.
int X509_digest(const X509 *data, const EVP_MD *type, unsigned char *md, unsigned int *len);

// The certificate's serial number (openssl/asn1.h, "An ASN1_INTEGER").
// It belongs to the X509 and lives as long as it does.
ASN1_INTEGER *X509_get_serialNumber(X509 *x);

// The certificate's notBefore and notAfter, each a UTCTime or a
// GeneralizedTime of the certificate's own bytes (openssl/asn1.h,
// ASN1_TIME_print). Each belongs to the X509 and lives as long as it.
// Returns NULL for a NULL x.
const ASN1_TIME *X509_get0_notBefore(const X509 *x);
const ASN1_TIME *X509_get0_notAfter(const X509 *x);

// The certificate's public key as an EVP_PKEY (openssl/evp.h). The key
// is a part of its certificate, and both calls give the same one, as
// OpenSSL's do.
//  - X509_get0_pubkey gives a key that lives as long as the certificate,
//    and the caller frees nothing.
//  - X509_get_pubkey also takes one reference to the certificate, which
//    the caller gives back with EVP_PKEY_free. So the key outlives the
//    caller's own X509_free.
// chapulin's key check holds the key to its algorithm when the
// certificate is read (x509_fields.h). The layer takes an RSA key, an
// ECDSA key on P-256, P-384 or P-521, an Ed25519 key and an ML-DSA-87
// key. Each call returns NULL for a NULL x. Each returns NULL with an
// error queued for a key that the check refuses, which OpenSSL takes
// where it decodes the key, such as a DSA or a secp256k1 key. No private
// key call takes the EVP_PKEY.
EVP_PKEY *X509_get0_pubkey(const X509 *x);
EVP_PKEY *X509_get_pubkey(CH_OPENSSL_API_CONST X509 *x);

// 1 where pkey is the key of cert's public key: a private key that a key
// read made (openssl/pem.h), or the public key of a certificate. chapulin
// reads a private key's text again with cert, and refuses a key that is
// not the certificate's (docs/openssl.md, "A key's certificate"). Two
// public keys are the same where their certificates hold the same
// subjectPublicKeyInfo. Returns 0 with an error queued:
// X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY where X509_get0_pubkey gives
// NULL, X509_R_KEY_TYPE_MISMATCH for keys of two types, and
// X509_R_KEY_VALUES_MISMATCH for another key of the type, or a NULL
// pkey. SSL_get_privatekey's key holds no number, and returns 0 with
// ERR_R_UNSUPPORTED where OpenSSL compares it.
int X509_check_private_key(const X509 *cert, const EVP_PKEY *pkey);

// The certificate's version, less 1: one of the three values below.
#define X509_VERSION_1 0
#define X509_VERSION_2 1
#define X509_VERSION_3 2
long X509_get_version(const X509 *x);

// The subject and the issuer of the certificate. Each belongs to the
// X509 and lives as long as it.
CH_OPENSSL_API_CONST X509_NAME *X509_get_subject_name(const X509 *a);
CH_OPENSSL_API_CONST X509_NAME *X509_get_issuer_name(const X509 *a);

// A name is a list of entries, in the order the certificate has them.
// Each entry is one attribute: its type, an object identifier, and its
// value, a string. The layer converts no string: a value is the bytes
// the certificate holds, of the type ASN1_STRING_type states.
//  - X509_NAME_entry_count returns how many entries the name has.
//  - X509_NAME_get_index_by_NID returns the index of the first entry
//    after lastpos whose type has the number nid, or -1 where the name
//    has none, and -2 for a number that is none of the layer's. A
//    lastpos of -1 starts at the first entry.
//  - X509_NAME_get_entry returns the entry at loc, or NULL for an index
//    the name does not have.
//  - X509_NAME_get_text_by_NID copies the value of the first entry with
//    that number to buf, cut to len - 1 bytes, with a terminator. It
//    returns the bytes copied, the value's length where buf is NULL, and
//    -1 where the name has no such entry. A value may hold a byte of 0,
//    which ends the text for a program that reads to the terminator. So
//    read a name that a decision rests on with X509_NAME_ENTRY_get_data
//    and its length. OpenSSL 4 marks the call deprecated for that.
// OpenSSL 4 gives a name, an entry, its object and its string as const,
// and OpenSSL 3 without: CH_OPENSSL_API_CONST is that word at line 4.
int X509_NAME_entry_count(const X509_NAME *name);
int X509_NAME_get_index_by_NID(const X509_NAME *name, int nid, int lastpos);
CH_OPENSSL_API_CONST X509_NAME_ENTRY *X509_NAME_get_entry(const X509_NAME *name, int loc);
#if CH_OPENSSL_API < 4
int X509_NAME_get_text_by_NID(const X509_NAME *name, int nid, char *buf, int len);
#elif !defined(OPENSSL_NO_DEPRECATED_4_0)
OSSL_DEPRECATEDIN_4_0 int X509_NAME_get_text_by_NID(const X509_NAME *name, int nid, char *buf,
                                                    int len);
#endif
CH_OPENSSL_API_CONST ASN1_OBJECT *X509_NAME_ENTRY_get_object(const X509_NAME_ENTRY *ne);
CH_OPENSSL_API_CONST ASN1_STRING *X509_NAME_ENTRY_get_data(const X509_NAME_ENTRY *ne);

// A name as text, written to a BIO. The text begins with indent spaces.
// The layer takes two forms of flags.
//
// XN_FLAG_RFC2253 is RFC 2253's form: the last RelativeDistinguishedName
// first, a ',' between two of them and a '+' between two attributes of
// one, and each attribute as its type's short name, '=' and its value
// as ASN1_STRING_print_ex writes it under ASN1_STRFLGS_RFC2253
// (openssl/asn1.h).
//
// XN_FLAG_ONELINE is one line in the certificate's order: ", " between
// two RelativeDistinguishedNames, " + " between two attributes of one,
// and " = " between a type and its value. Three changes of it are taken
// too, alone or together: XN_FLAG_SEP_SPLUS_SPC in place of
// XN_FLAG_SEP_CPLUS_SPC writes "; " between two names, no
// XN_FLAG_SPC_EQ writes "=", and no ASN1_STRFLGS_ESC_MSB writes a byte
// above 0x7f as it is. A value is written as under ASN1_STRFLGS_RFC2253
// with ASN1_STRFLGS_ESC_QUOTE: a value that holds one of , + < > ; or
// begins with a space or a '#', or ends with a space, stands between
// double quotes, and those characters then take no backslash. '"' and
// '\' keep theirs. A type the layer has no name for is written as its
// arcs, such as "1.2.3.4.5", where they take 79 characters at most and
// chapulin's reader gives them (OBJ_obj2txt, openssl/objects.h).
//
// Returns the bytes of text. Returns -1 with an error queued and nothing
// written: for other flags, where ASN1_STRING_print_ex returns -1 for a
// value, and for an attribute type that the form does not write. Under
// XN_FLAG_RFC2253 that is each type the layer has no name for, which
// OpenSSL writes as its arcs and its value's bytes in hexadecimal. In
// the forms of one line it is a type whose arcs take 80 characters or
// more, which OpenSSL cuts at 79.
#define XN_FLAG_SEP_MASK (0xf << 16)
#define XN_FLAG_SEP_COMMA_PLUS (1 << 16)
#define XN_FLAG_SEP_CPLUS_SPC (2 << 16)
#define XN_FLAG_SEP_SPLUS_SPC (3 << 16)
#define XN_FLAG_DN_REV (1 << 20)
#define XN_FLAG_FN_SN 0
#define XN_FLAG_SPC_EQ (1 << 23)
#define XN_FLAG_DUMP_UNKNOWN_FIELDS (1 << 24)
#define XN_FLAG_RFC2253                                                                            \
    (ASN1_STRFLGS_RFC2253 | XN_FLAG_SEP_COMMA_PLUS | XN_FLAG_DN_REV | XN_FLAG_FN_SN |              \
     XN_FLAG_DUMP_UNKNOWN_FIELDS)
#define XN_FLAG_ONELINE                                                                            \
    (ASN1_STRFLGS_RFC2253 | ASN1_STRFLGS_ESC_QUOTE | XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_SPC_EQ |      \
     XN_FLAG_FN_SN)
int X509_NAME_print_ex(BIO *out, const X509_NAME *nm, int indent, unsigned long flags);

// A stack of names, which SSL_load_client_CA_file gives (openssl/ssl.h).
// Each name of it belongs to no certificate and owns its bytes.
//  - X509_NAME_free frees one such name, and takes NULL. A name that
//    X509_get_subject_name or X509_get_issuer_name gave belongs to its
//    X509: never free it.
//  - sk_X509_NAME_pop_free frees a list and each name of it.
// clang-format off
SKM_DEFINE_STACK_OF_INTERNAL(X509_NAME, X509_NAME, X509_NAME)
#define sk_X509_NAME_num(sk) OPENSSL_sk_num(ossl_check_const_X509_NAME_sk_type(sk))
#define sk_X509_NAME_value(sk, idx) ((X509_NAME *)OPENSSL_sk_value(ossl_check_const_X509_NAME_sk_type(sk), (idx)))
#if CH_OPENSSL_API >= 4
#define sk_X509_NAME_new_null() \
    ((STACK_OF(X509_NAME) *)OPENSSL_sk_set_thunks( \
        OPENSSL_sk_set_copy_thunks( \
            OPENSSL_sk_set_cmp_thunks( \
                OPENSSL_sk_new_null(), \
                sk_X509_NAME_cmpfunc_thunk), \
            sk_X509_NAME_copyfunc_thunk), \
        sk_X509_NAME_freefunc_thunk))
#else
#define sk_X509_NAME_new_null() ((STACK_OF(X509_NAME) *)OPENSSL_sk_new_null())
#endif
#define sk_X509_NAME_push(sk, ptr) OPENSSL_sk_push(ossl_check_X509_NAME_sk_type(sk), ossl_check_X509_NAME_type(ptr))
#define sk_X509_NAME_free(sk) OPENSSL_sk_free(ossl_check_X509_NAME_sk_type(sk))
#if CH_OPENSSL_API >= 4
#define sk_X509_NAME_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_X509_NAME_sk_type(sk), ossl_check_X509_NAME_freefunc_type(freefunc))
#else
#define sk_X509_NAME_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_X509_NAME_sk_type(sk),ossl_check_X509_NAME_freefunc_type(freefunc))
#endif
// clang-format on
void X509_NAME_free(X509_NAME *a);

// A certificate revocation list, which PEM_X509_INFO_read_bio gives
// (openssl/pem.h) and X509_STORE_add_crl takes (openssl/x509_vfy.h). It
// holds the DER of one list that chapulin's server applies
// (docs/decisions.md 262). X509_CRL_free frees one, and takes NULL.
void X509_CRL_free(X509_CRL *a);
// A revocation list from DER that a program holds, as d2i_X509_bio reads
// a certificate: what bp holds up to its end, 16 MiB at most, which must
// be one list and no byte after it. chapulin must take it, as
// X509_STORE_load_file requires of a file's list (openssl/x509_vfy.h).
// Where crl is not NULL, the call frees the list that it points at and
// writes the new one there. Returns NULL with an error queued, and leaves
// a list that crl points at as it was.
X509_CRL *d2i_X509_CRL_bio(BIO *bp, X509_CRL **crl);

// One entry of what PEM_X509_INFO_read_bio gives: a certificate, a
// revocation list, or one of each. The layer reads no key, so x_pkey and
// enc_data stay NULL, enc_len stays 0 and enc_cipher stays zero.
// X509_INFO_free frees an entry with its certificate, its list and
// enc_data, and takes NULL. sk_X509_INFO_pop_free frees a stack of
// entries with each entry.
struct X509_info_st {
    X509 *x509;
    X509_CRL *crl;
    X509_PKEY *x_pkey;
    EVP_CIPHER_INFO enc_cipher;
    int enc_len;
    char *enc_data;
};
void X509_INFO_free(X509_INFO *a);
// clang-format off
SKM_DEFINE_STACK_OF_INTERNAL(X509_INFO, X509_INFO, X509_INFO)
#define sk_X509_INFO_num(sk) OPENSSL_sk_num(ossl_check_const_X509_INFO_sk_type(sk))
#define sk_X509_INFO_value(sk, idx) ((X509_INFO *)OPENSSL_sk_value(ossl_check_const_X509_INFO_sk_type(sk), (idx)))
#if CH_OPENSSL_API >= 4
#define sk_X509_INFO_new_null() \
    ((STACK_OF(X509_INFO) *)OPENSSL_sk_set_thunks( \
        OPENSSL_sk_set_copy_thunks( \
            OPENSSL_sk_set_cmp_thunks( \
                OPENSSL_sk_new_null(), \
                sk_X509_INFO_cmpfunc_thunk), \
            sk_X509_INFO_copyfunc_thunk), \
        sk_X509_INFO_freefunc_thunk))
#else
#define sk_X509_INFO_new_null() ((STACK_OF(X509_INFO) *)OPENSSL_sk_new_null())
#endif
#define sk_X509_INFO_push(sk, ptr) OPENSSL_sk_push(ossl_check_X509_INFO_sk_type(sk), ossl_check_X509_INFO_type(ptr))
#define sk_X509_INFO_free(sk) OPENSSL_sk_free(ossl_check_X509_INFO_sk_type(sk))
#if CH_OPENSSL_API >= 4
#define sk_X509_INFO_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_X509_INFO_sk_type(sk), ossl_check_X509_INFO_freefunc_type(freefunc))
#else
#define sk_X509_INFO_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_X509_INFO_sk_type(sk),ossl_check_X509_INFO_freefunc_type(freefunc))
#endif
// clang-format on

// The certificate's signature algorithm.
//  - X509_get_signature_nid returns its number, or NID_undef for one
//    the layer has no number for.
//  - X509_get_signature_info writes the digest's number, the key type's
//    number, the bits of security and the flags below, each where its
//    pointer is not NULL. It returns 1, or 0 with nothing written for an
//    algorithm the layer cannot tell the digest of: one it has no number
//    for, and RSASSA-PSS, whose digest is in its parameters.
#define X509_SIG_INFO_VALID 0x1
#define X509_SIG_INFO_TLS 0x2
// The value of the certificate's extension with number nid, decoded.
// The layer decodes one extension, the subjectAltName: for
// NID_subject_alt_name the call returns a new stack of its names, a
// GENERAL_NAMES (openssl/x509v3.h), which the caller frees and which
// lives past the X509. It returns NULL:
//  - with *crit -1, for an extension the certificate does not have;
//  - with *crit -2, for a subjectAltName the certificate has twice;
//  - with *crit 0 or 1, the extension's critical flag, and an error
//    queued, for an extension that the certificate has and the layer
//    does not decode, and when an allocation fails. A program must not
//    read that answer as "no such extension".
// A crit of NULL takes no flag. With idx not NULL the call walks the
// extensions of that number: it starts after the place *idx, or at the
// first for a negative one, writes the place of the one it found to
// *idx, or -1, and counts a second one as no fault.
void *X509_get_ext_d2i(const X509 *x, int nid, int *crit, int *idx);

// A certificate's extensions in their order (docs/openssl.md, "A
// certificate's extensions"). An X509_EXTENSION belongs to its X509 and
// lives as long as it.
//  - X509_get_ext_count gives how many the certificate has, and 0 for
//    NULL.
//  - X509_get_ext gives the one at loc, 0 to the count less 1, or NULL.
//  - X509_EXTENSION_get_object gives its identifier, whose number
//    OBJ_obj2nid gives: NID_undef for one the layer has no row for.
//  - X509_EXTENSION_get_critical gives 1 for a critical one, and 0
//    otherwise.
//  - X509_EXTENSION_get_data gives its value: an OCTET STRING's content,
//    the DER of the extension's own type. It gives NULL for NULL.
//    OpenSSL 4 takes the extension and gives the string as const.
//  - X509_get0_extensions gives the same extensions as a stack, whose
//    item at loc is the one X509_get_ext gives. It gives NULL for a
//    certificate with no extension, as OpenSSL does, and for a NULL x.
int X509_get_ext_count(const X509 *x);
CH_OPENSSL_API_CONST X509_EXTENSION *X509_get_ext(const X509 *x, int loc);
// The place of the first extension after lastpos whose identifier has the
// number nid, or -1 where none has it. A lastpos below 0 looks from the
// first. It returns -2, with an error queued, for a number the layer has
// no row for, as OpenSSL does for a number it has no object for. The
// layer's table holds fewer numbers than OpenSSL's (docs/openssl.md, "A
// certificate's extensions").
int X509_get_ext_by_NID(const X509 *x, int nid, int lastpos);
CH_OPENSSL_API_CONST ASN1_OBJECT *
X509_EXTENSION_get_object(CH_OPENSSL_API_CONST X509_EXTENSION *ex);
int X509_EXTENSION_get_critical(const X509_EXTENSION *ex);
CH_OPENSSL_API_CONST ASN1_OCTET_STRING *
X509_EXTENSION_get_data(CH_OPENSSL_API_CONST X509_EXTENSION *ne);
const STACK_OF(X509_EXTENSION) * X509_get0_extensions(const X509 *x);

int X509_get_signature_nid(const X509 *x);
int X509_get_signature_info(CH_OPENSSL_API_CONST X509 *x, int *mdnid, int *pknid, int *secbits,
                            uint32_t *flags);

// An AlgorithmIdentifier of a certificate (RFC 5280 section 4.1.1.2): an
// X509_ALGOR, which belongs to its X509 and lives as long as it.
// OpenSSL shows the struct, and the layer does not: a program reads one
// with X509_ALGOR_get0, which writes each part whose pointer is not
// NULL.
//  - *paobj becomes the algorithm's identifier.
//  - *pptype becomes the type of its parameters, and *ppval their value:
//      V_ASN1_UNDEF     no parameters: *ppval is not written
//      V_ASN1_NULL      a NULL: *ppval becomes NULL
//      V_ASN1_OBJECT    an OBJECT IDENTIFIER, such as a key's curve:
//                       *ppval becomes its ASN1_OBJECT
//      V_ASN1_SEQUENCE  a SEQUENCE, such as RSASSA-PSS's: *ppval becomes
//                       an ASN1_STRING of that type, whose bytes are the
//                       value with its tag and its length
//      V_ASN1_OTHER     any other value: *ppval becomes such an
//                       ASN1_STRING of that type
//    *ppval is written only where pptype is not NULL, as in OpenSSL.
//    For a NULL algor, *paobj becomes NULL and *pptype V_ASN1_UNDEF.
// chapulin's readers name the first four kinds (x509_fields.h). OpenSSL
// gives a value of another universal type, such as an OCTET STRING,
// under that type's number with its content alone. The layer gives it
// as V_ASN1_OTHER, as both give a value of another class.
void X509_ALGOR_get0(const ASN1_OBJECT **paobj, int *pptype, const void **ppval,
                     const X509_ALGOR *algor);

// The certificate's signature, each where its pointer is not NULL:
// *psig becomes signatureValue, a BIT STRING whose bytes are the
// signature, and *palg signatureAlgorithm. Both belong to the X509. For
// a NULL x each becomes NULL.
void X509_get0_signature(const ASN1_BIT_STRING **psig, const X509_ALGOR **palg, const X509 *x);

// The certificate's SubjectPublicKeyInfo (RFC 5280 section 4.1.2.7): an
// X509_PUBKEY, which belongs to its X509 and lives as long as it.
//  - X509_get_X509_PUBKEY gives it, or NULL for a NULL x. OpenSSL 4
//    gives it as const.
//  - X509_PUBKEY_get0_param writes each part whose pointer is not NULL:
//    *ppkalg the identifier of the key's algorithm, *pk and *ppklen the
//    bytes of subjectPublicKey after its count of unused bits, and *pa
//    the algorithm with its parameters. It returns 1, or 0 with an error
//    queued and nothing written for a NULL pub. The call judges no key:
//    X509_get_pubkey does.
//  - i2d_X509_PUBKEY gives the SubjectPublicKeyInfo in DER, the bytes a
//    program pins a key by, as i2d_X509 gives a certificate's. It
//    returns their length, 0 for a NULL a, or a negative value with an
//    error queued.
CH_OPENSSL_API_CONST X509_PUBKEY *X509_get_X509_PUBKEY(const X509 *x);
int X509_PUBKEY_get0_param(ASN1_OBJECT **ppkalg, const unsigned char **pk, int *ppklen,
                           X509_ALGOR **pa, const X509_PUBKEY *pub);
int i2d_X509_PUBKEY(const X509_PUBKEY *a, unsigned char **out);

#ifdef __cplusplus
}
#endif
#endif
