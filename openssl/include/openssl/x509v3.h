// A certificate's alternative names, through OpenSSL's X509V3 names
// (docs/openssl.md, "A certificate's alternative names"): the
// GENERAL_NAME a program reads, and the stack that X509_get_ext_d2i
// gives for a subjectAltName (openssl/x509.h).
#ifndef OPENSSL_X509V3_H
#define OPENSSL_X509V3_H

#include <openssl/safestack.h>
#include <openssl/types.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

// The kinds of a GENERAL_NAME (RFC 5280 section 4.2.1.6), by the number
// of each one's tag.
#define GEN_OTHERNAME 0
#define GEN_EMAIL 1
#define GEN_DNS 2
#define GEN_X400 3
#define GEN_DIRNAME 4
#define GEN_EDIPARTY 5
#define GEN_URI 6
#define GEN_IPADD 7
#define GEN_RID 8

typedef struct otherName_st OTHERNAME;
typedef struct EDIPartyName_st EDIPARTYNAME;
typedef struct GENERAL_NAME_st GENERAL_NAME;

// One name: its kind in type, and its value in the member of d that the
// kind names. The layer fills:
//  - GEN_EMAIL, GEN_DNS and GEN_URI: an ASN1_IA5STRING of the name's
//    bytes, in rfc822Name, dNSName and uniformResourceIdentifier.
//  - GEN_IPADD: an ASN1_OCTET_STRING of the address, 4 or 16 bytes for
//    an address a certificate names, in iPAddress.
//  - GEN_DIRNAME: the X509_NAME, in directoryName.
//  - GEN_RID: the ASN1_OBJECT, in registeredID.
//  - GEN_X400: an ASN1_STRING of the name's content, in x400Address.
//  - GEN_OTHERNAME and GEN_EDIPARTY: nothing. The member is NULL,
//    because chapulin has no reader of those two kinds. The name still
//    counts as an entry of its stack.
// Each string is the certificate's bytes with no terminator, and a name
// may hold a byte of 0: read it with ASN1_STRING_length.
#include <openssl/chapulin_general_name.h>

// clang-format off
SKM_DEFINE_STACK_OF_INTERNAL(GENERAL_NAME, GENERAL_NAME, GENERAL_NAME)
#define sk_GENERAL_NAME_num(sk) OPENSSL_sk_num(ossl_check_const_GENERAL_NAME_sk_type(sk))
#define sk_GENERAL_NAME_value(sk, idx) ((GENERAL_NAME *)OPENSSL_sk_value(ossl_check_const_GENERAL_NAME_sk_type(sk), (idx)))
#if CH_OPENSSL_API >= 4
#define sk_GENERAL_NAME_new_null() \
    ((STACK_OF(GENERAL_NAME) *)OPENSSL_sk_set_thunks( \
        OPENSSL_sk_set_copy_thunks( \
            OPENSSL_sk_set_cmp_thunks( \
                OPENSSL_sk_new_null(), \
                sk_GENERAL_NAME_cmpfunc_thunk), \
            sk_GENERAL_NAME_copyfunc_thunk), \
        sk_GENERAL_NAME_freefunc_thunk))
#else
#define sk_GENERAL_NAME_new_null() ((STACK_OF(GENERAL_NAME) *)OPENSSL_sk_new_null())
#endif
#define sk_GENERAL_NAME_push(sk, ptr) OPENSSL_sk_push(ossl_check_GENERAL_NAME_sk_type(sk), ossl_check_GENERAL_NAME_type(ptr))
#define sk_GENERAL_NAME_free(sk) OPENSSL_sk_free(ossl_check_GENERAL_NAME_sk_type(sk))
#if CH_OPENSSL_API >= 4
#define sk_GENERAL_NAME_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_GENERAL_NAME_sk_type(sk), ossl_check_GENERAL_NAME_freefunc_type(freefunc))
#else
#define sk_GENERAL_NAME_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_GENERAL_NAME_sk_type(sk),ossl_check_GENERAL_NAME_freefunc_type(freefunc))
#endif
// clang-format on

typedef STACK_OF(GENERAL_NAME) GENERAL_NAMES;

// GENERAL_NAME_free frees one name that X509_get_ext_d2i gave, and
// GENERAL_NAMES_free a whole stack of them with its names. Each takes
// NULL. A program frees a stack with GENERAL_NAMES_free, or with
// sk_GENERAL_NAME_pop_free and GENERAL_NAME_free.
void GENERAL_NAME_free(GENERAL_NAME *a);

// What X509V3_EXT_print writes for an extension OpenSSL knows no printer
// for, by the bits of flag under X509V3_EXT_UNKNOWN_MASK.
#define X509V3_EXT_UNKNOWN_MASK (0xfL << 16)
#define X509V3_EXT_DEFAULT 0
#define X509V3_EXT_ERROR_UNKNOWN (1L << 16)
#define X509V3_EXT_PARSE_UNKNOWN (2L << 16)
#define X509V3_EXT_DUMP_UNKNOWN (3L << 16)

// Writes an extension's value as OpenSSL writes it, behind indent spaces,
// and returns 1 (docs/openssl.md, "A certificate's extensions"). The
// layer writes the text of four extensions: subjectAltName,
// basicConstraints, keyUsage and extendedKeyUsage. It returns 0 and
// writes nothing:
//  - where OpenSSL writes nothing either, as for a keyUsage with no bit or
//    an empty extendedKeyUsage;
//  - with ERR_R_UNSUPPORTED queued, for an extension OpenSSL writes and
//    the layer does not, such as a subjectKeyIdentifier, a directoryName
//    or a purpose the layer has no name for;
//  - for an extension OpenSSL knows no printer for, under
//    X509V3_EXT_DEFAULT. X509V3_EXT_ERROR_UNKNOWN writes
//    "<Not Supported>" and returns 1, and the two flags that dump its
//    bytes return 0 with ERR_R_UNSUPPORTED queued.
int X509V3_EXT_print(BIO *out, CH_OPENSSL_API_CONST X509_EXTENSION *ext, unsigned long flag,
                     int indent);
void GENERAL_NAMES_free(GENERAL_NAMES *a);

// The decoded value of one extension that X509_get_ext gave, as
// X509_get_ext_d2i gives it (openssl/x509.h): a new GENERAL_NAMES for a
// subjectAltName, which GENERAL_NAMES_free frees. It gives NULL with no
// error queued for a NULL ext and for an identifier the layer has no row
// for, as OpenSSL does for one it has no decoder for. It gives NULL with
// ERR_R_UNSUPPORTED queued for each other extension, which OpenSSL
// decodes. OpenSSL 4 takes the extension as const.
void *X509V3_EXT_d2i(CH_OPENSSL_API_CONST X509_EXTENSION *ext);

// Whether subject names issuer as its issuer, by OpenSSL's rules
// (docs/openssl.md, "Whether one certificate issued another"). Returns
// X509_V_OK, or the first verdict of x509_vfy.h that fails:
//  - X509_V_ERR_SUBJECT_ISSUER_MISMATCH: the issuer's subject is not the
//    subject's issuer, byte for byte;
//  - X509_V_ERR_UNSPECIFIED: either certificate repeats an extension,
//    holds a value that chapulin's check refuses, or is a proxy
//    certificate that is a CA or names an alternative name;
//  - at line 4 only, X509_V_ERR_CERT_SIGNATURE_FAILURE: the two are one
//    certificate, or carry one issuer and one serial number, and it does
//    not sign itself as OpenSSL reads it;
//  - X509_V_ERR_AKID_SKID_MISMATCH and
//    X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH: the subject's
//    authorityKeyIdentifier names another key, serial number or issuer;
//  - X509_V_ERR_NO_ISSUER_PUBLIC_KEY: chapulin's check refuses the
//    issuer's key, or its algorithm is not RSA, P-256, P-384, P-521,
//    Ed25519 or ML-DSA-87;
//  - X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM and
//    X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH: the subject's signature
//    algorithm is not one the layer names, or names another type of key;
//  - X509_V_ERR_KEYUSAGE_NO_CERTSIGN and
//    X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE: the issuer's keyUsage
//    leaves out keyCertSign, or digitalSignature for a proxy subject.
// It verifies no signature: OpenSSL does not either. It refuses some
// pairs that OpenSSL takes, and takes none that OpenSSL refuses.
int X509_check_issued(CH_OPENSSL_API_CONST X509 *issuer, CH_OPENSSL_API_CONST X509 *subject);

#ifdef __cplusplus
}
#endif
#endif
