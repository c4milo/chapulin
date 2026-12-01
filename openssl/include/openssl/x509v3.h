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
#define sk_GENERAL_NAME_new_null() ((STACK_OF(GENERAL_NAME) *)OPENSSL_sk_set_thunks(OPENSSL_sk_new_null(), sk_GENERAL_NAME_freefunc_thunk))
#else
#define sk_GENERAL_NAME_new_null() ((STACK_OF(GENERAL_NAME) *)OPENSSL_sk_new_null())
#endif
#define sk_GENERAL_NAME_push(sk, ptr) OPENSSL_sk_push(ossl_check_GENERAL_NAME_sk_type(sk), ossl_check_GENERAL_NAME_type(ptr))
#define sk_GENERAL_NAME_free(sk) OPENSSL_sk_free(ossl_check_GENERAL_NAME_sk_type(sk))
#define sk_GENERAL_NAME_pop_free(sk, freefunc) OPENSSL_sk_pop_free(ossl_check_GENERAL_NAME_sk_type(sk), ossl_check_GENERAL_NAME_freefunc_type(freefunc))
// clang-format on

typedef STACK_OF(GENERAL_NAME) GENERAL_NAMES;

// GENERAL_NAME_free frees one name that X509_get_ext_d2i gave, and
// GENERAL_NAMES_free a whole stack of them with its names. Each takes
// NULL. A program frees a stack with GENERAL_NAMES_free, or with
// sk_GENERAL_NAME_pop_free and GENERAL_NAME_free.
void GENERAL_NAME_free(GENERAL_NAME *a);
void GENERAL_NAMES_free(GENERAL_NAMES *a);

#ifdef __cplusplus
}
#endif
#endif
