// Holds the layer's headers to OpenSSL's own (docs/openssl.md, "Both
// lines of the API"). test/openssl-api.sh compiles this file once for
// each line, with OpenSSL's generated headers of that line first on the
// include path.
//
// It includes OpenSSL's headers, and then each of the layer's headers
// again under its own path. C then judges every name both declare:
//   - a function whose two declarations differ is an error;
//   - a macro whose two definitions differ is a redefinition, which the
//     compiler reports;
//   - a type both name must be the same type.
// So a call, a constant or a macro of the layer that is not OpenSSL's
// fails this compile. It compiles no call and runs nothing.
//
// Four headers are left out, because they differ on purpose:
// opensslv.h, which states the layer's version; configuration.h, which
// states what the layer leaves out; and macros.h and e_os2.h, which hold
// the two headers' own marks.
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/buffer.h>
#include <openssl/conf.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

// Three definitions the layer's headers hold a second time, which C
// takes as redefinitions even when they are equal: two inline functions
// and one enum. Each reads under another name in the second pass.
#define ERR_GET_LIB layer_ERR_GET_LIB
#define ERR_GET_REASON layer_ERR_GET_REASON
#define ERR_FATAL_ERROR layer_ERR_FATAL_ERROR
#define BIO_lookup_type layer_BIO_lookup_type
#define BIO_LOOKUP_CLIENT layer_BIO_LOOKUP_CLIENT
#define BIO_LOOKUP_SERVER layer_BIO_LOOKUP_SERVER

// The second pass. test/openssl-api.sh gives the layer's header directory
// a second name, layer_openssl, so each header of the layer is read by a
// path OpenSSL's headers do not have. Each guard is dropped first, because
// the layer's headers carry OpenSSL's guards.
#undef OPENSSL_TYPES_H
#include <layer_openssl/types.h>
#undef OPENSSL_CRYPTO_H
// The layer's CRYPTO_EX_DATA reads under another name in this pass, as
// its BUF_MEM and ASN1_STRING do below.
#define crypto_ex_data_st layer_crypto_ex_data_st
#include <layer_openssl/crypto.h>
#undef crypto_ex_data_st
_Static_assert(sizeof(struct layer_crypto_ex_data_st) == sizeof(CRYPTO_EX_DATA) &&
                   offsetof(struct layer_crypto_ex_data_st, ctx) == offsetof(CRYPTO_EX_DATA, ctx) &&
                   offsetof(struct layer_crypto_ex_data_st, sk) == offsetof(CRYPTO_EX_DATA, sk),
               "the layer's CRYPTO_EX_DATA is OpenSSL's");
#undef OPENSSL_ERR_H
#include <layer_openssl/err.h>
#undef OPENSSL_SSLERR_H
#include <layer_openssl/sslerr.h>
#undef OPENSSL_BIOERR_H
#include <layer_openssl/bioerr.h>
#undef OPENSSL_BIO_H
#include <layer_openssl/bio.h>
// The layer's BUF_MEM reads under another name in this pass, as its
// ASN1_STRING does below, and the asserts hold its members to OpenSSL's.
#define buf_mem_st layer_buf_mem_st
#undef OPENSSL_BUFFER_H
#include <layer_openssl/buffer.h>
#undef buf_mem_st
_Static_assert(sizeof(struct layer_buf_mem_st) == sizeof(BUF_MEM) &&
                   offsetof(struct layer_buf_mem_st, length) == offsetof(BUF_MEM, length) &&
                   offsetof(struct layer_buf_mem_st, data) == offsetof(BUF_MEM, data) &&
                   offsetof(struct layer_buf_mem_st, max) == offsetof(BUF_MEM, max) &&
                   offsetof(struct layer_buf_mem_st, flags) == offsetof(BUF_MEM, flags),
               "the layer's BUF_MEM has OpenSSL's members at OpenSSL's places");
// At line 3 the layer's asn1.h defines struct asn1_string_st a second
// time, which C refuses even for the same members. The struct reads
// under another name in this pass, and the asserts below hold its
// members to OpenSSL's. At line 4 neither header shows the struct.
#define asn1_string_st layer_asn1_string_st
#undef OPENSSL_ASN1_H
#include <layer_openssl/asn1.h>
#undef asn1_string_st
#if CH_OPENSSL_API == 3
_Static_assert(sizeof(struct layer_asn1_string_st) == sizeof(ASN1_STRING),
               "the layer's ASN1_STRING is as long as OpenSSL's");
_Static_assert(offsetof(struct layer_asn1_string_st, length) == offsetof(ASN1_STRING, length) &&
                   offsetof(struct layer_asn1_string_st, type) == offsetof(ASN1_STRING, type) &&
                   offsetof(struct layer_asn1_string_st, data) == offsetof(ASN1_STRING, data) &&
                   offsetof(struct layer_asn1_string_st, flags) == offsetof(ASN1_STRING, flags),
               "the layer's ASN1_STRING has OpenSSL's members at OpenSSL's places");
#endif
#undef OPENSSL_BN_H
#include <layer_openssl/bn.h>
#undef OPENSSL_CORE_NAMES_H
#include <layer_openssl/core_names.h>
#undef OPENSSL_DH_H
#include <layer_openssl/dh.h>
#undef OPENSSL_EC_H
#include <layer_openssl/ec.h>
#undef OPENSSL_CONF_H
#include <layer_openssl/conf.h>
#undef OPENSSL_PEMERR_H
#include <layer_openssl/pemerr.h>
#undef OPENSSL_PEM_H
#include <layer_openssl/pem.h>
#undef OPENSSL_OBJ_MAC_H
#include <layer_openssl/obj_mac.h>
#undef OPENSSL_OBJECTS_H
#include <layer_openssl/objects.h>
// The layer's EVP_CIPHER_INFO reads under another name in this pass, as
// its BUF_MEM does, and the asserts hold its members to OpenSSL's.
#define evp_cipher_info_st layer_evp_cipher_info_st
#undef OPENSSL_EVPERR_H
#include <layer_openssl/evperr.h>
#undef OPENSSL_EVP_H
#include <layer_openssl/evp.h>
#undef evp_cipher_info_st
_Static_assert(sizeof(struct layer_evp_cipher_info_st) == sizeof(EVP_CIPHER_INFO) &&
                   offsetof(struct layer_evp_cipher_info_st, cipher) ==
                       offsetof(EVP_CIPHER_INFO, cipher) &&
                   offsetof(struct layer_evp_cipher_info_st, iv) == offsetof(EVP_CIPHER_INFO, iv),
               "the layer's EVP_CIPHER_INFO has OpenSSL's members at OpenSSL's places");
#undef OPENSSL_RSA_H
#include <layer_openssl/rsa.h>
#undef OPENSSL_HMAC_H
#include <layer_openssl/hmac.h>
// The layer's X509_LOOKUP_TYPE reads under another name in this pass,
// and the asserts hold its values to OpenSSL's. The guard the header
// defines keeps the layer's x509_vfy.h from reading it again.
#define X509_LOOKUP_TYPE layer_X509_LOOKUP_TYPE
#define X509_LU_NONE layer_X509_LU_NONE
#define X509_LU_X509 layer_X509_LU_X509
#define X509_LU_CRL layer_X509_LU_CRL
#include <layer_openssl/chapulin_lookup_type.h>
#undef X509_LOOKUP_TYPE
#undef X509_LU_NONE
#undef X509_LU_X509
#undef X509_LU_CRL
_Static_assert(sizeof(layer_X509_LOOKUP_TYPE) == sizeof(X509_LOOKUP_TYPE) &&
                   (int)layer_X509_LU_NONE == (int)X509_LU_NONE &&
                   (int)layer_X509_LU_X509 == (int)X509_LU_X509 &&
                   (int)layer_X509_LU_CRL == (int)X509_LU_CRL,
               "the layer's X509_LOOKUP_TYPE has OpenSSL's values");
#define sk_X509_OBJECT_freefunc_thunk layer_sk_X509_OBJECT_freefunc_thunk
#define sk_X509_OBJECT_cmpfunc_thunk layer_sk_X509_OBJECT_cmpfunc_thunk
#define sk_X509_OBJECT_copyfunc_thunk layer_sk_X509_OBJECT_copyfunc_thunk
#define ossl_check_X509_OBJECT_type layer_ossl_check_X509_OBJECT_type
#define ossl_check_const_X509_OBJECT_sk_type layer_ossl_check_const_X509_OBJECT_sk_type
#define ossl_check_X509_OBJECT_sk_type layer_ossl_check_X509_OBJECT_sk_type
#define ossl_check_X509_OBJECT_compfunc_type layer_ossl_check_X509_OBJECT_compfunc_type
#define ossl_check_X509_OBJECT_copyfunc_type layer_ossl_check_X509_OBJECT_copyfunc_type
#define ossl_check_X509_OBJECT_freefunc_type layer_ossl_check_X509_OBJECT_freefunc_type
#undef OPENSSL_X509_VFY_H
#include <layer_openssl/x509_vfy.h>
// SKM_DEFINE_STACK_OF_INTERNAL defines inline functions for each stack
// type, and the layer's headers define them a second time for the six
// types they declare. X509_OBJECT's read under other names from before
// the layer's x509_vfy.h above, and the other five's from here. Each reads under another name in
// this pass. The sk_ macros that name them are compared as written, before any expansion.
#define sk_X509_freefunc_thunk layer_sk_X509_freefunc_thunk
#define sk_X509_cmpfunc_thunk layer_sk_X509_cmpfunc_thunk
#define sk_X509_copyfunc_thunk layer_sk_X509_copyfunc_thunk
#define ossl_check_X509_type layer_ossl_check_X509_type
#define ossl_check_const_X509_sk_type layer_ossl_check_const_X509_sk_type
#define ossl_check_X509_sk_type layer_ossl_check_X509_sk_type
#define ossl_check_X509_compfunc_type layer_ossl_check_X509_compfunc_type
#define ossl_check_X509_copyfunc_type layer_ossl_check_X509_copyfunc_type
#define ossl_check_X509_freefunc_type layer_ossl_check_X509_freefunc_type
#define sk_X509_EXTENSION_freefunc_thunk layer_sk_X509_EXTENSION_freefunc_thunk
#define sk_X509_EXTENSION_cmpfunc_thunk layer_sk_X509_EXTENSION_cmpfunc_thunk
#define sk_X509_EXTENSION_copyfunc_thunk layer_sk_X509_EXTENSION_copyfunc_thunk
#define ossl_check_X509_EXTENSION_type layer_ossl_check_X509_EXTENSION_type
#define ossl_check_const_X509_EXTENSION_sk_type layer_ossl_check_const_X509_EXTENSION_sk_type
#define ossl_check_X509_EXTENSION_sk_type layer_ossl_check_X509_EXTENSION_sk_type
#define ossl_check_X509_EXTENSION_compfunc_type layer_ossl_check_X509_EXTENSION_compfunc_type
#define ossl_check_X509_EXTENSION_copyfunc_type layer_ossl_check_X509_EXTENSION_copyfunc_type
#define ossl_check_X509_EXTENSION_freefunc_type layer_ossl_check_X509_EXTENSION_freefunc_type
#define sk_X509_NAME_freefunc_thunk layer_sk_X509_NAME_freefunc_thunk
#define sk_X509_NAME_cmpfunc_thunk layer_sk_X509_NAME_cmpfunc_thunk
#define sk_X509_NAME_copyfunc_thunk layer_sk_X509_NAME_copyfunc_thunk
#define ossl_check_X509_NAME_type layer_ossl_check_X509_NAME_type
#define ossl_check_const_X509_NAME_sk_type layer_ossl_check_const_X509_NAME_sk_type
#define ossl_check_X509_NAME_sk_type layer_ossl_check_X509_NAME_sk_type
#define ossl_check_X509_NAME_compfunc_type layer_ossl_check_X509_NAME_compfunc_type
#define ossl_check_X509_NAME_copyfunc_type layer_ossl_check_X509_NAME_copyfunc_type
#define ossl_check_X509_NAME_freefunc_type layer_ossl_check_X509_NAME_freefunc_type
#define sk_X509_INFO_freefunc_thunk layer_sk_X509_INFO_freefunc_thunk
#define sk_X509_INFO_cmpfunc_thunk layer_sk_X509_INFO_cmpfunc_thunk
#define sk_X509_INFO_copyfunc_thunk layer_sk_X509_INFO_copyfunc_thunk
#define ossl_check_X509_INFO_type layer_ossl_check_X509_INFO_type
#define ossl_check_const_X509_INFO_sk_type layer_ossl_check_const_X509_INFO_sk_type
#define ossl_check_X509_INFO_sk_type layer_ossl_check_X509_INFO_sk_type
#define ossl_check_X509_INFO_compfunc_type layer_ossl_check_X509_INFO_compfunc_type
#define ossl_check_X509_INFO_copyfunc_type layer_ossl_check_X509_INFO_copyfunc_type
#define ossl_check_X509_INFO_freefunc_type layer_ossl_check_X509_INFO_freefunc_type
#define sk_GENERAL_NAME_freefunc_thunk layer_sk_GENERAL_NAME_freefunc_thunk
#define sk_GENERAL_NAME_cmpfunc_thunk layer_sk_GENERAL_NAME_cmpfunc_thunk
#define sk_GENERAL_NAME_copyfunc_thunk layer_sk_GENERAL_NAME_copyfunc_thunk
#define ossl_check_GENERAL_NAME_type layer_ossl_check_GENERAL_NAME_type
#define ossl_check_const_GENERAL_NAME_sk_type layer_ossl_check_const_GENERAL_NAME_sk_type
#define ossl_check_GENERAL_NAME_sk_type layer_ossl_check_GENERAL_NAME_sk_type
#define ossl_check_GENERAL_NAME_compfunc_type layer_ossl_check_GENERAL_NAME_compfunc_type
#define ossl_check_GENERAL_NAME_copyfunc_type layer_ossl_check_GENERAL_NAME_copyfunc_type
#define ossl_check_GENERAL_NAME_freefunc_type layer_ossl_check_GENERAL_NAME_freefunc_type
#undef OPENSSL_STACK_H
#include <layer_openssl/stack.h>
#undef OPENSSL_SAFESTACK_H
#include <layer_openssl/safestack.h>
// The layer's X509_INFO reads under another name in this pass, and the
// asserts hold its members to OpenSSL's.
#define X509_info_st layer_X509_info_st
#undef OPENSSL_X509ERR_H
#include <layer_openssl/x509err.h>
#undef OPENSSL_X509_H
#include <layer_openssl/x509.h>
#undef X509_info_st
_Static_assert(sizeof(struct layer_X509_info_st) == sizeof(X509_INFO) &&
                   offsetof(struct layer_X509_info_st, x509) == offsetof(X509_INFO, x509) &&
                   offsetof(struct layer_X509_info_st, crl) == offsetof(X509_INFO, crl) &&
                   offsetof(struct layer_X509_info_st, x_pkey) == offsetof(X509_INFO, x_pkey),
               "the layer's X509_INFO has OpenSSL's first members at OpenSSL's places");
_Static_assert(offsetof(struct layer_X509_info_st, enc_cipher) == offsetof(X509_INFO, enc_cipher) &&
                   offsetof(struct layer_X509_info_st, enc_len) == offsetof(X509_INFO, enc_len) &&
                   offsetof(struct layer_X509_info_st, enc_data) == offsetof(X509_INFO, enc_data),
               "the layer's X509_INFO has OpenSSL's last members at OpenSSL's places");
#undef OPENSSL_PKCS12_H
#include <layer_openssl/pkcs12.h>
// The layer's three structs of a GENERAL_NAME read under other names in
// this pass, and the asserts hold their members to OpenSSL's. The guard
// the header defines keeps the layer's x509v3.h from reading it again.
#define otherName_st layer_otherName_st
#define EDIPartyName_st layer_EDIPartyName_st
#define GENERAL_NAME_st layer_GENERAL_NAME_st
#include <layer_openssl/chapulin_general_name.h>
#undef otherName_st
#undef EDIPartyName_st
#undef GENERAL_NAME_st
_Static_assert(sizeof(struct layer_GENERAL_NAME_st) == sizeof(GENERAL_NAME) &&
                   offsetof(struct layer_GENERAL_NAME_st, type) == offsetof(GENERAL_NAME, type) &&
                   offsetof(struct layer_GENERAL_NAME_st, d) == offsetof(GENERAL_NAME, d),
               "the layer's GENERAL_NAME has OpenSSL's members at OpenSSL's places");
_Static_assert(sizeof(struct layer_otherName_st) == sizeof(OTHERNAME) &&
                   offsetof(struct layer_otherName_st, value) == offsetof(OTHERNAME, value),
               "the layer's OTHERNAME has OpenSSL's members at OpenSSL's places");
_Static_assert(sizeof(struct layer_EDIPartyName_st) == sizeof(EDIPARTYNAME) &&
                   offsetof(struct layer_EDIPartyName_st, partyName) ==
                       offsetof(EDIPARTYNAME, partyName),
               "the layer's EDIPARTYNAME has OpenSSL's members at OpenSSL's places");
#undef OPENSSL_X509V3_H
#include <layer_openssl/x509v3.h>
#undef OPENSSL_PROV_SSL_H
#include <layer_openssl/prov_ssl.h>
#undef OPENSSL_TLS1_H
#include <layer_openssl/tls1.h>
#undef OPENSSL_SSL3_H
#include <layer_openssl/ssl3.h>
#undef OPENSSL_RAND_H
#include <layer_openssl/rand.h>
#undef OPENSSL_SSL_CTX_H
#include <layer_openssl/ssl_ctx.h>
#include <layer_openssl/ssl_ctx_events.h>
#include <layer_openssl/ssl_ctx_identity.h>
#undef OPENSSL_SSL_H
#include <layer_openssl/ssl.h>

int openssl_api_agreement;
