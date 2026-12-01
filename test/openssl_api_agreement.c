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
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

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
#include <layer_openssl/crypto.h>
#undef OPENSSL_ERR_H
#include <layer_openssl/err.h>
#undef OPENSSL_SSLERR_H
#include <layer_openssl/sslerr.h>
#undef OPENSSL_BIO_H
#include <layer_openssl/bio.h>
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
#undef OPENSSL_OBJ_MAC_H
#include <layer_openssl/obj_mac.h>
#undef OPENSSL_OBJECTS_H
#include <layer_openssl/objects.h>
#undef OPENSSL_EVP_H
#include <layer_openssl/evp.h>
#undef OPENSSL_HMAC_H
#include <layer_openssl/hmac.h>
#undef OPENSSL_X509_VFY_H
#include <layer_openssl/x509_vfy.h>
#undef OPENSSL_X509_H
#include <layer_openssl/x509.h>
#undef OPENSSL_PROV_SSL_H
#include <layer_openssl/prov_ssl.h>
#undef OPENSSL_TLS1_H
#include <layer_openssl/tls1.h>
#undef OPENSSL_RAND_H
#include <layer_openssl/rand.h>
#undef OPENSSL_SSL_CTX_H
#include <layer_openssl/ssl_ctx.h>
#undef OPENSSL_SSL_H
#include <layer_openssl/ssl.h>

int openssl_api_agreement;
