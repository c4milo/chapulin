// A certificate's parts (openssl/x509.h): its signature with the
// algorithm of it, its SubjectPublicKeyInfo, and its extensions as a
// stack with each one's value: the calls curl makes to describe each
// certificate of a chain and to pin a key. OpenSSL 3.6.5 and 4.0.3 give
// each answer here, but in the cases marked as the layer's own. The
// cases of a NULL certificate, algorithm or key stop OpenSSL's program.
// Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_PARTS_TESTS_H
#define OPENSSL_API_PARTS_TESTS_H

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include "openssl_api_object_text_tests.h"
#include "openssl_api_pem_tests.h"
#include "openssl_api_test.h"

// The identifiers of the algorithms and the curves below, as arcs.
#define ARCS_ECDSA_SHA256 "1.2.840.10045.4.3.2"
#define ARCS_ECDSA_SHA384 "1.2.840.10045.4.3.3"
#define ARCS_RSA_SHA256 "1.2.840.113549.1.1.11"
#define ARCS_RSA_PSS "1.2.840.113549.1.1.10"
#define ARCS_ED25519 "1.3.101.112"
#define ARCS_MLDSA87 "2.16.840.1.101.3.4.3.19"
#define ARCS_EC_KEY "1.2.840.10045.2.1"
#define ARCS_RSA_KEY "1.2.840.113549.1.1.1"
#define ARCS_P256 "1.2.840.10045.3.1.7"
#define ARCS_P384 "1.3.132.0.34"
#define ARCS_SECP256K1 "1.3.132.0.10"

// The most bytes of a SubjectPublicKeyInfo below: an ML-DSA-87 key's.
#define PARTS_INFO_LEN_MAX 2614
// The most allocations one read of a certificate makes, by far.
#define PARTS_ALLOCATIONS_MAX 32
// The extensions of ext_chain.pem.
#define PARTS_EXT_CHAIN_COUNT 5

// What an algorithm must read as: its identifier, the type of its
// parameters, and their value.
typedef struct {
    const char *arcs;
    int type;
    const char *object_arcs; // V_ASN1_OBJECT: the identifier they hold
    int tlv_len;             // V_ASN1_SEQUENCE, V_ASN1_OTHER: the bytes of their TLV
    int tlv_first;           // and its first byte
} parts_algorithm;

// One certificate: its two algorithms, and the bytes of its key and of
// its SubjectPublicKeyInfo.
typedef struct {
    const char *name;
    parts_algorithm signature;
    parts_algorithm key;
    int key_len;
    int info_len;
} parts_case;

#define NO_PARAMETERS(arcs) {arcs, V_ASN1_UNDEF, NULL, 0, 0}
#define NULL_PARAMETERS(arcs) {arcs, V_ASN1_NULL, NULL, 0, 0}
#define CURVE_OF(arcs) {ARCS_EC_KEY, V_ASN1_OBJECT, arcs, 0, 0}

// The last case is the layer's own in its signature: OpenSSL gives an
// OCTET STRING of no byte as V_ASN1_OCTET_STRING with a length of 0.
// Both give the key's parameters, of the context class, as V_ASN1_OTHER.
static const parts_case parts_cases[] = {
    {"chain.pem",                 NO_PARAMETERS(ARCS_ECDSA_SHA256), CURVE_OF(ARCS_P256),           65,   91 },
    {"rsa_chain.pem",             NO_PARAMETERS(ARCS_ECDSA_SHA256), NULL_PARAMETERS(ARCS_RSA_KEY), 270,  294},
    {"store_rsa_signed_root.pem", NULL_PARAMETERS(ARCS_RSA_SHA256), CURVE_OF(ARCS_P256),           65,   91 },
    {"issued_pss_leaf.pem",
     {ARCS_RSA_PSS, V_ASN1_SEQUENCE, NULL, 54, 0x30},
     CURVE_OF(ARCS_P256),
     65,                                                                                                 91 },
    {"issued_ed25519_root.pem",   NO_PARAMETERS(ARCS_ED25519),      NO_PARAMETERS(ARCS_ED25519),   32,   44 },
    {"client_mldsa_chain.pem",    NO_PARAMETERS(ARCS_MLDSA87),      NO_PARAMETERS(ARCS_MLDSA87),   2592,
     PARTS_INFO_LEN_MAX                                                                                     },
    {"issued_p384_root.pem",      NO_PARAMETERS(ARCS_ECDSA_SHA384), CURVE_OF(ARCS_P384),           97,   120},
    {"issued_secp256k1_root.pem", NO_PARAMETERS(ARCS_ECDSA_SHA256), CURVE_OF(ARCS_SECP256K1),      65,
     88                                                                                                     },
    {"keys_rsa1024_root.pem",     NULL_PARAMETERS(ARCS_RSA_SHA256), NULL_PARAMETERS(ARCS_RSA_KEY), 140,
     162                                                                                                    },
    {"parts_other_root.pem",
     {ARCS_RSA_SHA256, V_ASN1_OTHER, NULL, 2, 0x04},
     {ARCS_RSA_KEY, V_ASN1_OTHER, NULL, 2, 0x80},
     270,                                                                                                294},
};

// A value that X509_ALGOR_get0 leaves as it was points here.
static const int parts_not_written = 0;

static int object_has_arcs(const ASN1_OBJECT *object, const char *arcs) {
    char text[OBJECT_TEXT_CAP];
    return object != NULL && OBJ_obj2txt(text, sizeof text, object, 1) == (int)strlen(arcs) &&
           strcmp(text, arcs) == 0;
}

// The value of an algorithm's parameters reads as wanted.
static int parameters_are(const void *value, const parts_algorithm *wanted) {
    const ASN1_STRING *tlv = value;
    switch (wanted->type) {
    case V_ASN1_UNDEF:
        return value == &parts_not_written;
    case V_ASN1_NULL:
        return value == NULL;
    case V_ASN1_OBJECT:
        return object_has_arcs(value, wanted->object_arcs);
    default:
        return ASN1_STRING_type(tlv) == wanted->type &&
               ASN1_STRING_length(tlv) == wanted->tlv_len &&
               ASN1_STRING_get0_data(tlv)[0] == wanted->tlv_first;
    }
}

static void check_algorithm(const X509_ALGOR *algor, const parts_algorithm *wanted) {
    const ASN1_OBJECT *object = NULL;
    const void *value = &parts_not_written;
    int type = 0;
    X509_ALGOR_get0(&object, &type, &value, algor);
    CHECK(object_has_arcs(object, wanted->arcs));
    CHECK(type == wanted->type);
    CHECK(parameters_are(value, wanted));
}

// 1 where the part_len bytes at part end the whole_len bytes at whole.
static int bytes_end_with(const unsigned char *whole, int whole_len, const unsigned char *part,
                          int part_len) {
    return part != NULL && part_len > 0 && part_len < whole_len &&
           memcmp(whole + whole_len - part_len, part, (size_t)part_len) == 0;
}

// 1 where the whole_len bytes at whole hold the part_len bytes at part.
static int bytes_hold(const unsigned char *whole, int whole_len, const unsigned char *part,
                      int part_len) {
    for (int at = 0; at + part_len <= whole_len; at++) {
        if (memcmp(whole + at, part, (size_t)part_len) == 0) {
            return 1;
        }
    }
    return 0;
}

// The SubjectPublicKeyInfo of x reads as wanted, and its bytes lie in
// the certificate's der_len bytes at der. subjectPublicKey is its last
// field, so the key's bytes end it.
static void check_key_info(const X509 *x, const parts_case *wanted, const unsigned char *der,
                           int der_len) {
    const X509_PUBKEY *info = X509_get_X509_PUBKEY(x);
    ASN1_OBJECT *object = NULL;
    const unsigned char *key = NULL;
    int key_len = 0;
    X509_ALGOR *algorithm = NULL;
    unsigned char *info_der = NULL;
    REQUIRE(info != NULL);
    CHECK(X509_PUBKEY_get0_param(&object, &key, &key_len, &algorithm, info) == 1);
    CHECK(object_has_arcs(object, wanted->key.arcs));
    check_algorithm(algorithm, &wanted->key);
    CHECK(key_len == wanted->key_len);
    CHECK(i2d_X509_PUBKEY(info, NULL) == wanted->info_len);
    CHECK(i2d_X509_PUBKEY(info, &info_der) == wanted->info_len);
    REQUIRE(info_der != NULL);
    CHECK(bytes_end_with(info_der, wanted->info_len, key, key_len));
    CHECK(bytes_hold(der, der_len, info_der, wanted->info_len));
    OPENSSL_free(info_der);
}

// signatureValue is a certificate's last field, so the signature's
// bytes end the certificate.
static void check_parts_case(const parts_case *wanted) {
    X509 *x = pem_fixture_certificate(wanted->name);
    unsigned char *der = NULL;
    int der_len = i2d_X509(x, &der);
    const ASN1_BIT_STRING *signature = NULL;
    const X509_ALGOR *algorithm = NULL;
    REQUIRE(der_len > 0);
    X509_get0_signature(&signature, &algorithm, x);
    REQUIRE(signature != NULL && algorithm != NULL);
    check_algorithm(algorithm, &wanted->signature);
    CHECK(ASN1_STRING_type(signature) == V_ASN1_BIT_STRING);
    CHECK(bytes_end_with(der, der_len, ASN1_STRING_get0_data(signature),
                         ASN1_STRING_length(signature)));
#if CH_OPENSSL_API == 3
    // The layer's own: OpenSSL also sets its flag 0x80 here.
    CHECK(signature->flags == ASN1_STRING_FLAG_BITS_LEFT);
#endif
    check_key_info(x, wanted, der, der_len);
    OPENSSL_free(der);
    X509_free(x);
}

static void test_parts_of_certificates(void) {
    for (size_t i = 0; i < sizeof parts_cases / sizeof parts_cases[0]; i++) {
        check_parts_case(&parts_cases[i]);
    }
}

// Each call writes the parts whose pointers it gets, and no other.
// *ppval is written only with pptype.
static void test_parts_pointers(void) {
    X509 *x = pem_fixture_certificate("store_rsa_signed_root.pem");
    const ASN1_BIT_STRING *signature = NULL;
    const X509_ALGOR *algorithm = NULL;
    const ASN1_OBJECT *object = NULL;
    const void *value = &parts_not_written;
    int type = 0;
    X509_get0_signature(NULL, NULL, x);
    X509_get0_signature(&signature, NULL, x);
    X509_get0_signature(NULL, &algorithm, x);
    REQUIRE(signature != NULL && algorithm != NULL);
    X509_ALGOR_get0(NULL, NULL, NULL, algorithm);
    X509_ALGOR_get0(NULL, NULL, &value, algorithm);
    CHECK(value == &parts_not_written);
    X509_ALGOR_get0(NULL, &type, NULL, algorithm);
    CHECK(type == V_ASN1_NULL);
    X509_ALGOR_get0(&object, NULL, NULL, algorithm);
    CHECK(OBJ_obj2nid(object) == NID_sha256WithRSAEncryption);
    // The layer's own: no algorithm and no certificate.
    X509_ALGOR_get0(&object, &type, &value, NULL);
    CHECK(object == NULL && type == V_ASN1_UNDEF && value == &parts_not_written);
    X509_get0_signature(&signature, &algorithm, NULL);
    CHECK(signature == NULL && algorithm == NULL);
    X509_free(x);
}

// X509_PUBKEY_get0_param writes each part alone, and the identifier it
// gives is its algorithm's.
static void test_key_info_pointers(void) {
    X509 *x = pem_fixture_certificate("rsa_chain.pem");
    const X509_PUBKEY *info = X509_get_X509_PUBKEY(x);
    ASN1_OBJECT *object = NULL;
    const ASN1_OBJECT *of_algorithm = NULL;
    const unsigned char *key = NULL;
    int key_len = -1;
    X509_ALGOR *algorithm = NULL;
    REQUIRE(info != NULL);
    CHECK(X509_PUBKEY_get0_param(NULL, NULL, NULL, NULL, info) == 1);
    CHECK(X509_PUBKEY_get0_param(&object, NULL, NULL, NULL, info) == 1 && object != NULL);
    CHECK(X509_PUBKEY_get0_param(NULL, &key, NULL, NULL, info) == 1 && key != NULL);
    CHECK(X509_PUBKEY_get0_param(NULL, NULL, &key_len, NULL, info) == 1 && key_len == 270);
    CHECK(X509_PUBKEY_get0_param(NULL, NULL, NULL, &algorithm, info) == 1 && algorithm != NULL);
    X509_ALGOR_get0(&of_algorithm, NULL, NULL, algorithm);
    CHECK(of_algorithm == object && OBJ_obj2nid(object) == NID_rsaEncryption);
    CHECK(ERR_peek_error() == 0);
    // The layer's own: no key.
    object = NULL;
    key = NULL;
    algorithm = NULL;
    key_len = -1;
    CHECK(X509_PUBKEY_get0_param(&object, &key, &key_len, &algorithm, NULL) == 0);
    CHECK(object == NULL && key == NULL && key_len == -1 && algorithm == NULL);
    CHECK(pem_error_is(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER));
    CHECK(X509_get_X509_PUBKEY(NULL) == NULL);
    X509_free(x);
}

// i2d_X509_PUBKEY gives the length for no buffer, writes to a buffer and
// moves past the bytes, and allocates where the buffer is NULL.
static void test_key_info_bytes(void) {
    X509 *x = pem_fixture_certificate("chain.pem");
    const X509_PUBKEY *info = X509_get_X509_PUBKEY(x);
    unsigned char buffer[PARTS_INFO_LEN_MAX + 1];
    unsigned char *at = buffer;
    unsigned char *copy = NULL;
    int len = i2d_X509_PUBKEY(info, NULL);
    REQUIRE(len == 91);
    memset(buffer, 'x', sizeof buffer);
    CHECK(i2d_X509_PUBKEY(info, &at) == len && at == buffer + len && buffer[len] == 'x');
    CHECK(i2d_X509_PUBKEY(info, &copy) == len);
    CHECK(copy != NULL && memcmp(copy, buffer, (size_t)len) == 0);
    OPENSSL_free(copy);
    copy = NULL;
    allocations_before_failure = 0;
    CHECK(i2d_X509_PUBKEY(info, &copy) < 0 && copy == NULL);
    allocations_before_failure = -1;
    CHECK(pem_error_is(ERR_LIB_X509, ERR_R_MALLOC_FAILURE));
    CHECK(i2d_X509_PUBKEY(NULL, NULL) == 0 && i2d_X509_PUBKEY(NULL, &copy) == 0);
    CHECK(copy == NULL && ERR_peek_error() == 0);
    X509_free(x);
}

// The value of the first extension of a stack whose identifier has the
// number nid, or NULL.
static const ASN1_OCTET_STRING *extension_data(const STACK_OF(X509_EXTENSION) * extensions,
                                               int nid) {
    for (int i = 0; i < sk_X509_EXTENSION_num(extensions); i++) {
        CH_OPENSSL_API_CONST X509_EXTENSION *extension = sk_X509_EXTENSION_value(extensions, i);
        if (OBJ_obj2nid(X509_EXTENSION_get_object(extension)) == nid) {
            return X509_EXTENSION_get_data(extension);
        }
    }
    return NULL;
}

// 1 where data is an OCTET STRING of the len bytes at wanted.
static int extension_data_is(const ASN1_OCTET_STRING *data, const unsigned char *wanted, int len) {
    int same = data != NULL && ASN1_STRING_type(data) == V_ASN1_OCTET_STRING &&
               ASN1_STRING_length(data) == len &&
               memcmp(ASN1_STRING_get0_data(data), wanted, (size_t)len) == 0;
#if CH_OPENSSL_API == 3
    // The layer's own: OpenSSL sets its flag 0x80 here.
    same = same && data->flags == 0;
#endif
    return same;
}

// The stack holds the extensions X509_get_ext gives, in their order,
// and each value is the content of the extension's OCTET STRING.
static void test_extension_stack(void) {
    static const unsigned char basic_constraints[] = {0x30, 0x00};
    static const unsigned char key_usage[] = {0x03, 0x02, 0x05, 0xa0};
    X509 *x = pem_fixture_certificate("ext_chain.pem");
    X509 *none = pem_fixture_certificate("ext_none_chain.pem");
    const STACK_OF(X509_EXTENSION) *extensions = X509_get0_extensions(x);
    CHECK(X509_get_ext_count(x) == PARTS_EXT_CHAIN_COUNT);
    CHECK(sk_X509_EXTENSION_num(extensions) == PARTS_EXT_CHAIN_COUNT);
    for (int i = 0; i < PARTS_EXT_CHAIN_COUNT; i++) {
        CHECK(sk_X509_EXTENSION_value(extensions, i) == X509_get_ext(x, i));
    }
    CHECK(sk_X509_EXTENSION_value(extensions, -1) == NULL);
    CHECK(sk_X509_EXTENSION_value(extensions, PARTS_EXT_CHAIN_COUNT) == NULL);
    CHECK(extension_data_is(extension_data(extensions, NID_basic_constraints), basic_constraints,
                            sizeof basic_constraints));
    CHECK(
        extension_data_is(extension_data(extensions, NID_key_usage), key_usage, sizeof key_usage));
    // A certificate with no extension has no stack.
    CHECK(X509_get_ext_count(none) == 0 && X509_get0_extensions(none) == NULL);
    CHECK(sk_X509_EXTENSION_num(X509_get0_extensions(none)) == -1);
    CHECK(X509_EXTENSION_get_data(NULL) == NULL);
    // The layer's own: no certificate.
    CHECK(X509_get0_extensions(NULL) == NULL);
    CHECK(ERR_peek_error() == 0);
    X509_free(x);
    X509_free(none);
}

// One allocation of a certificate's read fails at each place in turn. A
// certificate that the read gives holds each extension in its stack.
static void test_extension_stack_allocation_failures(void) {
    long completed = 0;
    for (long at = 0; at < PARTS_ALLOCATIONS_MAX; at++) {
        BIO *bio = pem_file_bio("ext_chain.pem");
        allocations_before_failure = at;
        X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (x != NULL) {
            CHECK(sk_X509_EXTENSION_num(X509_get0_extensions(x)) == PARTS_EXT_CHAIN_COUNT);
            completed += allocations_before_failure >= 0;
        }
        allocations_before_failure = -1;
        X509_free(x);
        BIO_free(bio);
        ERR_clear_error();
    }
    // The last turns failed no allocation: the read makes fewer.
    CHECK(completed > 0);
}

static void run_parts_tests(void) {
    test_parts_of_certificates();
    test_parts_pointers();
    test_key_info_pointers();
    test_key_info_bytes();
    test_extension_stack();
    test_extension_stack_allocation_failures();
}

#endif
