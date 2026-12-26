// A certificate's names, its object identifiers and its signature
// algorithm (openssl/x509.h, openssl/asn1.h, openssl/objects.h), read
// from the leaf of the names identity, whose subject and issuer
// test/openssl-api-fixtures.sh wrote. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_NAMES_TESTS_H
#define OPENSSL_API_NAMES_TESTS_H

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include "openssl_api_test.h"

// One attribute a name must hold: its number, its two names, the type
// of its value and the value.
typedef struct {
    const char *short_name;
    const char *long_name;
    const char *text;
    int nid;
    int type;
} expected_entry;

// The subject of the names identity's leaf, in the certificate's order:
// DER sorts the two attributes of the one set by their encodings, and
// the shorter one comes first.
static const expected_entry names_subject[] = {
    {"C",  "countryName",            "CO",                 NID_countryName,            V_ASN1_PRINTABLESTRING},
    {"O",  "organizationName",       "Example Org",        NID_organizationName,       V_ASN1_UTF8STRING     },
    {"OU", "organizationalUnitName", "first",              NID_organizationalUnitName, V_ASN1_UTF8STRING     },
    {"CN", "commonName",             "second of one set",  NID_commonName,             V_ASN1_UTF8STRING     },
    {"CN", "commonName",             "layer.example.test", NID_commonName,             V_ASN1_UTF8STRING     },
};
static const expected_entry names_issuer[] = {
    {"O",  "organizationName", "chapulin test",          NID_organizationName, V_ASN1_UTF8STRING},
    {"CN", "commonName",       "OpenSSL API names root", NID_commonName,       V_ASN1_UTF8STRING},
};

static void check_entry(const X509_NAME *name, int index, const expected_entry *want) {
    const X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, index);
    REQUIRE(entry != NULL);
    const ASN1_OBJECT *object = X509_NAME_ENTRY_get_object(entry);
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(entry);
    REQUIRE(object != NULL && value != NULL);
    CHECK(OBJ_obj2nid(object) == want->nid);
    CHECK(strcmp(OBJ_nid2sn(want->nid), want->short_name) == 0);
    CHECK(strcmp(OBJ_nid2ln(want->nid), want->long_name) == 0);
    CHECK(ASN1_STRING_type(value) == want->type);
    CHECK(ASN1_STRING_length(value) == (int)strlen(want->text));
    CHECK(memcmp(ASN1_STRING_get0_data(value), want->text, strlen(want->text)) == 0);
    // A byte of 0 follows the value, as OpenSSL ends each string.
    CHECK(strlen((const char *)ASN1_STRING_get0_data(value)) == strlen(want->text));
#if CH_OPENSSL_API == 3
    // OpenSSL 3 shows a program the struct, and OpenSSL 4 does not.
    CHECK(value->length == ASN1_STRING_length(value) &&
          value->data == ASN1_STRING_get0_data(value));
#endif
}

static void check_name(const X509_NAME *name, const expected_entry *want, int count) {
    REQUIRE(name != NULL);
    CHECK(X509_NAME_entry_count(name) == count);
    for (int i = 0; i < count; i++) {
        check_entry(name, i, &want[i]);
    }
    CHECK(X509_NAME_get_entry(name, count) == NULL);
    CHECK(X509_NAME_get_entry(name, -1) == NULL);
    CHECK(X509_NAME_entry_count(NULL) == 0);
}

// X509_NAME_get_index_by_NID walks the entries of one type, and
// X509_NAME_get_text_by_NID copies the first, cut to the buffer. OpenSSL 4
// marks the second call deprecated and still has it, so the test calls
// it at both lines, with that warning off for this one function.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static void check_name_search(const X509_NAME *subject) {
    char text[32];
    CHECK(X509_NAME_get_index_by_NID(subject, NID_commonName, -1) == 3);
    CHECK(X509_NAME_get_index_by_NID(subject, NID_commonName, 3) == 4);
    CHECK(X509_NAME_get_index_by_NID(subject, NID_commonName, 4) == -1);
    CHECK(X509_NAME_get_index_by_NID(subject, NID_countryName, -7) == 0);
    CHECK(X509_NAME_get_index_by_NID(subject, NID_localityName, -1) == -1);
    // A number that is none of the layer's, and the number of no object.
    CHECK(X509_NAME_get_index_by_NID(subject, 99999, -1) == -2);
    CHECK(X509_NAME_get_index_by_NID(subject, NID_undef, -1) == -2);
    CHECK(ERR_peek_error() == 0);
    memset(text, 0x5a, sizeof text);
    CHECK(X509_NAME_get_text_by_NID(subject, NID_commonName, text, sizeof text) == 17);
    CHECK(strcmp(text, "second of one set") == 0 && text[18] == 0x5a);
    CHECK(X509_NAME_get_text_by_NID(subject, NID_commonName, NULL, 0) == 17);
    memset(text, 0x5a, sizeof text);
    CHECK(X509_NAME_get_text_by_NID(subject, NID_organizationName, text, 8) == 7);
    CHECK(strcmp(text, "Example") == 0 && text[8] == 0x5a);
    CHECK(X509_NAME_get_text_by_NID(subject, NID_organizationName, text, 0) == 0);
    CHECK(X509_NAME_get_text_by_NID(subject, NID_localityName, text, sizeof text) == -1);
}
#pragma GCC diagnostic pop

// The names identity's root signed its leaf with ECDSA over SHA-256.
static void check_signature(X509 *leaf) {
    int digest = -1;
    int key = -1;
    int bits = -1;
    uint32_t flags = 0;
    CHECK(X509_get_signature_nid(leaf) == NID_ecdsa_with_SHA256);
    CHECK(X509_get_signature_info(leaf, &digest, &key, &bits, &flags) == 1);
    CHECK(digest == NID_sha256 && key == NID_X9_62_id_ecPublicKey && bits == 128);
    CHECK(flags == (X509_SIG_INFO_VALID | X509_SIG_INFO_TLS));
    CHECK(X509_get_signature_info(leaf, NULL, NULL, NULL, NULL) == 1);
    CHECK(EVP_get_digestbynid(digest) == EVP_sha256());
}

static void test_certificate_names(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("names_root.pem");
    pair.server_ctx = new_server_ctx("names_chain.pem", "names_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    X509 *leaf = SSL_get1_peer_certificate(pair.client);
    REQUIRE(leaf != NULL);
    free_pair(&pair);
    // The names live as long as the certificate, past its connection.
    CHECK(X509_get_version(leaf) == X509_VERSION_3);
    check_name(X509_get_subject_name(leaf), names_subject, 5);
    check_name(X509_get_issuer_name(leaf), names_issuer, 2);
    check_name_search(X509_get_subject_name(leaf));
    check_signature(leaf);
    X509_free(leaf);
}

// The rows of the object table a program reads by number or by name.
static void test_objects(void) {
    int digest = -1;
    int key = -1;
    CHECK(strcmp(OBJ_nid2sn(NID_undef), "UNDEF") == 0);
    CHECK(strcmp(OBJ_nid2ln(NID_undef), "undefined") == 0);
    CHECK(strcmp(OBJ_nid2sn(NID_subject_alt_name), "subjectAltName") == 0);
    CHECK(strcmp(OBJ_nid2ln(NID_sha256WithRSAEncryption), "sha256WithRSAEncryption") == 0);
    CHECK(strcmp(OBJ_nid2sn(NID_sha256WithRSAEncryption), "RSA-SHA256") == 0);
    CHECK(OBJ_nid2sn(99999) == NULL && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    CHECK(OBJ_nid2ln(-1) == NULL);
    ERR_clear_error();
    CHECK(OBJ_obj2nid(NULL) == NID_undef);
    CHECK(OBJ_find_sigid_algs(NID_sha384WithRSAEncryption, &digest, &key) == 1);
    CHECK(digest == NID_sha384 && key == NID_rsaEncryption);
    CHECK(OBJ_find_sigid_algs(NID_ecdsa_with_SHA512, &digest, NULL) == 1 && digest == NID_sha512);
    CHECK(OBJ_find_sigid_algs(NID_rsassaPss, &digest, &key) == 1);
    CHECK(digest == NID_undef && key == NID_rsassaPss);
    CHECK(OBJ_find_sigid_algs(NID_ED25519, NULL, &key) == 1 && key == NID_ED25519);
    digest = -1;
    CHECK(OBJ_find_sigid_algs(NID_sha256, &digest, &key) == 0 && digest == -1);
    CHECK(OBJ_find_sigid_algs(NID_undef, &digest, &key) == 0);
}

// A digest by either of its names, in any letter case, and by its number.
static void test_digest_names(void) {
    CHECK(EVP_get_digestbyname("SHA256") == EVP_sha256());
    CHECK(EVP_get_digestbyname("sha384") == EVP_sha384());
    CHECK(EVP_get_digestbyname("Sha512") == EVP_sha512());
    CHECK(EVP_get_digestbyname("MD5") == EVP_md5());
    CHECK(EVP_get_digestbyname("sha1") == EVP_sha1());
    CHECK(EVP_get_digestbyname("SHA512-256") == EVP_sha512_256());
    CHECK(EVP_get_digestbyname("sha512-256") == EVP_sha512_256());
    CHECK(EVP_get_digestbyname("sha25") == NULL);
    CHECK(EVP_get_digestbyname("") == NULL);
    CHECK(EVP_get_digestbyname(NULL) == NULL);
    CHECK(EVP_get_digestbynid(NID_sha384) == EVP_sha384());
    CHECK(EVP_get_digestbynid(NID_sha224) == EVP_sha224());
    CHECK(EVP_get_digestbynid(NID_sha512_256) == EVP_sha512_256());
}

static void run_names_tests(void) {
    test_certificate_names();
    test_objects();
    test_digest_names();
}

#endif
