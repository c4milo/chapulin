// A certificate's alternative names and its chain as a stack
// (openssl/x509v3.h, openssl/x509.h's X509_get_ext_d2i, openssl/ssl.h's
// SSL_get_peer_cert_chain), read from the leaf of the names identity,
// whose subjectAltName test/openssl-api-fixtures.sh wrote. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_ALT_NAMES_TESTS_H
#define OPENSSL_API_ALT_NAMES_TESTS_H

#include <openssl/x509v3.h>

#include "openssl_api_test.h"

// One name the subjectAltName must hold as a string: its bytes, its
// kind and the type of its string.
typedef struct {
    const unsigned char *bytes;
    int len;
    int kind;
    int type;
} expected_alt_name;

static const unsigned char alt_address_4[] = {192, 0, 2, 7};
static const unsigned char alt_address_16[] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                               0,    0,    0,    0,    0, 0, 0, 7};
#define ALT_TEXT(text) (const unsigned char *)(text), (int)sizeof(text) - 1

// The six names of the leaf that are strings, in the certificate's
// order. A registeredID, a directoryName and an otherName follow them.
static const expected_alt_name alt_names[] = {
    {ALT_TEXT("layer.example.test"), GEN_DNS, V_ASN1_IA5STRING},
    {ALT_TEXT("*.example.test"), GEN_DNS, V_ASN1_IA5STRING},
    {alt_address_4, sizeof alt_address_4, GEN_IPADD, V_ASN1_OCTET_STRING},
    {alt_address_16, sizeof alt_address_16, GEN_IPADD, V_ASN1_OCTET_STRING},
    {ALT_TEXT("admin@example.test"), GEN_EMAIL, V_ASN1_IA5STRING},
    {ALT_TEXT("https://example.test/a"), GEN_URI, V_ASN1_IA5STRING},
};
#define ALT_STRINGS 6
#define ALT_NAMES 9

// The leaf of the names identity, with a reference of the caller's, from
// a connection that is closed again.
static X509 *alt_names_leaf(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("names_root.pem");
    pair.server_ctx = new_server_ctx("names_chain.pem", "names_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    X509 *leaf = SSL_get1_peer_certificate(pair.client);
    free_pair(&pair);
    return leaf;
}

static void check_alt_string(const GENERAL_NAME *name, const expected_alt_name *want) {
    REQUIRE(name != NULL);
    CHECK(name->type == want->kind);
    // The members of one kind's string share a place in the union.
    const ASN1_STRING *string = name->d.ia5;
    REQUIRE(string != NULL && string == name->d.iPAddress);
    CHECK(ASN1_STRING_type(string) == want->type);
    CHECK(ASN1_STRING_length(string) == want->len);
    CHECK(memcmp(ASN1_STRING_get0_data(string), want->bytes, (size_t)want->len) == 0);
    // A byte of 0 follows the bytes, as OpenSSL ends each string: curl
    // calls strlen on a name's data.
    CHECK(ASN1_STRING_get0_data(string)[want->len] == 0);
}

// The three names after the strings: an object, a name and a kind the
// layer has no value for.
static void check_alt_others(const GENERAL_NAMES *names) {
    const GENERAL_NAME *rid = sk_GENERAL_NAME_value(names, 6);
    const GENERAL_NAME *directory = sk_GENERAL_NAME_value(names, 7);
    const GENERAL_NAME *other = sk_GENERAL_NAME_value(names, 8);
    REQUIRE(rid != NULL && directory != NULL && other != NULL);
    CHECK(rid->type == GEN_RID && rid->d.registeredID != NULL);
    CHECK(OBJ_obj2nid(rid->d.registeredID) == NID_undef);
    CHECK(directory->type == GEN_DIRNAME);
    const X509_NAME *name = directory->d.directoryName;
    REQUIRE(name != NULL && X509_NAME_entry_count(name) == 2);
    CHECK(X509_NAME_get_index_by_NID(name, NID_organizationName, -1) == 0);
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, 1));
    REQUIRE(value != NULL);
    CHECK(ASN1_STRING_length(value) == 5);
    CHECK(memcmp(ASN1_STRING_get0_data(value), "entry", 5) == 0);
    CHECK(other->type == GEN_OTHERNAME && other->d.otherName == NULL);
}

// A program reads the names as libpq does, and frees them each way. The
// stack lives past its certificate.
static void test_alt_names(void) {
    X509 *leaf = alt_names_leaf();
    int critical = 7;
    REQUIRE(leaf != NULL);
    GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name, &critical, NULL);
    GENERAL_NAMES *again = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
    X509_free(leaf);
    REQUIRE(names != NULL && again != NULL && names != again);
    CHECK(critical == 0);
    CHECK(sk_GENERAL_NAME_num(names) == ALT_NAMES);
    for (int i = 0; i < ALT_STRINGS; i++) {
        check_alt_string(sk_GENERAL_NAME_value(names, i), &alt_names[i]);
    }
    check_alt_others(names);
    CHECK(sk_GENERAL_NAME_value(names, ALT_NAMES) == NULL);
    CHECK(sk_GENERAL_NAME_value(names, -1) == NULL);
    sk_GENERAL_NAME_pop_free(names, GENERAL_NAME_free);
    GENERAL_NAMES_free(again);
    GENERAL_NAMES_free(NULL);
    GENERAL_NAME_free(NULL);
    CHECK(ERR_peek_error() == 0);
}

// An extension the certificate lacks, one it has that the layer does not
// decode, and a walk over the ones of one number.
static void test_extension_answers(void) {
    X509 *leaf = alt_names_leaf();
    int critical = 7;
    int at = -1;
    REQUIRE(leaf != NULL);
    CHECK(X509_get_ext_d2i(leaf, NID_issuer_alt_name, &critical, NULL) == NULL);
    CHECK(critical == -1 && ERR_peek_error() == 0);
    CHECK(X509_get_ext_d2i(leaf, NID_key_usage, &critical, NULL) == NULL);
    CHECK(critical == 1 && ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    CHECK(X509_get_ext_d2i(leaf, NID_ext_key_usage, &critical, NULL) == NULL && critical == 0);
    ERR_clear_error();
    CHECK(X509_get_ext_d2i(leaf, NID_basic_constraints, NULL, NULL) == NULL);
    ERR_clear_error();
    CHECK(X509_get_ext_d2i(leaf, NID_undef, &critical, NULL) == NULL && critical == -1);
    CHECK(X509_get_ext_d2i(leaf, 99999, &critical, NULL) == NULL && critical == -1);
    // The subjectAltName is the certificate's first extension, and its
    // one of that number.
    GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name, &critical, &at);
    CHECK(names != NULL && at == 0 && critical == 0);
    GENERAL_NAMES_free(names);
    CHECK(X509_get_ext_d2i(leaf, NID_subject_alt_name, &critical, &at) == NULL);
    CHECK(at == -1 && critical == -1 && ERR_peek_error() == 0);
    X509_free(leaf);
}

// The most allocations one X509_get_ext_d2i of the leaf makes, by far: a
// stack, a block for each name and a directory name.
#define ALT_ALLOCATIONS_MAX 32

// One allocation fails at each place of the call in turn. The call then
// gives the names or NULL with the flag of the extension it found, and
// every block comes back.
static void test_alt_names_allocation_failures(void) {
    X509 *leaf = alt_names_leaf();
    long given = 0;
    REQUIRE(leaf != NULL);
    for (long at = 0; at < ALT_ALLOCATIONS_MAX; at++) {
        int critical = 7;
        allocations_before_failure = at;
        GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name, &critical, NULL);
        given += names != NULL && allocations_before_failure >= 0;
        allocations_before_failure = -1;
        CHECK(critical == 0);
        CHECK(names == NULL || sk_GENERAL_NAME_num(names) == ALT_NAMES);
        GENERAL_NAMES_free(names);
        ERR_clear_error();
    }
    CHECK(given > 0);
    X509_free(leaf);
}

// The path a client verified, as a stack that belongs to the connection.
static void test_chain_stack(void) {
    test_pair pair = {0};
    start_pair(&pair, "chain.pem", "key.pem");
    CHECK(SSL_get_peer_cert_chain(pair.client) == NULL);
    connect_pair(&pair);
    const STACK_OF(X509) *chain = SSL_get_peer_cert_chain(pair.client);
    REQUIRE(chain != NULL);
    CHECK(sk_X509_num(chain) == 1);
    CHECK(sk_X509_value(chain, 0) == SSL_get0_peer_certificate(pair.client));
    CHECK(sk_X509_value(chain, 1) == NULL);
    CHECK(SSL_get0_verified_chain(pair.client) == chain);
    CHECK(SSL_get_peer_cert_chain(pair.server) == NULL);
    CHECK(SSL_get0_verified_chain(pair.server) == NULL);
    free_pair(&pair);
}

// A stack of a program's own, through the macros of its type.
static void test_own_stack(void) {
    X509 *leaf = alt_names_leaf();
    REQUIRE(leaf != NULL);
    GENERAL_NAMES *given = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
    STACK_OF(GENERAL_NAME) *own = sk_GENERAL_NAME_new_null();
    REQUIRE(given != NULL && own != NULL);
    CHECK(sk_GENERAL_NAME_num(own) == 0 && sk_GENERAL_NAME_value(own, 0) == NULL);
    // More items than a new stack has space for, so it grows.
    for (int i = 0; i < ALT_NAMES; i++) {
        CHECK(sk_GENERAL_NAME_push(own, sk_GENERAL_NAME_value(given, i)) == i + 1);
    }
    CHECK(sk_GENERAL_NAME_value(own, ALT_NAMES - 1) == sk_GENERAL_NAME_value(given, ALT_NAMES - 1));
    // The names belong to the first stack: the second frees itself alone.
    sk_GENERAL_NAME_free(own);
    GENERAL_NAMES_free(given);
    CHECK(OPENSSL_sk_num(NULL) == -1);
    CHECK(OPENSSL_sk_push(NULL, leaf) == 0);
    ERR_clear_error();
    sk_GENERAL_NAME_free(NULL);
    X509_free(leaf);
}

static void run_alt_names_tests(void) {
    test_alt_names();
    test_extension_answers();
    test_alt_names_allocation_failures();
    test_chain_stack();
    test_own_stack();
}

#endif
