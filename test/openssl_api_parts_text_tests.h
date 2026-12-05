// A certificate's parts as text (openssl/asn1.h, ASN1_STRING_print;
// openssl/pem.h, PEM_write_bio_X509): the bytes of an extension's value
// that curl prints where it has no text for the extension, and the
// certificate's PEM block. OpenSSL 3.6.5 and 4.0.3 give each answer
// here, and each fixture's file is the text that OpenSSL wrote. Included
// by test/openssl_api_test.c.
#ifndef OPENSSL_API_PARTS_TEXT_TESTS_H
#define OPENSSL_API_PARTS_TEXT_TESTS_H

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "openssl_api_key_tests.h"
#include "openssl_api_parts_tests.h"
#include "openssl_api_pem_tests.h"
#include "openssl_api_text_tests.h"

// The most bytes of a fixture's PEM text below: an ML-DSA-87
// certificate's.
#define PARTS_PEM_LEN_MAX 16384
// Every value of a byte.
#define PARTS_BYTE_VALUES 256
// The bytes of names_chain.pem's subjectAltName, which take three
// writes of 80 bytes.
#define PARTS_ALT_NAME_LEN 187

// What ASN1_STRING_print writes for len bytes: each byte from a space to
// '~', a line feed and a carriage return as they are, and a '.' for each
// other one.
static void printed_bytes(const unsigned char *bytes, int len, char *text) {
    for (int i = 0; i < len; i++) {
        int kept = (bytes[i] >= ' ' && bytes[i] <= '~') || bytes[i] == '\n' || bytes[i] == '\r';
        text[i] = kept ? (char)bytes[i] : '.';
    }
    text[len] = '\0';
}

// The value of the extension of name's certificate with the number nid
// prints as wanted, or by the rule above where wanted is NULL.
static void check_extension_printed(const char *name, int nid, const char *wanted) {
    char by_rule[PARTS_BYTE_VALUES];
    X509 *x = pem_fixture_certificate(name);
    const ASN1_OCTET_STRING *data = extension_data(X509_get0_extensions(x), nid);
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL && data != NULL && ASN1_STRING_length(data) < PARTS_BYTE_VALUES);
    printed_bytes(ASN1_STRING_get0_data(data), ASN1_STRING_length(data), by_rule);
    CHECK(ASN1_STRING_print(bio, data) == 1);
    CHECK(bio_holds(bio, wanted != NULL ? wanted : by_rule));
    CHECK(ERR_peek_error() == 0);
    BIO_free(bio);
    X509_free(x);
}

// The values of extensions print as OpenSSL printed them: a line feed
// stays, and a value of 187 bytes takes more than one write.
static void test_strings_printed(void) {
    X509 *x = pem_fixture_certificate("names_chain.pem");
    const ASN1_OCTET_STRING *alt_name =
        extension_data(X509_get0_extensions(x), NID_subject_alt_name);
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *fixed = BIO_new_mem_buf("abc", 3);
    REQUIRE(bio != NULL && fixed != NULL && alt_name != NULL);
    check_extension_printed("ext_chain.pem", NID_undef, "..hello");
    check_extension_printed("ext_chain.pem", NID_key_usage, "....");
    check_extension_printed("chain.pem", NID_ext_key_usage, "0\n..+.......");
    check_extension_printed("chain.pem", NID_subject_alt_name, "0...layer.example.test..localhost");
    CHECK(ASN1_STRING_length(alt_name) == PARTS_ALT_NAME_LEN);
    check_extension_printed("names_chain.pem", NID_subject_alt_name, NULL);
    // No string, as in OpenSSL, and a BIO that takes no write.
    CHECK(ASN1_STRING_print(bio, NULL) == 0);
    CHECK(ERR_peek_error() == 0 && bio_holds(bio, ""));
    CHECK(ASN1_STRING_print(fixed, alt_name) == 0);
    ERR_clear_error();
    BIO_free(bio);
    BIO_free(fixed);
    X509_free(x);
}

#if CH_OPENSSL_API == 3
// A string of each byte's value, which a program of line 3 can make: 256
// bytes, in four writes. An empty string writes nothing.
static void test_each_byte_printed(void) {
    unsigned char bytes[PARTS_BYTE_VALUES];
    char wanted[PARTS_BYTE_VALUES + 1];
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    memset(wanted, '.', PARTS_BYTE_VALUES);
    wanted[PARTS_BYTE_VALUES] = '\0';
    wanted['\n'] = '\n';
    wanted['\r'] = '\r';
    for (int value = 0; value < PARTS_BYTE_VALUES; value++) {
        bytes[value] = (unsigned char)value;
        if (value >= ' ' && value <= '~') {
            wanted[value] = (char)value;
        }
    }
    ASN1_STRING string = {PARTS_BYTE_VALUES, V_ASN1_OCTET_STRING, bytes, 0};
    CHECK(ASN1_STRING_print(bio, &string) == 1);
    BUF_MEM *held = NULL;
    CHECK(BIO_get_mem_ptr(bio, &held) == 1 && held->length == PARTS_BYTE_VALUES &&
          memcmp(held->data, wanted, PARTS_BYTE_VALUES) == 0);
    CHECK(BIO_reset(bio) == 1);
    string.length = 0;
    CHECK(ASN1_STRING_print(bio, &string) == 1 && bio_holds(bio, ""));
    BIO_free(bio);
}
#endif

// PEM_write_bio_X509 writes the certificate of the fixture name as the
// fixture's file holds it, and a read of that text gives the same
// certificate.
static void check_pem_written(const char *name) {
    unsigned char wanted[PARTS_PEM_LEN_MAX];
    size_t wanted_len = key_fixture_bytes(name, wanted, sizeof wanted - 1);
    X509 *x = pem_fixture_certificate(name);
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    wanted[wanted_len] = '\0';
    CHECK(PEM_write_bio_X509(bio, x) == 1);
    CHECK(bio_holds(bio, (const char *)wanted));
    X509 *again = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    CHECK(again != NULL && pem_same_bytes(again, x));
    CHECK(ERR_peek_error() == 0);
    X509_free(again);
    X509_free(x);
    BIO_free(bio);
}

// The DER of chain.pem ends a group of 3 bytes, ext_chain.pem's holds 1
// byte more and names_chain.pem's 2, and ext_none_chain.pem's ends a
// line of 64 characters.
static void test_pem_written(void) {
    check_pem_written("chain.pem");
    check_pem_written("ext_chain.pem");
    check_pem_written("names_chain.pem");
    check_pem_written("ext_none_chain.pem");
    check_pem_written("rsa_chain.pem");
    check_pem_written("client_mldsa_chain.pem");
}

// No certificate, no BIO, an allocation that fails, and a BIO that takes
// no write: each returns 0, and a memory BIO stays empty.
static void test_pem_write_refusals(void) {
    X509 *x = pem_fixture_certificate("chain.pem");
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *fixed = BIO_new_mem_buf("abc", 3);
    REQUIRE(bio != NULL && fixed != NULL);
    CHECK(PEM_write_bio_X509(bio, NULL) == 0);
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER));
    CHECK(PEM_write_bio_X509(NULL, x) == 0);
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER));
    allocations_before_failure = 0;
    CHECK(PEM_write_bio_X509(bio, x) == 0);
    allocations_before_failure = -1;
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE));
    CHECK(bio_holds(bio, ""));
    CHECK(PEM_write_bio_X509(fixed, x) == 0);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    BIO_free(bio);
    BIO_free(fixed);
    X509_free(x);
}

static void run_parts_text_tests(void) {
    test_strings_printed();
#if CH_OPENSSL_API == 3
    test_each_byte_printed();
#endif
    test_pem_written();
    test_pem_write_refusals();
}

#endif
