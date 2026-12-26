// An object identifier as text (openssl/objects.h, OBJ_obj2txt;
// openssl/asn1.h, i2t_ASN1_OBJECT and i2a_ASN1_OBJECT): the calls curl
// makes for a certificate's signature algorithm, its key's algorithm and
// each extension's name. Each wanted text is what the same call of
// OpenSSL 3.6.5 and 4.0.3 gave for the identifier. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_OBJECT_TEXT_TESTS_H
#define OPENSSL_API_OBJECT_TEXT_TESTS_H

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include "openssl_api_test.h"
#include "openssl_api_text_forms_tests.h"
#include "openssl_api_text_tests.h"

// The buffer for an identifier's text: more than the 1,173 characters of
// the longest identifier that OpenSSL writes, 586 bytes of arcs below
// 128.
#define OBJECT_TEXT_CAP 1280
// The arcs after "1.2" in the identifier of 586 bytes, and in the one of
// 587.
#define OBJECT_ARCS_MOST 585

// The subject of a server's own certificate, whose attribute types are
// the identifiers a test reads. They live as long as the SSL.
typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    const X509_NAME *subject;
} own_subject;

static own_subject own_subject_of(const char *chain, const char *key) {
    own_subject own = {0};
    own.ssl = text_server(chain, key, &own.ctx);
    own.subject = X509_get_subject_name(SSL_get_certificate(own.ssl));
    REQUIRE(own.subject != NULL);
    return own;
}

static void own_subject_free(own_subject *own) {
    SSL_free(own->ssl);
    SSL_CTX_free(own->ctx);
}

// The type of the attribute at loc of a subject.
static const ASN1_OBJECT *type_at(const own_subject *own, int loc) {
    const ASN1_OBJECT *type = X509_NAME_ENTRY_get_object(X509_NAME_get_entry(own->subject, loc));
    REQUIRE(type != NULL);
    return type;
}

// A buffer that a call has not written yet: each byte is 'x'.
static void buffer_fill(char buffer[OBJECT_TEXT_CAP]) {
    memset(buffer, 'x', OBJECT_TEXT_CAP);
}

// One identifier's text is wanted, in buffers of each length that decides
// what is written: the call returns the whole length for each, writes
// one character less than the buffer holds and a terminator, and writes
// nothing to a buffer of no byte and to no buffer.
static void check_object_text(const ASN1_OBJECT *object, int no_name, const char *wanted) {
    char buffer[OBJECT_TEXT_CAP];
    int len = (int)strlen(wanted);
    REQUIRE(len >= 2 && len + 2 < OBJECT_TEXT_CAP);
    buffer_fill(buffer);
    CHECK(OBJ_obj2txt(buffer, sizeof buffer, object, no_name) == len);
    CHECK(strcmp(buffer, wanted) == 0);
    buffer_fill(buffer);
    CHECK(OBJ_obj2txt(buffer, len + 1, object, no_name) == len);
    CHECK(strcmp(buffer, wanted) == 0 && buffer[len + 1] == 'x');
    buffer_fill(buffer);
    CHECK(OBJ_obj2txt(buffer, len, object, no_name) == len);
    CHECK(strlen(buffer) == (size_t)len - 1 && strncmp(buffer, wanted, (size_t)len - 1) == 0);
    CHECK(buffer[len] == 'x');
    buffer_fill(buffer);
    CHECK(OBJ_obj2txt(buffer, 1, object, no_name) == len);
    CHECK(buffer[0] == '\0' && buffer[1] == 'x');
    buffer_fill(buffer);
    CHECK(OBJ_obj2txt(buffer, 0, object, no_name) == len);
    CHECK(OBJ_obj2txt(buffer, -1, object, no_name) == len);
    CHECK(buffer[0] == 'x');
    CHECK(OBJ_obj2txt(NULL, 0, object, no_name) == len);
    CHECK(OBJ_obj2txt(NULL, OBJECT_TEXT_CAP, object, no_name) == len);
}

// An identifier the layer has a number for reads as its long name and as
// its arcs, through OBJ_obj2txt, i2t_ASN1_OBJECT and i2a_ASN1_OBJECT.
static void check_named_object(const ASN1_OBJECT *object, const char *name, const char *arcs) {
    char buffer[OBJECT_TEXT_CAP];
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    check_object_text(object, 0, name);
    check_object_text(object, 1, arcs);
    CHECK(i2t_ASN1_OBJECT(buffer, sizeof buffer, object) == (int)strlen(name));
    CHECK(strcmp(buffer, name) == 0);
    CHECK(i2a_ASN1_OBJECT(bio, object) == (int)strlen(name));
    CHECK(bio_holds(bio, name));
    BIO_free(bio);
}

// The types of a name and an extension that the layer has numbers for:
// arcs of one byte and of more, and a first arc of 0, of 1 and of 2.
static void test_named_objects(void) {
    own_subject text = own_subject_of("text_chain.pem", "text_key.pem");
    own_subject names = own_subject_of("names_chain.pem", "names_key.pem");
    const X509 *leaf = SSL_get_certificate(names.ssl);
    int alt_name_extensions = 0;
    check_named_object(type_at(&text, 0), "countryName", "2.5.4.6");
    check_named_object(type_at(&text, 2), "organizationalUnitName", "2.5.4.11");
    check_named_object(type_at(&text, 6), "userId", "0.9.2342.19200300.100.1.1");
    check_named_object(type_at(&text, 8), "emailAddress", "1.2.840.113549.1.9.1");
    for (int i = 0; i < X509_get_ext_count(leaf); i++) {
        const ASN1_OBJECT *object = X509_EXTENSION_get_object(X509_get_ext(leaf, i));
        if (OBJ_obj2nid(object) == NID_subject_alt_name) {
            check_named_object(object, "X509v3 Subject Alternative Name", "2.5.29.17");
            alt_name_extensions++;
        }
    }
    CHECK(alt_name_extensions == 1);
    own_subject_free(&text);
    own_subject_free(&names);
}

// "1.2" and count arcs of 1.
static void arcs_of_one(char buffer[OBJECT_TEXT_CAP], int count) {
    char *at = buffer;
    REQUIRE(3 + 2 * count < OBJECT_TEXT_CAP);
    at += snprintf(at, 4, "1.2");
    for (int i = 0; i < count; i++) {
        at += snprintf(at, 3, ".1");
    }
}

// A type the layer has no number for reads as its arcs with either
// no_name: an arc of 2^64 - 1, arcs of 79 and of 80 characters, and an
// identifier of 586 bytes, the longest that OpenSSL writes.
static void test_objects_as_arcs(void) {
    own_subject unknown = own_subject_of("text_unknown_chain.pem", "text_key.pem");
    own_subject arcs = own_subject_of("text_arcs_chain.pem", "text_key.pem");
    own_subject arcs_long = own_subject_of("text_arcs_long_chain.pem", "text_key.pem");
    own_subject wide = own_subject_of("text_arcs_wide_chain.pem", "text_key.pem");
    char most[OBJECT_TEXT_CAP];
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    arcs_of_one(most, OBJECT_ARCS_MOST);
    check_object_text(type_at(&unknown, 0), 0, "1.2.3.4.5");
    check_object_text(type_at(&unknown, 0), 1, "1.2.3.4.5");
    check_object_text(type_at(&arcs, 0), 0, "1.2.18446744073709551615");
    check_object_text(type_at(&arcs, 1), 0, FORM_ARCS_79);
    check_object_text(type_at(&arcs_long, 0), 0, FORM_ARCS_79 "9");
    check_object_text(type_at(&wide, 1), 0, most);
    // A BIO takes the whole text, whatever its length.
    CHECK(i2a_ASN1_OBJECT(bio, type_at(&wide, 1)) == (int)strlen(most));
    CHECK(bio_holds(bio, most));
    CHECK(BIO_reset(bio) == 1);
    CHECK(i2a_ASN1_OBJECT(bio, type_at(&unknown, 0)) == 9);
    CHECK(bio_holds(bio, "1.2.3.4.5"));
    BIO_free(bio);
    own_subject_free(&unknown);
    own_subject_free(&arcs);
    own_subject_free(&arcs_long);
    own_subject_free(&wide);
}

// An identifier with no text returns -1 from each call with an error
// queued, leaves the buffer empty and the BIO as it was.
static void check_object_refused(const ASN1_OBJECT *object) {
    char buffer[OBJECT_TEXT_CAP];
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    for (int no_name = 0; no_name <= 1; no_name++) {
        buffer_fill(buffer);
        CHECK(OBJ_obj2txt(buffer, sizeof buffer, object, no_name) == -1);
        CHECK(buffer[0] == '\0' && buffer[1] == 'x');
        CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_UNSUPPORTED);
        ERR_clear_error();
    }
    CHECK(OBJ_obj2txt(NULL, 0, object, 1) == -1);
    buffer_fill(buffer);
    CHECK(i2t_ASN1_OBJECT(buffer, sizeof buffer, object) == -1);
    CHECK(buffer[0] == '\0');
    ERR_clear_error();
    CHECK(BIO_puts(bio, "kept") == 4);
    CHECK(i2a_ASN1_OBJECT(bio, object) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(bio_holds(bio, "kept"));
    BIO_free(bio);
}

// What the calls refuse: an arc of 2^64, which OpenSSL writes, and an
// identifier of 587 bytes, as OpenSSL does. No identifier is no error:
// OBJ_obj2txt gives no text, and i2a_ASN1_OBJECT writes "NULL".
static void test_object_text_refusals(void) {
    own_subject wide = own_subject_of("text_arcs_wide_chain.pem", "text_key.pem");
    own_subject names = own_subject_of("names_chain.pem", "names_key.pem");
    char buffer[OBJECT_TEXT_CAP];
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *fixed = BIO_new_mem_buf("abc", 3);
    REQUIRE(bio != NULL && fixed != NULL);
    check_object_refused(type_at(&wide, 0));
    check_object_refused(type_at(&wide, 2));
    buffer_fill(buffer);
    CHECK(OBJ_obj2txt(buffer, sizeof buffer, NULL, 0) == 0);
    CHECK(buffer[0] == '\0' && buffer[1] == 'x');
    CHECK(OBJ_obj2txt(NULL, 0, NULL, 1) == 0);
    CHECK(i2t_ASN1_OBJECT(buffer, sizeof buffer, NULL) == 0);
    CHECK(ERR_peek_error() == 0);
    CHECK(i2a_ASN1_OBJECT(bio, NULL) == 4);
    CHECK(bio_holds(bio, "NULL"));
    // A BIO that takes no write.
    CHECK(i2a_ASN1_OBJECT(fixed, type_at(&names, 0)) == -1);
    ERR_clear_error();
    BIO_free(bio);
    BIO_free(fixed);
    own_subject_free(&wide);
    own_subject_free(&names);
}

static void run_object_text_tests(void) {
    test_named_objects();
    test_objects_as_arcs();
    test_object_text_refusals();
}

#endif
