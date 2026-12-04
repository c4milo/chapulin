// A name and a string as text (openssl/x509.h, X509_NAME_print_ex;
// openssl/asn1.h, ASN1_STRING_print_ex): the calls PostgreSQL's server
// makes for a client's distinguished name. Each wanted text is what
// `openssl x509 -subject -nameopt RFC2253` prints for the fixture, which
// test/openssl-api.sh holds the layer to again with the pinned OpenSSL.
// Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_TEXT_TESTS_H
#define OPENSSL_API_TEXT_TESTS_H

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/x509.h>

#include "openssl_api_test.h"

// The subject of text_chain.pem: each character RFC 2253 escapes, a tab,
// characters of two and of three bytes of UTF-8, and two attributes in
// one set.
#define TEXT_SUBJECT                                                                               \
    "emailAddress=a@b.c,CN=\\C3\\B1and\\C3\\BA \\E6\\97\\A5\\E6\\9C\\AC+UID=u1,OU=tab\\09here,"    \
    "OU=say \\\"q\\\" \\<x\\>\\; y\\\\z = w,OU=\\ lead and trail\\ ,OU=\\#hash,O=A\\, B\\+C,C=CO"
// The flags PostgreSQL's server prints one value with: RFC 2253's, with
// each byte above 0x7f as it is.
#define TEXT_FLAGS_RAW_MSB                                                                         \
    ((ASN1_STRFLGS_RFC2253 & ~ASN1_STRFLGS_ESC_MSB) | ASN1_STRFLGS_UTF8_CONVERT)

// A server's SSL under the certificate of chain and key, whose own
// certificate the caller reads. The caller frees both.
static SSL *text_server(const char *chain, const char *key, SSL_CTX **ctx) {
    *ctx = new_server_ctx(chain, key);
    SSL *ssl = SSL_new(*ctx);
    REQUIRE(ssl != NULL);
    return ssl;
}

// Whether a memory BIO holds the text wanted and no other byte. An empty
// BIO's buffer may have no data pointer, as OpenSSL's has, and memcmp
// takes no null pointer even for no bytes.
static int bio_holds(BIO *bio, const char *wanted) {
    BUF_MEM *held = NULL;
    return BIO_get_mem_ptr(bio, &held) == 1 && held->length == strlen(wanted) &&
           (held->length == 0 || memcmp(held->data, wanted, held->length) == 0);
}

// The subject of the first certificate of chain reads as wanted: through
// a BIO, through no BIO, which counts alone, and behind an indent.
static void check_subject(const char *chain, const char *key, const char *wanted) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = text_server(chain, key, &ctx);
    const X509_NAME *subject = X509_get_subject_name(SSL_get_certificate(ssl));
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(subject != NULL && bio != NULL);
    int len = (int)strlen(wanted);
    CHECK(X509_NAME_print_ex(NULL, subject, 0, XN_FLAG_RFC2253) == len);
    CHECK(X509_NAME_print_ex(bio, subject, 0, XN_FLAG_RFC2253) == len);
    CHECK(bio_holds(bio, wanted));
    CHECK(BIO_reset(bio) == 1);
    CHECK(X509_NAME_print_ex(bio, subject, 2, XN_FLAG_RFC2253) == len + 2);
    CHECK(BIO_reset(bio) == 1);
    CHECK(X509_NAME_print_ex(bio, subject, -1, XN_FLAG_RFC2253) == len);
    CHECK(bio_holds(bio, wanted));
    BIO_free(bio);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static void test_names_as_text(void) {
    check_subject("text_chain.pem", "text_key.pem", TEXT_SUBJECT);
    // A BMPString and a T61String read as the same characters.
    check_subject("text_bmp_chain.pem", "text_key.pem",
                  "CN=\\C3\\B1and\\C3\\BA \\E6\\97\\A5,O=A\\, B");
    check_subject("text_t61_chain.pem", "text_key.pem", "CN=\\C3\\B1and\\C3\\BA,O=A\\, B");
    check_subject("names_chain.pem", "names_key.pem",
                  "CN=layer.example.test,CN=second of one set+OU=first,O=Example Org,C=CO");
    check_subject("chain.pem", "key.pem", "CN=layer.example.test");
}

// The value of the first entry of a name with the type nid, as text
// under flags.
static void check_value(const X509_NAME *name, int nid, unsigned long flags, const char *wanted) {
    int at = X509_NAME_get_index_by_NID(name, nid, -1);
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at));
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(value != NULL && bio != NULL);
    CHECK(ASN1_STRING_print_ex(NULL, value, flags) == (int)strlen(wanted));
    CHECK(ASN1_STRING_print_ex(bio, value, flags) == (int)strlen(wanted));
    CHECK(bio_holds(bio, wanted));
    BIO_free(bio);
}

// One value at a time, as PostgreSQL's server prints a name: a byte
// above 0x7f is written as it is without ASN1_STRFLGS_ESC_MSB.
static void test_strings_as_text(void) {
    SSL_CTX *ctx = NULL;
    SSL_CTX *bmp_ctx = NULL;
    SSL *ssl = text_server("text_chain.pem", "text_key.pem", &ctx);
    SSL *bmp_ssl = text_server("text_bmp_chain.pem", "text_key.pem", &bmp_ctx);
    const X509_NAME *subject = X509_get_subject_name(SSL_get_certificate(ssl));
    const X509_NAME *bmp = X509_get_subject_name(SSL_get_certificate(bmp_ssl));
    REQUIRE(subject != NULL && bmp != NULL);
    check_value(subject, NID_commonName, TEXT_FLAGS_RAW_MSB,
                "\xc3\xb1"
                "and\xc3\xba \xe6\x97\xa5\xe6\x9c\xac");
    check_value(subject, NID_commonName, ASN1_STRFLGS_RFC2253,
                "\\C3\\B1and\\C3\\BA \\E6\\97\\A5\\E6\\9C\\AC");
    check_value(subject, NID_organizationName, TEXT_FLAGS_RAW_MSB, "A\\, B\\+C");
    check_value(subject, NID_organizationalUnitName, TEXT_FLAGS_RAW_MSB, "\\#hash");
    check_value(subject, NID_countryName, TEXT_FLAGS_RAW_MSB, "CO");
    check_value(bmp, NID_commonName, TEXT_FLAGS_RAW_MSB,
                "\xc3\xb1"
                "and\xc3\xba \xe6\x97\xa5");
    SSL_free(ssl);
    SSL_free(bmp_ssl);
    SSL_CTX_free(ctx);
    SSL_CTX_free(bmp_ctx);
}

// A name that does not print returns -1 with an error queued, and leaves
// the BIO as it was.
static void check_name_refused(const X509_NAME *name, unsigned long flags) {
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    CHECK(BIO_puts(bio, "kept") == 4);
    CHECK(X509_NAME_print_ex(bio, name, 0, flags) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(bio_holds(bio, "kept"));
    BIO_free(bio);
}

// A UTF8String that holds bytes that are no UTF-8: OpenSSL's d2i_X509
// refuses the certificate, and so does the layer, before any name prints.
static void check_bad_text_refused(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("text_bad_chain.pem")) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    SSL_CTX_free(ctx);
}

// What the layer refuses: other flags than RFC 2253's, an attribute type
// it has no name for, a certificate whose name holds bytes that are no
// UTF-8, a value that is no string, and a BIO that takes no write.
static void test_text_refusals(void) {
    SSL_CTX *ctx = NULL;
    SSL_CTX *unknown_ctx = NULL;
    SSL *ssl = text_server("text_chain.pem", "text_key.pem", &ctx);
    SSL *unknown_ssl = text_server("text_unknown_chain.pem", "text_key.pem", &unknown_ctx);
    X509 *own = SSL_get_certificate(ssl);
    const X509_NAME *subject = X509_get_subject_name(own);
    REQUIRE(subject != NULL);
    check_name_refused(subject, XN_FLAG_RFC2253 & ~(unsigned long)ASN1_STRFLGS_ESC_MSB);
    check_name_refused(subject, 0);
    check_name_refused(NULL, XN_FLAG_RFC2253);
    check_name_refused(X509_get_subject_name(SSL_get_certificate(unknown_ssl)), XN_FLAG_RFC2253);
    check_bad_text_refused();

    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, 0));
    CHECK(ASN1_STRING_print_ex(bio, value, 0) == -1);
    CHECK(ASN1_STRING_print_ex(bio, NULL, ASN1_STRFLGS_RFC2253) == -1);
    // A serial number is an INTEGER, and no string.
    CHECK(ASN1_STRING_print_ex(bio, X509_get_serialNumber(own), ASN1_STRFLGS_RFC2253) == -1);
    CHECK(BIO_ctrl_pending(bio) == 0);
    ERR_clear_error();
    BIO_free(bio);

    BIO *fixed = BIO_new_mem_buf("abc", 3);
    REQUIRE(fixed != NULL);
    CHECK(X509_NAME_print_ex(fixed, subject, 0, XN_FLAG_RFC2253) == -1);
    CHECK(ASN1_STRING_print_ex(fixed, value, ASN1_STRFLGS_RFC2253) == -1);
    ERR_clear_error();
    BIO_free(fixed);
    SSL_free(ssl);
    SSL_free(unknown_ssl);
    SSL_CTX_free(ctx);
    SSL_CTX_free(unknown_ctx);
}

// A client's name as a server reads it after a handshake, the way
// PostgreSQL's server reads the name of the client it verified.
static void test_peer_name_as_text(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("names_root.pem");
    pair.server_ctx = new_server_ctx("names_chain.pem", "names_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    BIO *bio = BIO_new(BIO_s_mem());
    const X509 *peer = SSL_get0_peer_certificate(pair.client);
    REQUIRE(bio != NULL && peer != NULL);
    CHECK(X509_NAME_print_ex(bio, X509_get_subject_name(peer), 0, XN_FLAG_RFC2253) > 0);
    CHECK(bio_holds(bio, "CN=layer.example.test,CN=second of one set+OU=first,O=Example Org,C=CO"));
    BIO_free(bio);
    free_pair(&pair);
}

static void run_text_tests(void) {
    test_names_as_text();
    test_strings_as_text();
    test_text_refusals();
    test_peer_name_as_text();
}

#endif
