// A certificate's extensions (openssl/x509.h, X509_get_ext_count,
// X509_get_ext and the X509_EXTENSION getters; openssl/x509v3.h,
// X509V3_EXT_print; openssl/objects.h, OBJ_txt2nid): the calls
// PostgreSQL's sslinfo makes, and X509_get_ext_by_NID and X509V3_EXT_d2i,
// which Seastar makes. The certificates are the ext_ fixtures, each
// a server's own, and each expected text is what OpenSSL 3.6.5's
// X509V3_EXT_print wrote for the same extension. It calls text_server and
// bio_holds of test/openssl_api_text_tests.h. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_EXTENSION_TESTS_H
#define OPENSSL_API_EXTENSION_TESTS_H

#include <limits.h>

#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include "openssl_api_test.h"
#include "openssl_api_text_tests.h"

// One server's own certificate, which the SSL holds.
typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    X509 *x;
} ext_holder;

static ext_holder ext_open_with(const char *chain, const char *key) {
    ext_holder h = {NULL, NULL, NULL};
    h.ssl = text_server(chain, key, &h.ctx);
    h.x = SSL_get_certificate(h.ssl);
    REQUIRE(h.x != NULL);
    return h;
}

static ext_holder ext_open(const char *chain) {
    return ext_open_with(chain, "ext_key.pem");
}

static void ext_close(ext_holder *h) {
    SSL_free(h->ssl);
    SSL_CTX_free(h->ctx);
}

// Whether X509V3_EXT_print answers wanted_answer for extension loc and
// leaves the text wanted in the BIO.
static int ext_prints(const ext_holder *h, int loc, unsigned long flag, int indent,
                      int wanted_answer, const char *wanted) {
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    int answer = X509V3_EXT_print(bio, X509_get_ext(h->x, loc), flag, indent);
    int held = bio_holds(bio, wanted);
    BIO_free(bio);
    return answer == wanted_answer && held;
}

// The list, each extension's identifier and its critical flag.
static void test_extension_list(void) {
    static const int nids[] = {NID_subject_alt_name, NID_basic_constraints, NID_key_usage,
                               NID_ext_key_usage, NID_undef};
    static const int critical[] = {0, 1, 1, 0, 0};
    ext_holder h = ext_open("ext_chain.pem");
    CHECK(X509_get_ext_count(h.x) == 5);
    for (int i = 0; i < 5; i++) {
        CH_OPENSSL_API_CONST X509_EXTENSION *ext = X509_get_ext(h.x, i);
        CHECK(OBJ_obj2nid(X509_EXTENSION_get_object(ext)) == nids[i]);
        CHECK(X509_EXTENSION_get_critical(ext) == critical[i]);
    }
    CHECK(X509_get_ext(h.x, -1) == NULL && X509_get_ext(h.x, 5) == NULL);
    CHECK(X509_get_ext_count(NULL) == 0 && X509_get_ext(NULL, 0) == NULL);
    CHECK(X509_EXTENSION_get_object(NULL) == NULL && X509_EXTENSION_get_critical(NULL) == 0);
    ext_close(&h);
    // A certificate with no extension.
    h = ext_open("ext_none_chain.pem");
    CHECK(X509_get_ext_count(h.x) == 0 && X509_get_ext(h.x, 0) == NULL);
    ext_close(&h);
    // A list of extensions that chapulin's reader refuses: the layer holds
    // no such certificate.
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    ERR_clear_error();
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("ext_bad_chain.pem")) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    SSL_CTX_free(ctx);
}

// The texts OpenSSL writes, under the flags and the indents that change
// nothing of them.
static void test_extension_texts(void) {
    ext_holder h = ext_open("ext_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 0, 1,
                     "DNS:a.example.test, IP Address:127.0.0.1, "
                     "IP Address:2001:DB8:0:0:0:0:0:1, email:x@example.test, "
                     "URI:https://example.test/p"));
    CHECK(ext_prints(&h, 1, X509V3_EXT_DEFAULT, 0, 1, "CA:FALSE"));
    CHECK(ext_prints(&h, 1, X509V3_EXT_ERROR_UNKNOWN, 4, 1, "    CA:FALSE"));
    CHECK(ext_prints(&h, 1, X509V3_EXT_DEFAULT, -3, 1, "   CA:FALSE"));
    CHECK(ext_prints(&h, 2, X509V3_EXT_DEFAULT, 0, 1, "Digital Signature, Key Encipherment"));
    CHECK(ext_prints(&h, 3, X509V3_EXT_DEFAULT, 0, 1,
                     "TLS Web Server Authentication, TLS Web Client Authentication"));
    ext_close(&h);

    h = ext_open("ext_ca_chain.pem");
    CHECK(ext_prints(&h, 1, X509V3_EXT_DEFAULT, 0, 1, "CA:TRUE, pathlen:3"));
    CHECK(ext_prints(&h, 2, X509V3_EXT_DEFAULT, 0, 1,
                     "Digital Signature, Non Repudiation, Key Encipherment, Data Encipherment, "
                     "Key Agreement, Certificate Sign, CRL Sign, Encipher Only, Decipher Only"));
    CHECK(ext_prints(&h, 3, X509V3_EXT_DEFAULT, 0, 1,
                     "Code Signing, E-mail Protection, Time Stamping, OCSP Signing, Microsoft "
                     "Individual Code Signing, Microsoft Server Gated Crypto, Netscape Server "
                     "Gated Crypto, Any Extended Key Usage"));
    ext_close(&h);

    h = ext_open("ext_edge_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 0, 1, "IP Address:<invalid length=5>, DNS:"));
    CHECK(ext_prints(&h, 1, X509V3_EXT_DEFAULT, 0, 1, "CA:TRUE, pathlen:9223372036854775807"));
    ext_close(&h);

    h = ext_open("ext_empty_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 2, 1, "  <EMPTY>\n"));
    ext_close(&h);
}

// The key identifiers, in hexadecimal. An authorityKeyIdentifier of more
// fields than its keyIdentifier writes each on a line of its own, behind
// the indent, and names the keyIdentifier. Its serial number loses its
// sign, as OpenSSL writes it.
static void test_extension_key_identifiers(void) {
    ext_holder h = ext_open("ext_keyid_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 0, 1, "00:AB:10"));
    CHECK(ext_prints(&h, 1, X509V3_EXT_DEFAULT, 4, 1, "    0A:0B:0C"));
    ext_close(&h);
    h = ext_open("ext_ca_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 0, 1,
                     "62:95:CF:B4:8F:B0:7D:F4:C0:A7:E5:72:DD:2E:6E:F9:6E:00:35:B6"));
    ext_close(&h);
    h = ext_open("ext_keyid_issuer_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 0, 1, "keyid:07\nDNS:abc\nIP Address:1.2.3.4"));
    CHECK(ext_prints(&h, 0, X509V3_EXT_ERROR_UNKNOWN, 4, 1,
                     "    keyid:07\n    DNS:abc\n    IP Address:1.2.3.4"));
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, -2, 1,
                     "  keyid:07\n  DNS:abc\n  IP Address:1.2.3.4"));
    ext_close(&h);
    h = ext_open("ext_keyid_negative_chain.pem");
    CHECK(ext_prints(
        &h, 0, X509V3_EXT_DEFAULT, 0, 1,
        "keyid:01\nserial:80:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00"));
    ext_close(&h);
    h = ext_open("ext_keyid_serial_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 0, 1, "serial:80:00:01"));
    ext_close(&h);
    h = ext_open("ext_keyid_empty_chain.pem");
    CHECK(ext_prints(&h, 0, X509V3_EXT_DEFAULT, 2, 1, "  "));
    CHECK(ext_prints(&h, 1, X509V3_EXT_DEFAULT, 0, 1, ""));
    ext_close(&h);
}

// Whether the call answers 0, writes nothing, and queues reason, or no
// error where reason is 0.
static int ext_refused(const ext_holder *h, int loc, unsigned long flag, int reason) {
    ERR_clear_error();
    int refused = ext_prints(h, loc, flag, 0, 0, "");
    int queued = reason != 0 ? ERR_GET_REASON(ERR_peek_error()) == reason : ERR_peek_error() == 0;
    ERR_clear_error();
    return refused && queued;
}

// The values OpenSSL writes nothing of either, the texts the layer does
// not write, and an extension that OpenSSL knows no printer for.
static void test_extension_refusals(void) {
    ext_holder h = ext_open("ext_edge_chain.pem");
    CHECK(ext_refused(&h, 2, X509V3_EXT_ERROR_UNKNOWN, 0)); // a keyUsage with no bit
    CHECK(ext_refused(&h, 3, X509V3_EXT_ERROR_UNKNOWN, 0)); // an empty extendedKeyUsage
    ext_close(&h);
    h = ext_open("ext_nul_chain.pem");
    CHECK(ext_refused(&h, 0, X509V3_EXT_DEFAULT, 0));
    ext_close(&h);

    h = ext_open("ext_unprinted_chain.pem");
    for (int i = 0; i < 4; i++) {
        CHECK(ext_refused(&h, i, X509V3_EXT_ERROR_UNKNOWN, ERR_R_UNSUPPORTED));
    }
    ext_close(&h);
    h = ext_open("ext_keyid_dirname_chain.pem"); // a directoryName
    CHECK(ext_refused(&h, 0, X509V3_EXT_DEFAULT, ERR_R_UNSUPPORTED));
    ext_close(&h);
    h = ext_open("ext_keyid_long_chain.pem"); // a serial number of 22 bytes
    CHECK(ext_refused(&h, 0, X509V3_EXT_DEFAULT, ERR_R_UNSUPPORTED));
    ext_close(&h);
    h = ext_open("ext_keyid_none_chain.pem");
    CHECK(ext_refused(&h, 0, X509V3_EXT_DEFAULT, ERR_R_UNSUPPORTED)); // an INTEGER
    CHECK(ext_refused(&h, 1, X509V3_EXT_ERROR_UNKNOWN, 0));           // no field
    ext_close(&h);
    h = ext_open("ext_keyid_bad_chain.pem"); // an INTEGER
    CHECK(ext_refused(&h, 0, X509V3_EXT_DEFAULT, ERR_R_UNSUPPORTED));
    ext_close(&h);

    h = ext_open("ext_chain.pem"); // 1.2.3.4.5
    CHECK(ext_refused(&h, 4, X509V3_EXT_DEFAULT, 0));
    CHECK(ext_prints(&h, 4, X509V3_EXT_ERROR_UNKNOWN, 0, 1, "<Not Supported>"));
    CHECK(ext_prints(&h, 4, X509V3_EXT_ERROR_UNKNOWN, 2, 1, "  <Not Supported>"));
    CHECK(ext_refused(&h, 4, X509V3_EXT_PARSE_UNKNOWN, ERR_R_UNSUPPORTED));
    CHECK(ext_refused(&h, 4, X509V3_EXT_DUMP_UNKNOWN, ERR_R_UNSUPPORTED));
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    CHECK(X509V3_EXT_print(NULL, X509_get_ext(h.x, 1), 0, 0) == 0);
    CHECK(X509V3_EXT_print(bio, NULL, 0, 0) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
    BIO_free(bio);
    ext_close(&h);
}

// OBJ_txt2nid answers as OpenSSL 3.6.5 does: names with their case, and
// an identifier's numbers with leading zeros, separated by dots or spaces,
// with one separator at the end.
static void test_text_to_number(void) {
    CHECK(OBJ_txt2nid("subjectAltName") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("X509v3 Subject Alternative Name") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("basicConstraints") == NID_basic_constraints);
    CHECK(OBJ_txt2nid("X509v3 Key Usage") == NID_key_usage);
    CHECK(OBJ_txt2nid("keyusage") == NID_undef);
    CHECK(OBJ_txt2nid("CN") == NID_commonName && OBJ_txt2nid("commonName") == NID_commonName);
    CHECK(OBJ_txt2nid("emailAddress") == NID_pkcs9_emailAddress);
    CHECK(OBJ_txt2nid("serverAuth") == NID_server_auth);
    CHECK(OBJ_txt2nid("TLS Web Server Authentication") == NID_server_auth);
    CHECK(OBJ_txt2nid("1.3.6.1.5.5.7.3.1") == NID_server_auth);
    CHECK(OBJ_txt2nid("2.5.29.17") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("2.5.29.17.") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("2.5.29.017") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("2 5 29 17") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("2.5.29.17 ") == NID_subject_alt_name);
    CHECK(OBJ_txt2nid("2.5.4.3") == NID_commonName);
    // Each of these is refused by OpenSSL 3.6.5 too. 1.45.29.17 and
    // 0.85.29.17 would encode as 2.5.29.17 without the rule of the first
    // two arcs.
    static const char *const none[] = {
        "1.2.3.4",     "nonsense",    "",
        "UNDEF",       "undefined",   "2.999",
        "0.0",         "2.5.29.17..", "2..5",
        "3.1",         "1.40.1",      ".2.5",
        "2.5.29.17  ", "2.5.29.17. ", " 2.5.29.17",
        "+2.5.29.17",  "2.5.29.17.0", "2",
        "1.45.29.17",  "0.85.29.17",  "2.5.29.99999999999999999999999"};
    for (size_t i = 0; i < sizeof none / sizeof none[0]; i++) {
        CHECK(OBJ_txt2nid(none[i]) == NID_undef);
    }
    CHECK(OBJ_txt2nid(NULL) == NID_undef);
}

// Seastar finds a peer's subjectAltName by its number and decodes it.
// Each search starts after lastpos, and a negative one at the first.
static void test_extension_by_number(void) {
    ext_holder h = ext_open("ext_chain.pem");
    int at = X509_get_ext_by_NID(h.x, NID_subject_alt_name, -1);
    REQUIRE(at == 0);
    GENERAL_NAMES *names = X509V3_EXT_d2i(X509_get_ext(h.x, at));
    REQUIRE(names != NULL);
    CHECK(sk_GENERAL_NAME_num(names) == 5);
    GENERAL_NAMES_free(names);
    CHECK(X509_get_ext_by_NID(h.x, NID_subject_alt_name, 0) == -1);
    CHECK(X509_get_ext_by_NID(h.x, NID_key_usage, -7) == 2);
    CHECK(X509_get_ext_by_NID(h.x, NID_key_usage, 1) == 2);
    CHECK(X509_get_ext_by_NID(h.x, NID_key_usage, 2) == -1);
    CHECK(X509_get_ext_by_NID(h.x, NID_ext_key_usage, 2) == 3);
    CHECK(X509_get_ext_by_NID(h.x, NID_ext_key_usage, 5) == -1);
    CHECK(X509_get_ext_by_NID(h.x, NID_ext_key_usage, INT_MAX) == -1);
    CHECK(X509_get_ext_by_NID(h.x, NID_issuer_alt_name, -1) == -1);
    // The extension of 1.2.3.4.5 has NID_undef, which names none.
    CHECK(X509_get_ext_by_NID(h.x, NID_undef, -1) == -1);
    CHECK(X509_get_ext_by_NID(NULL, NID_key_usage, -1) == -1);
    CHECK(ERR_peek_error() == 0);
    // A number with no object, which OpenSSL also tells apart.
    CHECK(X509_get_ext_by_NID(h.x, 99999, -1) == -2);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    // OpenSSL decodes no extension of an unknown type, and queues nothing.
    CHECK(X509V3_EXT_d2i(X509_get_ext(h.x, 4)) == NULL && ERR_peek_error() == 0);
    CHECK(X509V3_EXT_d2i(NULL) == NULL && ERR_peek_error() == 0);
    // The layer decodes the subjectAltName alone.
    CHECK(X509V3_EXT_d2i(X509_get_ext(h.x, 2)) == NULL);
    CHECK(ERR_GET_REASON(ERR_get_error()) == ERR_R_UNSUPPORTED);
    ext_close(&h);
    // A certificate with no extension.
    h = ext_open("ext_none_chain.pem");
    CHECK(X509_get_ext_by_NID(h.x, NID_subject_alt_name, -1) == -1);
    ext_close(&h);
}

static void run_extension_tests(void) {
    test_extension_list();
    test_extension_texts();
    test_extension_key_identifiers();
    test_extension_refusals();
    test_text_to_number();
    test_extension_by_number();
}

#endif
