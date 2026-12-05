// A name on one line and a string in UTF-8 (openssl/x509.h,
// X509_NAME_print_ex under XN_FLAG_ONELINE; openssl/asn1.h,
// ASN1_STRING_to_UTF8): the calls curl makes for a certificate's subject
// and issuer, and for a common name that is no UTF8String. Each wanted
// text is what `openssl x509 -subject -nameopt oneline` prints for the
// fixture, which test/openssl-api.sh holds the layer to again with the
// pinned OpenSSL. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_TEXT_FORMS_TESTS_H
#define OPENSSL_API_TEXT_FORMS_TESTS_H

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>

#include "openssl_api_test.h"
#include "openssl_api_text_tests.h"

// The flags curl prints a subject and an issuer with: one line with
// "; " between two RelativeDistinguishedNames, no space around '=', and
// each byte above 0x7f as it is.
#define FORM_CURL                                                                                  \
    (XN_FLAG_SEP_SPLUS_SPC | (XN_FLAG_ONELINE & ~ASN1_STRFLGS_ESC_MSB & ~XN_FLAG_SPC_EQ))
// XN_FLAG_ONELINE with no separator of its own, for a test to add one.
#define FORM_NO_SEPARATOR (XN_FLAG_ONELINE & ~(unsigned long)XN_FLAG_SEP_MASK)
// Flags of OpenSSL's that the layer does not define, by their values in
// openssl/x509.h: XN_FLAG_SEP_MULTILINE, XN_FLAG_FN_LN and
// XN_FLAG_FN_ALIGN.
#define FORM_SEP_MULTILINE (4UL << 16)
#define FORM_FN_LN (1UL << 21)
#define FORM_FN_ALIGN (1UL << 25)
// The room for a wanted text behind two spaces.
#define FORM_TEXT_ROOM 512

// The subject of text_chain.pem on one line, and as curl prints it.
#define FORM_SUBJECT                                                                               \
    "C = CO, O = \"A, B+C\", OU = \"#hash\", OU = \" lead and trail \", "                          \
    "OU = \"say \\\"q\\\" <x>; y\\\\z = w\", OU = tab\\09here, "                                   \
    "UID = u1 + CN = \\C3\\B1and\\C3\\BA \\E6\\97\\A5\\E6\\9C\\AC, emailAddress = a@b.c"
#define FORM_SUBJECT_CURL                                                                          \
    "C=CO; O=\"A, B+C\"; OU=\"#hash\"; OU=\" lead and trail \"; "                                  \
    "OU=\"say \\\"q\\\" <x>; y\\\\z = w\"; OU=tab\\09here; "                                       \
    "UID=u1 + CN=\xc3\xb1"                                                                         \
    "and\xc3\xba \xe6\x97\xa5\xe6\x9c\xac; emailAddress=a@b.c"
// 1.2 and 19 arcs of 999: the 79 characters OpenSSL writes of a type at
// most.
#define FORM_ARCS_79                                                                               \
    "1.2.999.999.999.999.999.999.999.999.999.999.999.999.999.999.999.999.999.999.999"

// The subject of the first certificate of chain reads as wanted under
// flags: through a BIO, through no BIO, which counts alone, and behind
// an indent, which OpenSSL writes once, before the name.
static void check_subject_form(const char *chain, const char *key, unsigned long flags,
                               const char *wanted) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = text_server(chain, key, &ctx);
    const X509_NAME *subject = X509_get_subject_name(SSL_get_certificate(ssl));
    BIO *bio = BIO_new(BIO_s_mem());
    char indented[FORM_TEXT_ROOM];
    int len = (int)strlen(wanted);
    REQUIRE(subject != NULL && bio != NULL && (size_t)len + 3 <= sizeof indented);
    (void)snprintf(indented, sizeof indented, "  %s", wanted);
    CHECK(X509_NAME_print_ex(NULL, subject, 0, flags) == len);
    CHECK(X509_NAME_print_ex(bio, subject, 0, flags) == len);
    CHECK(bio_holds(bio, wanted));
    CHECK(BIO_reset(bio) == 1);
    CHECK(X509_NAME_print_ex(bio, subject, 2, flags) == len + 2);
    CHECK(bio_holds(bio, indented));
    BIO_free(bio);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static void test_names_on_one_line(void) {
    check_subject_form("text_chain.pem", "text_key.pem", XN_FLAG_ONELINE, FORM_SUBJECT);
    check_subject_form("text_chain.pem", "text_key.pem", FORM_CURL, FORM_SUBJECT_CURL);
    check_subject_form("text_bmp_chain.pem", "text_key.pem", XN_FLAG_ONELINE,
                       "O = \"A, B\", CN = \\C3\\B1and\\C3\\BA \\E6\\97\\A5");
    check_subject_form("text_bmp_chain.pem", "text_key.pem", FORM_CURL,
                       "O=\"A, B\"; CN=\xc3\xb1"
                       "and\xc3\xba \xe6\x97\xa5");
    check_subject_form("text_t61_chain.pem", "text_key.pem", XN_FLAG_ONELINE,
                       "O = \"A, B\", CN = \\C3\\B1and\\C3\\BA");
    check_subject_form("chain.pem", "key.pem", XN_FLAG_ONELINE, "CN = layer.example.test");
    // Each change of XN_FLAG_ONELINE that the layer takes, alone.
    check_subject_form("names_chain.pem", "names_key.pem", XN_FLAG_ONELINE,
                       "C = CO, O = Example Org, OU = first + CN = second of one set, "
                       "CN = layer.example.test");
    check_subject_form("names_chain.pem", "names_key.pem",
                       FORM_NO_SEPARATOR | XN_FLAG_SEP_SPLUS_SPC,
                       "C = CO; O = Example Org; OU = first + CN = second of one set; "
                       "CN = layer.example.test");
    check_subject_form("names_chain.pem", "names_key.pem",
                       XN_FLAG_ONELINE & ~(unsigned long)XN_FLAG_SPC_EQ,
                       "C=CO, O=Example Org, OU=first + CN=second of one set, "
                       "CN=layer.example.test");
    check_subject_form("text_bmp_chain.pem", "text_key.pem",
                       XN_FLAG_ONELINE & ~(unsigned long)ASN1_STRFLGS_ESC_MSB,
                       "O = \"A, B\", CN = \xc3\xb1"
                       "and\xc3\xba \xe6\x97\xa5");
}

// The first and the last character of a value decide its escape: a lone
// '#' takes none, since OpenSSL reads one character as the last one, and
// a lone space takes one. On one line each such character asks for
// double quotes, and '"' keeps its backslash.
static void test_edges_of_a_value(void) {
    check_subject("text_edge_chain.pem", "text_key.pem", "CN=\\#\\ ,OU=a\\\"b,OU=\\##,OU=\\ ,OU=#");
    check_subject_form("text_edge_chain.pem", "text_key.pem", XN_FLAG_ONELINE,
                       "OU = #, OU = \" \", OU = \"##\", OU = a\\\"b, CN = \"# \"");
    check_subject_form("text_edge_chain.pem", "text_key.pem", FORM_CURL,
                       "OU=#; OU=\" \"; OU=\"##\"; OU=a\\\"b; CN=\"# \"");
    SSL_CTX *ctx = NULL;
    SSL *ssl = text_server("text_edge_chain.pem", "text_key.pem", &ctx);
    const X509_NAME *subject = X509_get_subject_name(SSL_get_certificate(ssl));
    REQUIRE(subject != NULL);
    check_value(subject, NID_organizationalUnitName, ASN1_STRFLGS_RFC2253, "#");
    check_value(subject, NID_commonName, ASN1_STRFLGS_RFC2253, "\\#\\ ");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// A type the layer has no name for is written as its arcs on one line:
// an arc of 2^64 - 1, and arcs of 79 characters, the most OpenSSL writes.
static void test_types_as_arcs(void) {
    check_subject_form("text_unknown_chain.pem", "text_key.pem", XN_FLAG_ONELINE,
                       "1.2.3.4.5 = value, CN = x");
    check_subject_form("text_unknown_chain.pem", "text_key.pem", FORM_CURL,
                       "1.2.3.4.5=value; CN=x");
    check_subject_form("text_arcs_chain.pem", "text_key.pem", XN_FLAG_ONELINE,
                       "1.2.18446744073709551615 = max, " FORM_ARCS_79 " = fits, CN = x");
}

// The subject of chain's first certificate is refused under flags.
static void check_subject_form_refused(const char *chain, const char *key, unsigned long flags) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = text_server(chain, key, &ctx);
    check_name_refused(X509_get_subject_name(SSL_get_certificate(ssl)), flags);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// What the layer refuses of one line: a flag that changes the order, the
// type's form or the value's form, a separator of another form, arcs of
// 80 characters, which OpenSSL cuts, and an arc of 2^64.
static void test_one_line_refusals(void) {
    static const unsigned long refused[] = {
        XN_FLAG_ONELINE | XN_FLAG_DN_REV,
        XN_FLAG_ONELINE | XN_FLAG_DUMP_UNKNOWN_FIELDS,
        XN_FLAG_ONELINE | FORM_FN_LN,
        XN_FLAG_ONELINE | FORM_FN_ALIGN,
        XN_FLAG_ONELINE & ~(unsigned long)ASN1_STRFLGS_ESC_QUOTE,
        XN_FLAG_ONELINE & ~(unsigned long)ASN1_STRFLGS_ESC_CTRL,
        XN_FLAG_ONELINE & ~(unsigned long)ASN1_STRFLGS_UTF8_CONVERT,
        FORM_NO_SEPARATOR,
        FORM_NO_SEPARATOR | XN_FLAG_SEP_COMMA_PLUS,
        FORM_NO_SEPARATOR | FORM_SEP_MULTILINE,
        XN_FLAG_RFC2253 | ASN1_STRFLGS_ESC_QUOTE,
        XN_FLAG_RFC2253 | XN_FLAG_SPC_EQ,
    };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        check_subject_form_refused("names_chain.pem", "names_key.pem", refused[i]);
    }
    check_subject_form_refused("text_arcs_long_chain.pem", "text_key.pem", XN_FLAG_ONELINE);
    check_subject_form_refused("text_arcs_long_chain.pem", "text_key.pem", FORM_CURL);
    check_subject_form_refused("text_arcs_wide_chain.pem", "text_key.pem", XN_FLAG_ONELINE);
    // RFC 2253's form writes no type as arcs.
    check_subject_form_refused("text_arcs_chain.pem", "text_key.pem", XN_FLAG_RFC2253);
}

// Whether a string converts to the len bytes at wanted and a terminator.
static int utf8_is(const ASN1_STRING *value, const char *wanted, int len) {
    unsigned char *text = NULL;
    int got = ASN1_STRING_to_UTF8(&text, value);
    int same =
        got == len && text != NULL && memcmp(text, wanted, (size_t)len) == 0 && text[len] == '\0';
    OPENSSL_free(text);
    return same;
}

// The first value of the type nid in the subject of chain's first
// certificate has the type wanted_type and converts to wanted.
static void check_utf8(const char *chain, int nid, int wanted_type, const char *wanted) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = text_server(chain, "text_key.pem", &ctx);
    const X509_NAME *subject = X509_get_subject_name(SSL_get_certificate(ssl));
    REQUIRE(subject != NULL);
    int at = X509_NAME_get_index_by_NID(subject, nid, -1);
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, at));
    REQUIRE(value != NULL);
    CHECK(ASN1_STRING_type(value) == wanted_type);
    CHECK(utf8_is(value, wanted, (int)strlen(wanted)));
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// A common name in each type curl may meet, as it reads one that is no
// UTF8String.
static void test_strings_as_utf8(void) {
    check_utf8("text_chain.pem", NID_commonName, V_ASN1_UTF8STRING,
               "\xc3\xb1"
               "and\xc3\xba \xe6\x97\xa5\xe6\x9c\xac");
    check_utf8("text_bmp_chain.pem", NID_commonName, V_ASN1_BMPSTRING,
               "\xc3\xb1"
               "and\xc3\xba \xe6\x97\xa5");
    check_utf8("text_t61_chain.pem", NID_commonName, V_ASN1_T61STRING,
               "\xc3\xb1"
               "and\xc3\xba");
    check_utf8("text_chain.pem", NID_countryName, V_ASN1_PRINTABLESTRING, "CO");
    check_utf8("text_chain.pem", NID_pkcs9_emailAddress, V_ASN1_IA5STRING, "a@b.c");
}

// A call that converts nothing returns -1 with an error queued, and
// leaves the caller's pointer as it was.
static void check_utf8_refused(const ASN1_STRING *value, int reason) {
    unsigned char kept = 0;
    unsigned char *text = &kept;
    CHECK(ASN1_STRING_to_UTF8(&text, value) == -1);
    CHECK(text == &kept);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == reason);
    ERR_clear_error();
}

// What the call refuses: a NULL, a value that is no string, a time,
// which OpenSSL converts, and an allocation that fails.
static void test_utf8_refusals(void) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = text_server("text_chain.pem", "text_key.pem", &ctx);
    X509 *own = SSL_get_certificate(ssl);
    const X509_NAME *subject = X509_get_subject_name(own);
    REQUIRE(subject != NULL);
    const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, 0));
    check_utf8_refused(NULL, ERR_R_UNSUPPORTED);
    check_utf8_refused(X509_get_serialNumber(own), ERR_R_UNSUPPORTED);
    check_utf8_refused(X509_get0_notBefore(own), ERR_R_UNSUPPORTED);
    CHECK(ASN1_STRING_to_UTF8(NULL, value) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    allocations_before_failure = 0;
    check_utf8_refused(value, ERR_R_MALLOC_FAILURE);
    allocations_before_failure = -1;
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

#if CH_OPENSSL_API == 3
// The room for a string that a test writes.
#define UTF8_BYTES_ROOM 16

// Whether a string of type over the len bytes at bytes converts to the
// wanted_len bytes at wanted, or is refused where wanted is NULL.
// OpenSSL 3 shows the struct, so a program can write a string.
static int utf8_of(int type, const char *bytes, int len, const char *wanted, int wanted_len) {
    unsigned char held[UTF8_BYTES_ROOM] = {0};
    unsigned char kept = 0;
    unsigned char *text = &kept;
    REQUIRE(len <= (int)sizeof held);
    if (len > 0) {
        memcpy(held, bytes, (size_t)len);
    }
    ASN1_STRING value = {len, type, held, 0};
    if (wanted != NULL) {
        return utf8_is(&value, wanted, wanted_len);
    }
    int refused = ASN1_STRING_to_UTF8(&text, &value) == -1 && text == &kept;
    ERR_clear_error();
    return refused;
}

// The characters of each type, and the bytes that are none. Neither
// OpenSSL nor chapulin's reader checks a type's alphabet, and both read
// a byte above 0x7f of an IA5String or a T61String as ISO 8859-1's.
static void test_utf8_of_each_type(void) {
    CHECK(utf8_of(V_ASN1_UTF8STRING, "", 0, "", 0));
    CHECK(utf8_of(V_ASN1_UTF8STRING, "a\0b", 3, "a\0b", 3));
    CHECK(utf8_of(V_ASN1_IA5STRING, "\xe9", 1, "\xc3\xa9", 2));
    CHECK(utf8_of(V_ASN1_T61STRING, "\xff", 1, "\xc3\xbf", 2));
    CHECK(utf8_of(V_ASN1_BMPSTRING, "\x07\xff\x08\x00", 4, "\xdf\xbf\xe0\xa0\x80", 5));
    CHECK(utf8_of(V_ASN1_UNIVERSALSTRING, "\x00\x01\xf6\x00", 4, "\xf0\x9f\x98\x80", 4));
    CHECK(utf8_of(V_ASN1_UNIVERSALSTRING, "\x00\x10\xff\xff", 4, "\xf4\x8f\xbf\xbf", 4));
    CHECK(utf8_of(V_ASN1_PRINTABLESTRING, "@", 1, "@", 1));
    CHECK(utf8_of(V_ASN1_UNIVERSALSTRING, "\x00\x11\x00\x00", 4, NULL, 0));
    CHECK(utf8_of(V_ASN1_UTF8STRING, "\xc0\x80", 2, NULL, 0));
    CHECK(utf8_of(V_ASN1_UTF8STRING, "\xed\xa0\x80", 3, NULL, 0));
    CHECK(utf8_of(V_ASN1_BMPSTRING, "\x00", 1, NULL, 0));
    CHECK(utf8_of(V_ASN1_OCTET_STRING, "a", 1, NULL, 0));
    CHECK(utf8_of(V_ASN1_UTCTIME, "260101000000Z", 13, NULL, 0));
    // A type or a length that is no tag's number and no count of bytes:
    // the type below is a UTF8String's number and 256.
    CHECK(utf8_of(V_ASN1_UTF8STRING | V_ASN1_NEG, "a", 1, NULL, 0));
    CHECK(utf8_of(-1, "a", 1, NULL, 0));
    CHECK(utf8_of(V_ASN1_UTF8STRING, "a", -1, NULL, 0));
}
#endif

static void run_text_forms_tests(void) {
    test_names_on_one_line();
    test_edges_of_a_value();
    test_types_as_arcs();
    test_one_line_refusals();
    test_strings_as_utf8();
    test_utf8_refusals();
#if CH_OPENSSL_API == 3
    test_utf8_of_each_type();
#endif
}

#endif
