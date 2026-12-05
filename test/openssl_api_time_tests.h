// A certificate's dates (openssl/x509.h and openssl/asn1.h), as curl
// prints each certificate's dates (docs/openssl.md, "A certificate's
// dates"). OpenSSL 3.6.5 and 4.0.3 print each Time here as the checks
// require. The one case marked as the layer's own refusal is a Time that
// OpenSSL prints. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_TIME_TESTS_H
#define OPENSSL_API_TIME_TESTS_H

#include <openssl/asn1.h>
#include <openssl/x509.h>

#include "openssl_api_pem_tests.h"
#include "openssl_api_text_tests.h"

// The characters of a UTCTime and of a GeneralizedTime.
#define TIME_UTC_LEN 13
#define TIME_GENERALIZED_LEN 15

// What ASN1_TIME_print writes for a Time that it does not read.
#define TIME_BAD_TEXT "Bad time value"

// Whether ASN1_TIME_print writes wanted for tm and returns 1, or, where
// wanted is NULL, writes TIME_BAD_TEXT, returns 0 and queues no error.
static int time_prints(const ASN1_TIME *tm, const char *wanted) {
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    int result = ASN1_TIME_print(bio, tm);
    int printed = wanted != NULL
                      ? result == 1 && bio_holds(bio, wanted)
                      : result == 0 && bio_holds(bio, TIME_BAD_TEXT) && ERR_peek_error() == 0;
    BIO_free(bio);
    return printed;
}

// The first certificate of name holds a notBefore that is a UTCTime and
// a notAfter that is a GeneralizedTime, with the texts given, and each
// prints as wanted.
static void check_dates(const char *name, const char *before_text, const char *before,
                        const char *after_text, const char *after) {
    X509 *x = pem_fixture_certificate(name);
    const ASN1_TIME *not_before = X509_get0_notBefore(x);
    const ASN1_TIME *not_after = X509_get0_notAfter(x);
    REQUIRE(not_before != NULL && not_after != NULL);
    CHECK(ASN1_STRING_type(not_before) == V_ASN1_UTCTIME);
    CHECK(ASN1_STRING_length(not_before) == TIME_UTC_LEN);
    CHECK(memcmp(ASN1_STRING_get0_data(not_before), before_text, TIME_UTC_LEN) == 0);
    CHECK(ASN1_STRING_type(not_after) == V_ASN1_GENERALIZEDTIME);
    CHECK(ASN1_STRING_length(not_after) == TIME_GENERALIZED_LEN);
    CHECK(memcmp(ASN1_STRING_get0_data(not_after), after_text, TIME_GENERALIZED_LEN) == 0);
    CHECK(time_prints(not_before, before));
    CHECK(time_prints(not_after, after));
    X509_free(x);
}

static void test_time_dates(void) {
    check_dates("chain.pem", "261201033027Z", "Dec  1 03:30:27 2026 GMT", "21261107033027Z",
                "Nov  7 03:30:27 2126 GMT");
    check_dates("issued_ed25519_root.pem", "261204143149Z", "Dec  4 14:31:49 2026 GMT",
                "21261110143149Z", "Nov 10 14:31:49 2126 GMT");
    check_dates("client_mldsa_chain.pem", "261203014916Z", "Dec  3 01:49:16 2026 GMT",
                "21261109014916Z", "Nov  9 01:49:16 2126 GMT");
    // OpenSSL's calls stop the program on a NULL argument.
    CHECK(X509_get0_notBefore(NULL) == NULL);
    CHECK(X509_get0_notAfter(NULL) == NULL);
    CHECK(time_prints(NULL, NULL));
}

#if CH_OPENSSL_API == 3
// The text room of a Time that a test writes.
#define TIME_TEXT_ROOM 32

// Whether a Time of type over text prints as time_prints says. OpenSSL 3
// shows the struct, so a program can write a Time.
static int time_of(int type, const char *text, const char *wanted) {
    unsigned char bytes[TIME_TEXT_ROOM];
    size_t len = strlen(text);
    REQUIRE(len < sizeof bytes);
    memcpy(bytes, text, len);
    ASN1_TIME tm = {(int)len, type, bytes, 0};
    return time_prints(&tm, wanted);
}

// RFC 5280 section 4.1.2.5's years of a UTCTime, a leap day, and the
// Times that OpenSSL does not read either.
static void test_time_fields(void) {
    CHECK(time_of(V_ASN1_UTCTIME, "491231235959Z", "Dec 31 23:59:59 2049 GMT"));
    CHECK(time_of(V_ASN1_UTCTIME, "500101000000Z", "Jan  1 00:00:00 1950 GMT"));
    CHECK(time_of(V_ASN1_UTCTIME, "000229000000Z", "Feb 29 00:00:00 2000 GMT"));
    CHECK(time_of(V_ASN1_GENERALIZEDTIME, "21000228235959Z", "Feb 28 23:59:59 2100 GMT"));
    CHECK(time_of(V_ASN1_GENERALIZEDTIME, "21000229000000Z", NULL));
    CHECK(time_of(V_ASN1_UTCTIME, "261301033027Z", NULL));
    CHECK(time_of(V_ASN1_UTCTIME, "261201033060Z", NULL));
    CHECK(time_of(V_ASN1_UTCTIME, "2612010330270", NULL));
    // The type names the length.
    CHECK(time_of(V_ASN1_UTCTIME, "20261201033027Z", NULL));
    CHECK(time_of(V_ASN1_GENERALIZEDTIME, "261201033027Z", NULL));
    CHECK(time_of(V_ASN1_GENERALIZEDTIME, "20261201033027Z0", NULL));
    CHECK(time_of(V_ASN1_OCTET_STRING, "261201033027Z", NULL));
    // The layer's own refusal: OpenSSL prints a fraction of a second,
    // which RFC 5280 section 4.1.2.5.2 forbids.
    CHECK(time_of(V_ASN1_GENERALIZEDTIME, "20261201033027.5Z", NULL));
    ASN1_TIME no_text = {TIME_UTC_LEN, V_ASN1_UTCTIME, NULL, 0};
    CHECK(time_prints(&no_text, NULL));
}
#endif

static void run_time_tests(void) {
    test_time_dates();
#if CH_OPENSSL_API == 3
    test_time_fields();
#endif
}

#endif
