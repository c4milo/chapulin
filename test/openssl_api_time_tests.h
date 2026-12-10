// A certificate's dates (openssl/x509.h and openssl/asn1.h), as curl
// prints each certificate's dates (docs/openssl.md, "A certificate's
// dates"). OpenSSL 3.6.5 and 4.0.3 print each Time here as the checks
// require. The one case marked as the layer's own refusal is a Time that
// OpenSSL prints. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_TIME_TESTS_H
#define OPENSSL_API_TIME_TESTS_H

#include <time.h>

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
    // A byte of 0 follows each Time, as OpenSSL ends each string.
    CHECK(strcmp((const char *)ASN1_STRING_get0_data(not_before), before_text) == 0);
    CHECK(strcmp((const char *)ASN1_STRING_get0_data(not_after), after_text) == 0);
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

// struct tm counts years from 1900 (ISO C 7.27.1).
#define TIME_TM_YEAR_BASE 1900

// Whether two struct tm hold the same nine members of ISO C 7.27.1.
static int time_tm_same(const struct tm *a, const struct tm *b) {
    return a->tm_year == b->tm_year && a->tm_mon == b->tm_mon && a->tm_mday == b->tm_mday &&
           a->tm_hour == b->tm_hour && a->tm_min == b->tm_min && a->tm_sec == b->tm_sec &&
           a->tm_wday == b->tm_wday && a->tm_yday == b->tm_yday && a->tm_isdst == b->tm_isdst;
}

// Whether ASN1_TIME_to_tm writes the date given for tm, with the day of
// the week from Sunday and the day of the year from 0, and tm_isdst 0.
static int time_to_tm_is(const ASN1_TIME *tm, int year, int month, int day, int hour, int minute,
                         int second, int weekday, int day_of_year) {
    struct tm wanted;
    memset(&wanted, 0, sizeof wanted);
    wanted.tm_year = year - TIME_TM_YEAR_BASE;
    wanted.tm_mon = month - 1;
    wanted.tm_mday = day;
    wanted.tm_hour = hour;
    wanted.tm_min = minute;
    wanted.tm_sec = second;
    wanted.tm_wday = weekday;
    wanted.tm_yday = day_of_year;
    struct tm got;
    memset(&got, 0x5a, sizeof got);
    return ASN1_TIME_to_tm(tm, &got) == 1 && time_tm_same(&got, &wanted);
}

// A certificate's two dates as struct tm, as Seastar reads a
// notAfter, and the time now for a NULL Time, which ISO C's gmtime gives
// too.
static void test_time_to_tm(void) {
    X509 *x = pem_fixture_certificate("chain.pem");
    CHECK(time_to_tm_is(X509_get0_notBefore(x), 2026, 12, 1, 3, 30, 27, 2, 334));
    CHECK(time_to_tm_is(X509_get0_notAfter(x), 2126, 11, 7, 3, 30, 27, 4, 310));
    X509_free(x);
    time_t before = time(NULL);
    struct tm now;
    CHECK(ASN1_TIME_to_tm(NULL, &now) == 1);
    time_t after = time(NULL);
    struct tm wanted_before = *gmtime(&before);
    struct tm wanted_after = *gmtime(&after);
    CHECK(time_tm_same(&now, &wanted_before) || time_tm_same(&now, &wanted_after));
    CHECK(now.tm_isdst == 0);
}

#if CH_OPENSSL_API == 3
// Whether ASN1_TIME_to_tm returns 0 for tm, queues no error and leaves
// the caller's tm as it was.
static int time_to_tm_refuses(const ASN1_TIME *tm) {
    struct tm got;
    struct tm before;
    memset(&got, 0x5a, sizeof got);
    memset(&before, 0x5a, sizeof before);
    return ASN1_TIME_to_tm(tm, &got) == 0 && time_tm_same(&got, &before) && ERR_peek_error() == 0;
}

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

// Whether a Time of type over text gives the date given as a struct tm,
// as time_to_tm_is says, or, where year is 0, is refused.
static int time_tm_of(int type, const char *text, int year, int month, int day, int weekday,
                      int day_of_year) {
    unsigned char bytes[TIME_TEXT_ROOM];
    size_t len = strlen(text);
    REQUIRE(len < sizeof bytes);
    memcpy(bytes, text, len);
    ASN1_TIME tm = {(int)len, type, bytes, 0};
    if (year == 0) {
        return time_to_tm_refuses(&tm);
    }
    return time_to_tm_is(&tm, year, month, day, 23, 59, 58, weekday, day_of_year);
}

// The two centuries of a UTCTime, leap days, the first and the last day
// that a GeneralizedTime holds, and Times that ASN1_TIME_print refuses.
// Python's datetime gives each day of the week and of the year.
static void test_time_to_tm_fields(void) {
    CHECK(time_tm_of(V_ASN1_UTCTIME, "491231235958Z", 2049, 12, 31, 5, 364));
    CHECK(time_tm_of(V_ASN1_UTCTIME, "500101235958Z", 1950, 1, 1, 0, 0));
    CHECK(time_tm_of(V_ASN1_UTCTIME, "000229235958Z", 2000, 2, 29, 2, 59));
    CHECK(time_tm_of(V_ASN1_UTCTIME, "961231235958Z", 1996, 12, 31, 2, 365));
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "21000301235958Z", 2100, 3, 1, 1, 59));
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "16000301235958Z", 1600, 3, 1, 3, 60));
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "00011231235958Z", 1, 12, 31, 1, 364));
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "99991231235958Z", 9999, 12, 31, 5, 364));
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "21000229235958Z", 0, 0, 0, 0, 0));
    CHECK(time_tm_of(V_ASN1_UTCTIME, "261301235958Z", 0, 0, 0, 0, 0));
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "261201235958Z", 0, 0, 0, 0, 0));
    CHECK(time_tm_of(V_ASN1_OCTET_STRING, "261201235958Z", 0, 0, 0, 0, 0));
    // The layer's own refusal, as ASN1_TIME_print's.
    CHECK(time_tm_of(V_ASN1_GENERALIZEDTIME, "20261201235958.5Z", 0, 0, 0, 0, 0));
}
#endif

static void run_time_tests(void) {
    test_time_dates();
    test_time_to_tm();
#if CH_OPENSSL_API == 3
    test_time_fields();
    test_time_to_tm_fields();
#endif
}

#endif
