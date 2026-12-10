// A certificate's dates: X509_get0_notBefore, X509_get0_notAfter,
// ASN1_TIME_print and ASN1_TIME_to_tm. Contracts in openssl/x509.h and
// openssl/asn1.h.
//
// Each Time of an X509 is an ASN1_STRING over a copy of its characters in
// the X509, which a byte of 0 follows, as OpenSSL ends each string
// (x509_object.h). ASN1_TIME_print writes the six
// fields that chapulin's ch_x509_time_read gives (x509_fields.h,
// docs/decisions.md 279): the layer reads no character of a Time itself.
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/x509.h>

#include "chapulin_object.h"
#include "host_system.h"
#include "x509_object.h"

// The characters of a UTCTime and of a GeneralizedTime that end in 'Z',
// the two forms a certificate's Time takes (RFC 5280 section 4.1.2.5).
#define UTC_TIME_LEN 13
#define GENERALIZED_TIME_LEN X509_TIME_LEN_MAX

// The months of the year, as OpenSSL's ASN1_TIME_print names them.
#define MONTHS 12

// struct tm counts years from 1900 (ISO C 7.27.1).
#define TM_YEAR_BASE 1900
#define SECONDS_PER_MINUTE 60
#define SECONDS_PER_HOUR 3600
#define SECONDS_PER_DAY 86400
#define DAYS_PER_WEEK 7
// 1970-01-01, day 0 of the count below, was a Thursday: day 4 of a week
// that starts on Sunday, as tm_wday counts.
#define WEEKDAY_OF_DAY_0 4
// The proleptic Gregorian calendar repeats every 400 years, which hold
// 146,097 days. The days below count from 0000-03-01, so a leap day ends
// its year, and day 719,468 of that count is 1970-01-01.
#define YEARS_PER_ERA 400
#define DAYS_PER_ERA 146097
#define DAYS_FROM_MARCH_0_TO_1970 719468
#define DAYS_PER_YEAR 365
#define DAYS_PER_4_YEARS 1460
#define DAYS_PER_100_YEARS 36524
#define MONTHS_FROM_MARCH_TO_DECEMBER 10
// Months from March are 153 days for each 5, which this rule spreads:
// (153 m + 2) / 5 days come before month m.
#define DAYS_PER_5_MONTHS 153
#define MONTHS_PER_5 5
#define MONTH_ROUNDING 2
#define MONTHS_FROM_JANUARY_TO_MARCH 2

// What OpenSSL writes for a Time that it does not read.
#define BAD_TIME_TEXT "Bad time value"

const ASN1_TIME *X509_get0_notBefore(const X509 *x) {
    return x != NULL ? &x->not_before : NULL;
}

const ASN1_TIME *X509_get0_notAfter(const X509 *x) {
    return x != NULL ? &x->not_after : NULL;
}

void x509_times_fill(X509 *x) {
    const ch_x509_range *times[X509_TIMES] = {&x->fields.not_before, &x->fields.not_after};
    ASN1_TIME *strings[X509_TIMES] = {&x->not_before, &x->not_after};
    for (size_t i = 0; i < X509_TIMES; i++) {
        // ch_x509_fields_read takes a UTCTime of 13 characters and a
        // GeneralizedTime of 15, so the length names the type, and the
        // copy fits. x509_from_der zeroed the X509, so a byte of 0 follows
        // the copy.
        const size_t len = times[i]->len <= X509_TIME_LEN_MAX ? times[i]->len : 0;
        if (len != 0) {
            memcpy(x->time_text[i], times[i]->bytes, len);
        }
        strings[i]->length = (int)len;
        strings[i]->type = len == UTC_TIME_LEN ? V_ASN1_UTCTIME : V_ASN1_GENERALIZEDTIME;
        strings[i]->data = x->time_text[i];
        strings[i]->flags = 0;
    }
}

// The length of a Time of type, or 0 for a type that is no Time.
static int time_len(int type) {
    if (type == V_ASN1_UTCTIME) {
        return UTC_TIME_LEN;
    }
    if (type == V_ASN1_GENERALIZEDTIME) {
        return GENERALIZED_TIME_LEN;
    }
    return 0;
}

// Reads the six fields of tm through chapulin's reader. Returns 1, or 0
// for a tm that is no Time of its type.
static int time_fields(const ASN1_TIME *tm, ch_x509_time *date) {
    if (tm == NULL) {
        return 0;
    }
    int len = time_len(tm->type);
    if (len == 0 || tm->length != len) {
        return 0;
    }
    // chapulin's reader refuses a NULL data with CH_EINVAL.
    ch_x509_range value = {tm->data, (size_t)len};
    return ch_x509_time_read(&value, date) == CH_OK;
}

int ASN1_TIME_print(BIO *bp, const ASN1_TIME *tm) {
    static const char *const months[MONTHS] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    ch_x509_time date;
    if (!time_fields(tm, &date)) {
        // OpenSSL writes the text and queues no error.
        (void)BIO_write(bp, BAD_TIME_TEXT, (int)strlen(BAD_TIME_TEXT));
        return 0;
    }
    // ch_x509_time_read gives a month from 1 to 12.
    return BIO_printf(bp, "%s %2d %02d:%02d:%02d %d GMT", months[date.month - 1], date.day,
                      date.hour, date.minute, date.second, date.year) > 0;
}

// The days from 1970-01-01 to the date year-month-day of the proleptic
// Gregorian calendar, below 0 before it.
static int64_t days_from_date(int64_t year, int64_t month, int64_t day) {
    // The count's year starts in March, so January and February count
    // in the year before.
    year -= month <= MONTHS_FROM_JANUARY_TO_MARCH ? 1 : 0;
    int64_t era = (year >= 0 ? year : year - (YEARS_PER_ERA - 1)) / YEARS_PER_ERA;
    int64_t year_of_era = year - era * YEARS_PER_ERA;
    int64_t month_from_march = month > MONTHS_FROM_JANUARY_TO_MARCH
                                   ? month - (MONTHS_FROM_JANUARY_TO_MARCH + 1)
                                   : month + MONTHS_FROM_MARCH_TO_DECEMBER - 1;
    int64_t day_of_year =
        (DAYS_PER_5_MONTHS * month_from_march + MONTH_ROUNDING) / MONTHS_PER_5 + day - 1;
    int64_t day_of_era =
        year_of_era * DAYS_PER_YEAR + year_of_era / 4 - year_of_era / 100 + day_of_year;
    return era * DAYS_PER_ERA + day_of_era - DAYS_FROM_MARCH_0_TO_1970;
}

// Writes the date of day days after 1970-01-01, at second_of_day seconds
// past its start, to *tm, with every other member 0.
static void tm_write(struct tm *tm, int64_t days, int64_t second_of_day) {
    int64_t count = days + DAYS_FROM_MARCH_0_TO_1970;
    int64_t era = (count >= 0 ? count : count - (DAYS_PER_ERA - 1)) / DAYS_PER_ERA;
    int64_t day_of_era = count - era * DAYS_PER_ERA;
    int64_t year_of_era = (day_of_era - day_of_era / DAYS_PER_4_YEARS +
                           day_of_era / DAYS_PER_100_YEARS - day_of_era / (DAYS_PER_ERA - 1)) /
                          DAYS_PER_YEAR;
    int64_t day_of_year =
        day_of_era - (DAYS_PER_YEAR * year_of_era + year_of_era / 4 - year_of_era / 100);
    int64_t month_from_march = (MONTHS_PER_5 * day_of_year + MONTH_ROUNDING) / DAYS_PER_5_MONTHS;
    int64_t day =
        day_of_year - (DAYS_PER_5_MONTHS * month_from_march + MONTH_ROUNDING) / MONTHS_PER_5 + 1;
    int64_t month = month_from_march < MONTHS_FROM_MARCH_TO_DECEMBER
                        ? month_from_march + MONTHS_FROM_JANUARY_TO_MARCH + 1
                        : month_from_march - (MONTHS_FROM_MARCH_TO_DECEMBER - 1);
    int64_t year =
        year_of_era + era * YEARS_PER_ERA + (month <= MONTHS_FROM_JANUARY_TO_MARCH ? 1 : 0);
    memset(tm, 0, sizeof *tm);
    tm->tm_year = (int)(year - TM_YEAR_BASE);
    tm->tm_mon = (int)(month - 1);
    tm->tm_mday = (int)day;
    tm->tm_hour = (int)(second_of_day / SECONDS_PER_HOUR);
    tm->tm_min = (int)(second_of_day / SECONDS_PER_MINUTE % SECONDS_PER_MINUTE);
    tm->tm_sec = (int)(second_of_day % SECONDS_PER_MINUTE);
    tm->tm_yday = (int)(days - days_from_date(year, 1, 1));
    tm->tm_wday =
        (int)(((days % DAYS_PER_WEEK) + DAYS_PER_WEEK + WEEKDAY_OF_DAY_0) % DAYS_PER_WEEK);
}

int ASN1_TIME_to_tm(const ASN1_TIME *s, struct tm *tm) {
    if (s == NULL) {
        // OpenSSL reads the time now, as UTC.
        uint64_t now = host_seconds(NULL);
        tm_write(tm, (int64_t)(now / SECONDS_PER_DAY), (int64_t)(now % SECONDS_PER_DAY));
        return 1;
    }
    ch_x509_time date;
    if (!time_fields(s, &date)) {
        // OpenSSL queues no error here.
        return 0;
    }
    int64_t second_of_day = (int64_t)date.hour * SECONDS_PER_HOUR +
                            (int64_t)date.minute * SECONDS_PER_MINUTE + (int64_t)date.second;
    tm_write(tm, days_from_date(date.year, date.month, date.day), second_of_day);
    return 1;
}
