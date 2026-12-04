// ch_x509_time_read (docs/decisions.md 279): the dates of the minted
// certificates against a reading of their digits of this file's own, every
// month and day of 113 years against the Gregorian rule written here with
// division, each clock field at its bound, every byte in place of each
// digit and of the 'Z', every length, and the refusals x509_fields.h
// states. A refusal writes nothing. Included by test/x509_fields_test.c
// after its helpers.
#ifndef CH_TEST_X509_FIELDS_TIMES_H
#define CH_TEST_X509_FIELDS_TIMES_H

#define TIMES_UTC_LEN 13
#define TIMES_GENERALIZED_LEN 15
#define TIMES_LEN_MAX 20
// The UTCTime years run from 1950 to 2049 (RFC 5280 section 4.1.2.5).
#define TIMES_UTC_FIRST_YEAR 1950
#define TIMES_UTC_YEARS 100
#define TIMES_MONTH_PAST 13
#define TIMES_DAY_PAST 32
#define TIMES_SENTINEL 0xa5

// The years a GeneralizedTime takes here: each side of the leap rule's
// three steps, the century of the UTCTime years, 2049 and 2050, and both
// ends of the range.
static const unsigned times_generalized_years[] = {0,    1,    4,    100,  400,  1900, 2000,
                                                   2024, 2049, 2050, 2100, 2400, 9999};

static unsigned times_month_days(unsigned year, unsigned month) {
    static const unsigned days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    return month == 2 && leap ? 29 : days[month - 1];
}

static void times_put_pair(char *at, unsigned value) {
    at[0] = (char)('0' + value / 10 % 10);
    at[1] = (char)('0' + value % 10);
}

// The content of one Time: a UTCTime when utc is set, which writes the
// year's two low digits alone, and a GeneralizedTime otherwise. Returns
// its length.
static size_t times_content(char *out, int utc, unsigned year, const unsigned clock[5]) {
    size_t at = 0;
    if (!utc) {
        times_put_pair(out, year / 100);
        at = 2;
    }
    times_put_pair(out + at, year % 100);
    at += 2;
    for (int i = 0; i < 5; i++) {
        times_put_pair(out + at, clock[i]);
        at += 2;
    }
    out[at] = 'Z';
    return at + 1;
}

static void times_fill(ch_x509_time *date) {
    memset(date, TIMES_SENTINEL, sizeof *date);
}

static int times_untouched(const ch_x509_time *date) {
    const uint8_t *bytes = (const uint8_t *)date;
    for (size_t i = 0; i < sizeof *date; i++) {
        if (bytes[i] != TIMES_SENTINEL) {
            return 0;
        }
    }
    return 1;
}

static int times_read(const char *content, size_t len, ch_x509_time *date) {
    ch_x509_range value = {(const uint8_t *)content, len};
    times_fill(date);
    return ch_x509_time_read(&value, date);
}

static int times_equal(const ch_x509_time *date, unsigned year, const unsigned clock[5]) {
    return date->year == year && date->month == clock[0] && date->day == clock[1] &&
           date->hour == clock[2] && date->minute == clock[3] && date->second == clock[4];
}

// One date that the call takes or refuses by the month's length.
static void times_check_day(int utc, unsigned year, unsigned month, unsigned day) {
    const unsigned clock[5] = {month, day, 12, 34, 56};
    char content[TIMES_LEN_MAX];
    size_t len = times_content(content, utc, year, clock);
    int valid = month >= 1 && month <= 12 && day >= 1 && day <= times_month_days(year, month);
    ch_x509_time date;
    int rc = times_read(content, len, &date);
    if (valid) {
        CHECK(rc == CH_OK && times_equal(&date, year, clock));
    } else {
        CHECK(rc == CH_EPROTO && times_untouched(&date));
    }
}

static void times_calendar(void) {
    for (unsigned y = 0; y < TIMES_UTC_YEARS; y++) {
        for (unsigned month = 0; month <= TIMES_MONTH_PAST; month++) {
            for (unsigned day = 0; day <= TIMES_DAY_PAST; day++) {
                times_check_day(1, TIMES_UTC_FIRST_YEAR + y, month, day);
            }
        }
    }
    for (size_t i = 0; i < COUNT(times_generalized_years); i++) {
        for (unsigned month = 0; month <= TIMES_MONTH_PAST; month++) {
            for (unsigned day = 0; day <= TIMES_DAY_PAST; day++) {
                times_check_day(0, times_generalized_years[i], month, day);
            }
        }
    }
}

// Each clock field at its last value and at the first value past it, in
// both types.
static void times_clock_bounds(void) {
    static const unsigned last[3] = {23, 59, 59};
    for (int utc = 0; utc <= 1; utc++) {
        for (int field = 0; field < 3; field++) {
            unsigned clock[5] = {12, 31, 0, 0, 0};
            char content[TIMES_LEN_MAX];
            ch_x509_time date;
            clock[2 + field] = last[field];
            size_t len = times_content(content, utc, 2030, clock);
            CHECK(times_read(content, len, &date) == CH_OK && times_equal(&date, 2030, clock));
            clock[2 + field] = last[field] + 1;
            len = times_content(content, utc, 2030, clock);
            CHECK(times_read(content, len, &date) == CH_EPROTO && times_untouched(&date));
        }
    }
}

// Every byte but a digit in place of each digit, and every byte but 'Z'
// in place of the 'Z'.
static void times_every_byte(void) {
    const unsigned clock[5] = {7, 4, 1, 2, 3};
    for (int utc = 0; utc <= 1; utc++) {
        char content[TIMES_LEN_MAX];
        size_t len = times_content(content, utc, 2049, clock);
        for (size_t at = 0; at < len; at++) {
            char kept = content[at];
            for (unsigned byte = 0; byte <= UINT8_MAX; byte++) {
                int digit = byte >= '0' && byte <= '9';
                int takes = at + 1 == len ? byte == 'Z' : digit;
                if (takes) {
                    continue;
                }
                content[at] = (char)byte;
                ch_x509_time date;
                CHECK(times_read(content, len, &date) == CH_EPROTO && times_untouched(&date));
            }
            content[at] = kept;
        }
        ch_x509_time date;
        CHECK(times_read(content, len, &date) == CH_OK && times_equal(&date, 2049, clock));
    }
}

// Every length but 13 and 15 is refused, over digits that a longer or a
// shorter Time would hold.
static void times_lengths(void) {
    char content[TIMES_LEN_MAX + 1] = "20491231235959Z00000";
    char utc[TIMES_LEN_MAX + 1] = "491231235959Z0000000";
    for (size_t len = 0; len <= TIMES_LEN_MAX; len++) {
        ch_x509_time date;
        int rc = times_read(content, len, &date);
        int rc_utc = times_read(utc, len, &date);
        if (len == TIMES_GENERALIZED_LEN) {
            CHECK(rc == CH_OK && rc_utc == CH_EPROTO);
        } else if (len == TIMES_UTC_LEN) {
            CHECK(rc == CH_EPROTO && rc_utc == CH_OK);
        } else {
            CHECK(rc == CH_EPROTO && rc_utc == CH_EPROTO && times_untouched(&date));
        }
    }
}

// RFC 5280 section 4.1.2.5's century rule at its four edges.
static void times_centuries(void) {
    static const struct {
        const char *content;
        unsigned year;
    } edges[] = {
        {"000101000000Z", 2000},
        {"491231235959Z", 2049},
        {"500101000000Z", 1950},
        {"991231235959Z", 1999},
    };
    for (size_t i = 0; i < COUNT(edges); i++) {
        ch_x509_time date;
        CHECK(times_read(edges[i].content, TIMES_UTC_LEN, &date) == CH_OK &&
              date.year == edges[i].year);
    }
}

static void times_refusals(void) {
    const char *content = "20491231235959Z";
    ch_x509_range value = {(const uint8_t *)content, TIMES_GENERALIZED_LEN};
    ch_x509_time date;
    times_fill(&date);
    CHECK(ch_x509_time_read(NULL, &date) == CH_EINVAL && times_untouched(&date));
    CHECK(ch_x509_time_read(&value, NULL) == CH_EINVAL);
    ch_x509_range no_bytes = {NULL, TIMES_GENERALIZED_LEN};
    CHECK(ch_x509_time_read(&no_bytes, &date) == CH_EINVAL && times_untouched(&date));
    ch_x509_range empty = {NULL, 0};
    CHECK(ch_x509_time_read(&empty, &date) == CH_EPROTO && times_untouched(&date));
}

// A minted certificate's date, read from its digits by this file's own
// reading: the century rule for 13 characters, four digits for 15.
static void times_check_minted(const ch_x509_range *value) {
    const uint8_t *c = value->bytes;
    size_t at = value->len == TIMES_UTC_LEN ? 2 : 4;
    unsigned low = (unsigned)(c[at - 2] - '0') * 10 + (unsigned)(c[at - 1] - '0');
    unsigned year = low + 100 * (value->len == TIMES_UTC_LEN
                                     ? (low >= 50 ? 19U : 20U)
                                     : (unsigned)(c[0] - '0') * 10 + (unsigned)(c[1] - '0'));
    unsigned clock[5];
    for (int i = 0; i < 5; i++) {
        clock[i] = (unsigned)(c[at] - '0') * 10 + (unsigned)(c[at + 1] - '0');
        at += 2;
    }
    ch_x509_time date;
    times_fill(&date);
    CHECK(ch_x509_time_read(value, &date) == CH_OK && times_equal(&date, year, clock));
}

static void times_minted(void) {
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        ch_x509_fields f;
        const fields_vector *v = &fields_vectors[i];
        CHECK(ch_x509_fields_read(v->der.bytes, v->der.len, &f) == CH_OK);
        times_check_minted(&f.not_before);
        times_check_minted(&f.not_after);
    }
}

static void times_hold(void) {
    times_minted();
    times_calendar();
    times_clock_bounds();
    times_every_byte();
    times_lengths();
    times_centuries();
    times_refusals();
}

#endif
