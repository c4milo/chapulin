// Proves: ch_x509_time_read (docs/decisions.md 279) is memory safe and
// free of UB over any content of up to CONTENT_MAX bytes, and keeps what
// x509_fields.h states:
//
//   - it answers CH_EINVAL exactly for a NULL pointer, and for a range of
//     a NULL pointer under a length that is not 0;
//   - it answers CH_OK or CH_EPROTO otherwise, and CH_OK only for a
//     content of 13 or 15 bytes that ends in 'Z';
//   - on CH_OK the content is the digits of the fields and a 'Z': a
//     UTCTime's year by RFC 5280 section 4.1.2.5's century rule, a
//     GeneralizedTime's by its four digits. Each field is in its range,
//     and the day inside its month in its year by this harness's own
//     Gregorian rule;
//   - on any other answer it writes nothing.
//
// webpki_time.c, x509_der.c and buf.c are real, so the call and the walk's
// reader of an anchor's dates give one answer for one Time. The content's
// range ends where its array ends, so a read past its length is a read
// past the array.
#include "harness.h"

#include "x509_fields.h"

#define CONTENT_MAX 16
#define UTC_TIME_LEN 13
#define GENERALIZED_TIME_LEN 15
#define ARM_NULL_VALUE 1
#define ARM_NULL_DATE 2
#define ARM_NULL_BYTES 3
#define SENTINEL 0xa5

static uint8_t content[CONTENT_MAX];

static int is_digit(uint8_t byte) {
    return byte >= '0' && byte <= '9';
}

// Two digits at at as a number, which the caller checked are digits.
static unsigned pair_at(const uint8_t *at) {
    return (unsigned)(at[0] - '0') * 10 + (unsigned)(at[1] - '0');
}

// The days of month in a year whose low two digits are low and whose
// century is century. The year is a multiple of 4 exactly when its low
// digits are, a multiple of 100 exactly when they are 0, and then a
// multiple of 400 exactly when its century is a multiple of 4: the
// Gregorian rule with no division.
static unsigned month_length(unsigned century, unsigned low, unsigned month) {
    int leap = low != 0 ? (low & 3U) == 0 : (century & 3U) == 0;
    if (month == 2) {
        return leap ? 29 : 28;
    }
    return month == 4 || month == 6 || month == 9 || month == 11 ? 30 : 31;
}

// Whether the len bytes at start are digits and a 'Z' that spell date:
// a UTCTime's year by RFC 5280 section 4.1.2.5's century rule and a
// GeneralizedTime's by its four digits. Each field is in its range, and
// the day inside its month in its year.
static int written_as(const uint8_t *start, size_t len, const ch_x509_time *date) {
    for (size_t i = 0; i + 1 < len; i++) {
        if (!is_digit(start[i])) {
            return 0;
        }
    }
    size_t at = len == UTC_TIME_LEN ? 2 : 4;
    unsigned low = pair_at(start + at - 2);
    unsigned century = len == UTC_TIME_LEN ? (low >= 50 ? 19 : 20) : pair_at(start);
    unsigned month = pair_at(start + at);
    unsigned day = pair_at(start + at + 2);
    int range_ok = month >= 1 && month <= 12 && day >= 1 &&
                   day <= month_length(century, low, month) && pair_at(start + at + 4) <= 23 &&
                   pair_at(start + at + 6) <= 59 && pair_at(start + at + 8) <= 59;
    return range_ok && start[len - 1] == 'Z' && date->year == century * 100 + low &&
           date->month == month && date->day == day && date->hour == pair_at(start + at + 4) &&
           date->minute == pair_at(start + at + 6) && date->second == pair_at(start + at + 8);
}

static int untouched(const ch_x509_time *date) {
    const uint8_t *bytes = (const uint8_t *)date;
    int same = 1;
    for (size_t i = 0; i < sizeof *date; i++) {
        same &= bytes[i] == SENTINEL;
    }
    return same;
}

int main(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= CONTENT_MAX);
    fill_nondet(content, CONTENT_MAX);
    const uint8_t *start = content + (CONTENT_MAX - len);
    ch_x509_range value = {start, len};
    uint8_t arm = nondet_u8();
    if (arm == ARM_NULL_BYTES) {
        value.bytes = NULL;
    }
    int refused =
        arm == ARM_NULL_VALUE || arm == ARM_NULL_DATE || (arm == ARM_NULL_BYTES && len != 0);
    ch_x509_time date;
    memset(&date, SENTINEL, sizeof date);
    int got = ch_x509_time_read(arm == ARM_NULL_VALUE ? NULL : &value,
                                arm == ARM_NULL_DATE ? NULL : &date);
    __CPROVER_assert((got == CH_EINVAL) == refused, "CH_EINVAL exactly for a NULL pointer");
    if (refused) {
        __CPROVER_assert(untouched(&date), "nothing written on CH_EINVAL");
        return 0;
    }
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "CH_OK or CH_EPROTO");
    if (got != CH_OK) {
        __CPROVER_assert(untouched(&date), "nothing written");
        return 0;
    }
    __CPROVER_assert(value.bytes != NULL && (len == UTC_TIME_LEN || len == GENERALIZED_TIME_LEN),
                     "CH_OK for 13 or 15 bytes alone");
    __CPROVER_assert(written_as(start, len, &date),
                     "the content is the fields' digits, each field in its range");
    return 0;
}
