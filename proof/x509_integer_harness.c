// Proves: ch_x509_integer_read (x509_fields.c) is memory safe and free of
// UB over any content of up to CONTENT_MAX bytes and any buffer for it, and
// keeps what x509_fields.h states:
//
//   - it answers CH_OK, CH_EPROTO or CH_ECAP. It answers CH_EPROTO for
//     content of no byte, and CH_ECAP exactly for content it takes in a
//     buffer shorter than the content;
//   - a call that does not answer CH_OK writes nothing: not the buffer, not
//     the length and not the sign;
//   - on CH_OK the absolute value is 1 byte to content->len bytes, it has
//     no leading byte of 0 unless it is one byte, the sign is 0 or 1, and
//     the call wrote no byte of the buffer at or past content->len;
//   - for content of up to VALUE_MAX bytes, the sign and the absolute
//     value are those of the two's complement value the content holds,
//     which this harness computes in one 64-bit word.
//
// x509_fields.c, x509_der.c, buf.c and ct.c are real.
//
// Bounds. CONTENT_MAX is 24 bytes: more than the 21 of the longest serial
// number a certificate of RFC 5280 holds. The call's two loops step once
// for each byte of content and read no bound but the content's length,
// so a longer content adds steps of the same kind. bin/x509_fields_test
// holds the call at 65,535 bytes, the longest content it takes.
#include "harness.h"

#include <string.h>

#include "x509_fields.h"

#define CONTENT_MAX 24
#define VALUE_MAX 8
#define BUFFER_MARK 0xaa
#define LEN_MARK 99
#define SIGN_MARK 9

// The absolute value of the len bytes of two's complement at content, and
// whether the value is below zero. The bytes fill a 64-bit word behind
// copies of the sign bit, and the negation is the word's own.
static uint64_t abs_of(const uint8_t *content, size_t len, uint8_t *below_zero) {
    *below_zero = (content[0] & 0x80) != 0;
    uint64_t word = *below_zero ? UINT64_MAX : 0;
    for (size_t i = 0; i < len; i++) {
        word = (word << 8) | content[i];
    }
    return *below_zero ? (uint64_t)0 - word : word;
}

// The out_len bytes at out as one number, most significant byte first.
static uint64_t number_of(const uint8_t *out, size_t out_len) {
    uint64_t word = 0;
    for (size_t i = 0; i < out_len; i++) {
        word = (word << 8) | out[i];
    }
    return word;
}

int main(void) {
    uint8_t content[CONTENT_MAX];
    uint8_t buffer[CONTENT_MAX + 1];
    fill_nondet(content, sizeof content);
    memset(buffer, BUFFER_MARK, sizeof buffer);
    size_t len = nondet_size_t();
    size_t cap = nondet_size_t();
    __CPROVER_assume(len <= CONTENT_MAX && cap <= CONTENT_MAX);
    const ch_x509_range range = {content, len};
    size_t out_len = LEN_MARK;
    uint8_t negative = SIGN_MARK;

    int rc = ch_x509_integer_read(&range, buffer, cap, &out_len, &negative);

    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO || rc == CH_ECAP, "the three results");
    __CPROVER_assert(len != 0 || rc == CH_EPROTO, "content of no byte is refused");
    __CPROVER_assert(rc != CH_ECAP || cap < len, "CH_ECAP names a buffer shorter than the content");
    __CPROVER_assert(rc != CH_OK || cap >= len, "CH_OK needs a buffer of the content's length");
    if (rc != CH_OK) {
        for (size_t i = 0; i < sizeof buffer; i++) {
            __CPROVER_assert(buffer[i] == BUFFER_MARK, "a refusal writes no byte of the buffer");
        }
        __CPROVER_assert(out_len == LEN_MARK && negative == SIGN_MARK,
                         "a refusal writes no length and no sign");
        return 0;
    }
    __CPROVER_assert(out_len >= 1 && out_len <= len,
                     "the absolute value fits the content's length");
    __CPROVER_assert(out_len == 1 || buffer[0] != 0, "no leading byte of 0");
    __CPROVER_assert(negative <= 1, "the sign is 0 or 1");
    for (size_t i = len; i < sizeof buffer; i++) {
        __CPROVER_assert(buffer[i] == BUFFER_MARK,
                         "no byte at or past the content's length is written");
    }
    if (len <= VALUE_MAX) {
        uint8_t below_zero = 0;
        uint64_t abs = abs_of(content, len, &below_zero);
        __CPROVER_assert(negative == below_zero, "the sign is the value's");
        __CPROVER_assert(number_of(buffer, out_len) == abs, "the absolute value is the value's");
    }
    return 0;
}
