// Proves: x509_value_ok (x509_fields_content.c) holds the three string
// types whose characters take more than one byte to their encodings,
// over any content of up to STRING_MAX bytes, memory safe and free of UB.
// This harness writes each rule in its own form:
//
//   - a UTF8String is a run of the UTF8-char of RFC 3629 section 4, whose
//     byte ranges exclude a longer form than a character needs, the
//     surrogates and every value past 0x10ffff;
//   - a BMPString is a run of 2-byte units and a UniversalString one of
//     4-byte units, most significant byte first, as x509_fields.h states,
//     each of which is a code point of Unicode and no surrogate.
//
// The call reads the len bytes at content and no other byte: the content
// is the last len bytes of an array. proof/x509_content_harness.c proves the
// call for every other tag, and the call's other two rules.
//
// x509_fields_content.c, x509_fields_text.c and buf.c are real.
//
// Bounds. STRING_MAX is 8 bytes: two characters of the longest form of
// UTF-8, two units of a UniversalString and four of a BMPString, so each
// rule meets a character after another. The string loop calls
// ch_x509_character_next once for each character and reads no bound but
// the content's length, and proof/x509_character_harness.c proves that
// call over any tag and any 6 bytes.
#include "harness.h"

#include "x509_fields_content.h"

#define STRING_MAX 8
#define CODE_POINT_MAX 0x10ffffU
#define UTF8_STRING 0x0c
#define UNIVERSAL_STRING 0x1c
#define BMP_STRING 0x1e

static int is_surrogate(uint32_t value) {
    return value >= 0xd800 && value <= 0xdfff;
}

static int in_range(uint8_t byte, uint8_t least, uint8_t most) {
    return byte >= least && byte <= most;
}

// The length of the UTF8-char of RFC 3629 section 4 that starts at
// content[at], or 0 where none starts there.
static size_t utf8_char_len(const uint8_t *c, size_t len, size_t at) {
    size_t left = len - at;
    uint8_t b0 = c[at];
    if (b0 <= 0x7f) {
        return 1;
    }
    if (left >= 2 && in_range(b0, 0xc2, 0xdf) && in_range(c[at + 1], 0x80, 0xbf)) {
        return 2;
    }
    if (left >= 3 && in_range(c[at + 2], 0x80, 0xbf)) {
        uint8_t b1 = c[at + 1];
        if ((b0 == 0xe0 && in_range(b1, 0xa0, 0xbf)) ||
            ((in_range(b0, 0xe1, 0xec) || in_range(b0, 0xee, 0xef)) && in_range(b1, 0x80, 0xbf)) ||
            (b0 == 0xed && in_range(b1, 0x80, 0x9f))) {
            return 3;
        }
    }
    if (left >= 4 && in_range(c[at + 2], 0x80, 0xbf) && in_range(c[at + 3], 0x80, 0xbf)) {
        uint8_t b1 = c[at + 1];
        if ((b0 == 0xf0 && in_range(b1, 0x90, 0xbf)) ||
            (in_range(b0, 0xf1, 0xf3) && in_range(b1, 0x80, 0xbf)) ||
            (b0 == 0xf4 && in_range(b1, 0x80, 0x8f))) {
            return 4;
        }
    }
    return 0;
}

static int utf8_rule(const uint8_t *content, size_t len) {
    size_t at = 0;
    for (size_t step = 0; step < STRING_MAX && at < len; step++) {
        size_t taken = utf8_char_len(content, len, at);
        if (taken == 0) {
            return 0;
        }
        at += taken;
    }
    return 1;
}

// A BMPString's or a UniversalString's units of width bytes, most
// significant byte first.
static int fixed_width_rule(const uint8_t *content, size_t len, size_t width) {
    if (len % width != 0) {
        return 0;
    }
    for (size_t at = 0; at < len; at += width) {
        uint32_t value = 0;
        for (size_t i = 0; i < width; i++) {
            value = (value << 8) | content[at + i];
        }
        if (value > CODE_POINT_MAX || is_surrogate(value)) {
            return 0;
        }
    }
    return 1;
}

static int string_rule(uint8_t tag, const uint8_t *content, size_t len) {
    if (tag == UTF8_STRING) {
        return utf8_rule(content, len);
    }
    return fixed_width_rule(content, len, tag == BMP_STRING ? 2 : 4);
}

int main(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= STRING_MAX);
    // The content ends where the array ends, so a read past its len bytes
    // leaves the array. An allocation of len bytes says the same, and
    // cbmc's formula for one grows to gigabytes at this bound.
    uint8_t storage[STRING_MAX];
    fill_nondet(storage, sizeof storage);
    const uint8_t *content = storage + (STRING_MAX - len);
    uint8_t tag = nondet_u8();
    __CPROVER_assume(tag == UTF8_STRING || tag == UNIVERSAL_STRING || tag == BMP_STRING);

    int value = x509_value_ok(tag, content, len);

    __CPROVER_assert(value == string_rule(tag, content, len),
                     "a string is taken by its encoding's rule alone");
    return 0;
}
