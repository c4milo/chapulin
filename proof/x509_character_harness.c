// Proves: ch_x509_character_next (x509_fields_text.c) is memory safe and
// free of UB over any tag and any bytes, and keeps what x509_fields.h
// states:
//
//   - it answers 1, 0 or CH_EPROTO. It answers CH_EPROTO for every tag of
//     no string type it reads, and 0 exactly for a string of such a type
//     with no byte;
//   - a call that does not answer 1 leaves the string and the caller's
//     character as they were;
//   - on 1 the rest is the end of the string as it was, and the call
//     took 1 to 4 bytes of a UTF8String and the type's width of any
//     other. The character is a code point of Unicode and no surrogate;
//   - the bytes the call took of a UTF8String are the encoding RFC 3629
//     section 3 gives the character, which this harness writes itself.
//     So the call takes the shortest form alone;
//   - the call takes that encoding of every character, with nothing left;
//   - a character of a fixed width is the value of its bytes, most
//     significant byte first.
//
// x509_fields_text.c and buf.c are real.
//
// Bounds. STRING_MAX is 6 bytes: more than the 4 of the longest
// character, so the proof covers a character with bytes after it. The
// call reads one character, and no loop of it reads a bound but the
// character's width.
#include "harness.h"

#include <string.h>

#include "x509_fields.h"

#define STRING_MAX 6
#define UTF8_LEN_MAX 4
#define CHARACTER_MARK 0xffffffffU
#define CODE_POINT_MAX 0x10ffffU

static int is_character(uint32_t value) {
    return value <= CODE_POINT_MAX && !(value >= 0xd800 && value <= 0xdfff);
}

// RFC 3629 section 3's encoding of a character, written apart from the
// reader's table. Returns its length.
static size_t utf8_write(uint32_t c, uint8_t out[UTF8_LEN_MAX]) {
    if (c < 0x80) {
        out[0] = (uint8_t)c;
        return 1;
    }
    if (c < 0x800) {
        out[0] = (uint8_t)(0xc0 | (c >> 6));
        out[1] = (uint8_t)(0x80 | (c & 0x3f));
        return 2;
    }
    if (c < 0x10000) {
        out[0] = (uint8_t)(0xe0 | (c >> 12));
        out[1] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
        out[2] = (uint8_t)(0x80 | (c & 0x3f));
        return 3;
    }
    out[0] = (uint8_t)(0xf0 | (c >> 18));
    out[1] = (uint8_t)(0x80 | ((c >> 12) & 0x3f));
    out[2] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
    out[3] = (uint8_t)(0x80 | (c & 0x3f));
    return 4;
}

// The bytes a string type writes a character in, 0 for a UTF8String and
// STRING_MAX + 1 for a tag of no type the call reads.
static size_t width_of(uint8_t tag) {
    switch (tag) {
    case CH_X509_STRING_UTF8:
        return 0;
    case CH_X509_STRING_NUMERIC:
    case CH_X509_STRING_PRINTABLE:
    case CH_X509_STRING_T61:
    case CH_X509_STRING_IA5:
    case CH_X509_STRING_VISIBLE:
        return 1;
    case CH_X509_STRING_BMP:
        return 2;
    case CH_X509_STRING_UNIVERSAL:
        return 4;
    default:
        return STRING_MAX + 1;
    }
}

// The value of n bytes, most significant byte first.
static uint32_t value_of(const uint8_t *bytes, size_t n) {
    uint32_t value = 0;
    for (size_t i = 0; i < n; i++) {
        value = (value << 8) | bytes[i];
    }
    return value;
}

static void prove_any_bytes(void) {
    uint8_t bytes[STRING_MAX];
    fill_nondet(bytes, sizeof bytes);
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= sizeof bytes);
    uint8_t tag = nondet_u8();
    size_t width = width_of(tag);
    ch_x509_range rest = {bytes, len};
    uint32_t character = CHARACTER_MARK;

    int got = ch_x509_character_next(tag, &rest, &character);

    __CPROVER_assert(got == 1 || got == 0 || got == CH_EPROTO, "the three results");
    __CPROVER_assert(width <= STRING_MAX || got == CH_EPROTO, "a tag of no string type is refused");
    __CPROVER_assert((got == 0) == (width <= STRING_MAX && len == 0),
                     "0 exactly for a string of no byte");
    if (got != 1) {
        __CPROVER_assert(rest.bytes == bytes && rest.len == len && character == CHARACTER_MARK,
                         "a call that takes no character writes nothing");
        return;
    }
    size_t took = len - rest.len;
    __CPROVER_assert(rest.len < len && rest.bytes == bytes + took,
                     "the rest is the string's end, and shorter");
    __CPROVER_assert(is_character(character), "a code point, and no surrogate");
    if (width == 0) {
        uint8_t written[UTF8_LEN_MAX];
        size_t n = utf8_write(character, written);
        __CPROVER_assert(n == took && memcmp(written, bytes, n) == 0,
                         "the bytes taken are the character's one encoding");
    } else {
        __CPROVER_assert(took == width && character == value_of(bytes, width),
                         "a fixed width: the bytes' value");
    }
}

static void prove_every_character(void) {
    uint8_t bytes[UTF8_LEN_MAX];
    uint32_t wanted = nondet_u32();
    __CPROVER_assume(is_character(wanted));
    size_t n = utf8_write(wanted, bytes);
    ch_x509_range rest = {bytes, n};
    uint32_t character = CHARACTER_MARK;
    int got = ch_x509_character_next(CH_X509_STRING_UTF8, &rest, &character);
    __CPROVER_assert(got == 1 && character == wanted && rest.len == 0,
                     "the call takes the encoding of every character");
}

int main(void) {
    if (nondet_u8() == 0) {
        prove_any_bytes();
    } else {
        prove_every_character();
    }
    return 0;
}
