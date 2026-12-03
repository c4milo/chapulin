// Proves: the three calls of x509_fields_content.c are memory safe and
// free of UB over any tag and any content of up to CONTENT_MAX bytes,
// and each one's answer is the one that the rules of X.690 give, which
// this harness writes in its own form:
//
//   - x509_object_identifier_ok takes one byte or more, whose last byte
//     ends a subidentifier, and where no subidentifier starts with the
//     byte 0x80 (X.690 section 8.19.2);
//   - x509_bit_string_ok takes a count of unused bits from 0 to 7, which
//     is 0 where no byte follows it, and unused bits of 0 (X.690 sections
//     8.6.2 and 11.2.1);
//   - x509_value_ok takes every tag of another class than universal. It
//     takes a universal tag in the form X.690 gives its type, constructed
//     for EXTERNAL, EMBEDDED PDV, SEQUENCE, SET and CHARACTER STRING and
//     primitive for every other type, and refuses the other form. Of a
//     primitive value it holds BOOLEAN, INTEGER, ENUMERATED, BIT STRING,
//     NULL, OBJECT IDENTIFIER, RELATIVE-OID, UTCTime and GeneralizedTime
//     to their rules, and refuses tag number 0. It takes any content of
//     every other type but the three string types whose characters take
//     more than one byte. proof/x509_content_strings_harness.c proves
//     those three, so this harness assumes no such tag, and its
//     ch_x509_character_next asserts that no call reaches it.
//
// Each call reads the len bytes at content and no other byte: the
// content is an allocation of len bytes. proof/x509_fields_content_stub.c
// states the same contract for the harnesses that link it.
//
// x509_fields_content.c is real.
//
// Bounds. CONTENT_MAX is 16 bytes: more than the 15 of the shortest
// GeneralizedTime, so the proof covers each rule's answer on both sides
// of its edge. Each loop steps once for each byte of the content and
// reads no bound but its length.
#include "harness.h"

#include <stdlib.h>

#include "x509_fields.h"
#include "x509_fields_content.h"

#define CONTENT_MAX 16
#define CLASS_MASK 0xc0
#define CONSTRUCTED 0x20
#define NUMBER_MASK 0x1f
#define UTF8_STRING 0x0c
#define UNIVERSAL_STRING 0x1c
#define BMP_STRING 0x1e

// X.690 section 8.19.2, written over the bytes that start a
// subidentifier: the first byte, and each byte after one whose top bit
// is clear.
static int object_identifier_rule(const uint8_t *content, size_t len) {
    if (len == 0 || content[len - 1] >= 0x80) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        int starts = i == 0 || content[i - 1] < 0x80;
        if (starts && content[i] == 0x80) {
            return 0;
        }
    }
    return 1;
}

static int bit_string_rule(const uint8_t *content, size_t len) {
    if (len == 0 || content[0] > 7) {
        return 0;
    }
    if (len == 1) {
        return content[0] == 0;
    }
    return (content[len - 1] % (1U << content[0])) == 0;
}

// X.690 section 8.3.2: the first nine bits are not all 0 and not all 1.
static int integer_rule(const uint8_t *content, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (len == 1) {
        return 1;
    }
    unsigned nine = ((unsigned)content[0] << 1) | (content[1] >> 7);
    return nine != 0 && nine != 0x1ff;
}

static int time_rule(const uint8_t *content, size_t len, int generalized) {
    int len_ok = generalized ? len >= 15 : len == 13;
    return len_ok && content[len - 1] == 'Z';
}

// x509_fields_text.c's call, which no tag of this harness reaches.
int ch_x509_character_next(uint8_t tag, ch_x509_range *rest, uint32_t *character) {
    (void)tag;
    (void)rest;
    (void)character;
    __CPROVER_assert(0, "no tag of this harness reads characters");
    return 0;
}

static int primitive_rule(uint8_t number, const uint8_t *content, size_t len) {
    switch (number) {
    case 0:
        return 0;
    case 1:
        return len == 1 && (content[0] == 0x00 || content[0] == 0xff);
    case 2:
    case 10:
        return integer_rule(content, len);
    case 3:
        return bit_string_rule(content, len);
    case 5:
        return len == 0;
    case 6:
    case 13:
        return object_identifier_rule(content, len);
    case 23:
        return time_rule(content, len, 0);
    case 24:
        return time_rule(content, len, 1);
    default:
        return 1;
    }
}

static int value_rule(uint8_t tag, const uint8_t *content, size_t len) {
    if ((tag & CLASS_MASK) != 0) {
        return 1;
    }
    uint8_t number = tag & NUMBER_MASK;
    int list = number == 8 || number == 11 || number == 16 || number == 17 || number == 29;
    if ((tag & CONSTRUCTED) != 0) {
        return list;
    }
    return !list && primitive_rule(number, content, len);
}

int main(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= CONTENT_MAX);
    uint8_t *content = malloc(len);
    __CPROVER_assume(content != NULL);
    fill_nondet(content, len);
    uint8_t tag = nondet_u8();
    __CPROVER_assume(tag != UTF8_STRING && tag != UNIVERSAL_STRING && tag != BMP_STRING);

    int oid = x509_object_identifier_ok(content, len);
    int bits = x509_bit_string_ok(content, len);
    int value = x509_value_ok(tag, content, len);

    __CPROVER_assert(oid == object_identifier_rule(content, len),
                     "an OBJECT IDENTIFIER is taken by X.690's rule alone");
    __CPROVER_assert(bits == bit_string_rule(content, len),
                     "a BIT STRING is taken by X.690's rule alone");
    __CPROVER_assert(value == value_rule(tag, content, len),
                     "a value is taken by its type's rule alone");
    __CPROVER_assert(len != 0 || (oid == 0 && bits == 0),
                     "an OBJECT IDENTIFIER and a BIT STRING of no byte are refused");
    free(content);
    return 0;
}
