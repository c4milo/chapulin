// X.690's content rules for the values the readers of x509_fields.h give.
// Contract in x509_fields_content.h. This is a certificate file (INV-5),
// as x509_fields.c is: it reads bytes that a reader of that file gave, and
// returns no verdict about a certificate. Outside a TRUST=webpki build it
// holds nothing, and x509_fields.h's includes keep the unit from being
// empty.
#include "x509_fields_content.h"

#include "x509_fields.h"
#include "x509_fields_read.h"

#ifdef CH_TRUST_WEBPKI

// The parts of a tag byte (X.690 section 8.1.2): its class, its form and
// its number. A tag number of 31 or more takes more bytes, and the
// readers refuse it before they call this file.
#define TAG_CLASS_MASK 0xc0
#define TAG_CONSTRUCTED 0x20
#define TAG_NUMBER_MASK 0x1f

// The universal tag numbers this file holds to a rule (X.680 section
// 8.4).
#define NUMBER_END_OF_CONTENTS 0
#define NUMBER_BOOLEAN 1
#define NUMBER_INTEGER 2
#define NUMBER_BIT_STRING 3
#define NUMBER_NULL 5
#define NUMBER_OBJECT_IDENTIFIER 6
#define NUMBER_EXTERNAL 8
#define NUMBER_ENUMERATED 10
#define NUMBER_EMBEDDED_PDV 11
#define NUMBER_UTF8_STRING 12
#define NUMBER_RELATIVE_OID 13
#define NUMBER_SEQUENCE 16
#define NUMBER_SET 17
#define NUMBER_UTC_TIME 23
#define NUMBER_GENERALIZED_TIME 24
#define NUMBER_UNIVERSAL_STRING 28
#define NUMBER_CHARACTER_STRING 29
#define NUMBER_BMP_STRING 30

// A BOOLEAN's one byte, which DER writes as 0x00 or 0xff (X.690 section
// 11.1).
#define BOOLEAN_FALSE 0x00
#define BOOLEAN_TRUE 0xff
// The most unused bits a BIT STRING's first byte counts (X.690 section
// 8.6.2.2).
#define BIT_STRING_UNUSED_MAX 7
// A subidentifier's byte with more bytes after it, and the byte that
// would start a subidentifier with a needless 0 (X.690 section 8.19.2).
#define SUBIDENTIFIER_MORE 0x80
#define SUBIDENTIFIER_PADDING 0x80
// The top bit of a byte, which is the sign bit of an INTEGER's first
// byte.
#define BYTE_TOP_BIT 0x80
// The characters of a UTCTime, "YYMMDDHHMMSSZ", and the least of a
// GeneralizedTime, "YYYYMMDDHHMMSSZ" (X.690 sections 11.7 and 11.8).
#define UTC_TIME_LEN 13
#define GENERALIZED_TIME_LEN_MIN 15
#define TIME_ZONE_UTC 'Z'

int x509_object_identifier_ok(const uint8_t *content, size_t len) {
    int at_start = 1;
    for (size_t i = 0; i < len; i++) {
        if (at_start && content[i] == SUBIDENTIFIER_PADDING) {
            return 0;
        }
        at_start = (content[i] & SUBIDENTIFIER_MORE) == 0;
    }
    // A set high bit on the last byte leaves a subidentifier cut.
    return len != 0 && at_start;
}

int x509_bit_string_ok(const uint8_t *content, size_t len) {
    if (len == 0 || content[0] > BIT_STRING_UNUSED_MAX) {
        return 0;
    }
    uint8_t unused_mask = (uint8_t)((1U << content[0]) - 1U);
    if (len == 1) {
        return content[0] == 0;
    }
    return (content[len - 1] & unused_mask) == 0;
}

// An INTEGER's or an ENUMERATED's content: one byte or more, in its
// shortest form, whose first nine bits are not all 0 and not all 1
// (X.690 sections 8.3.2 and 8.4). x509_fields.c holds a serial number to
// the same rule.
static int integer_ok(const uint8_t *content, size_t len) {
    if (len < 2) {
        return len == 1;
    }
    int next_top_bit = (content[1] & BYTE_TOP_BIT) != 0;
    return !(content[0] == 0x00 && !next_top_bit) && !(content[0] == 0xff && next_top_bit);
}

// Whether a string's characters each take the one encoding its type
// gives them: ch_x509_character_next reads every byte. Each character
// takes one byte or more, so len + 1 calls read the string to its end.
static int characters_ok(uint8_t tag, const uint8_t *content, size_t len) {
    if (len == 0) {
        return 1;
    }
    ch_x509_range rest = {content, len};
    uint32_t character = 0;
    int rc = 1;
    for (size_t calls = 0; calls <= len && rc == 1; calls++) {
        rc = x509_character_next(tag, &rest, &character);
    }
    return rc == 0;
}

// The types DER writes in the constructed form, and only in it: the four
// whose values are lists, and CHARACTER STRING (X.690 sections 8.9.1,
// 8.11.1, 8.17, 8.18 and 8.24). DER writes every other type, the string
// types among them, in the primitive form (X.690 section 10.2).
static int constructed_only(uint8_t number) {
    return number == NUMBER_EXTERNAL || number == NUMBER_EMBEDDED_PDV ||
           number == NUMBER_SEQUENCE || number == NUMBER_SET || number == NUMBER_CHARACTER_STRING;
}

// The content of a primitive universal value of a type this file holds
// to a rule. Every other type's content is the caller's to read.
static int primitive_ok(uint8_t number, const uint8_t *content, size_t len) {
    switch (number) {
    case NUMBER_END_OF_CONTENTS:
        // X.690 section 8.1.5: it ends an indefinite length, which DER
        // never writes.
        return 0;
    case NUMBER_BOOLEAN:
        // X.690 sections 8.2.1 and 11.1.
        return len == 1 && (content[0] == BOOLEAN_FALSE || content[0] == BOOLEAN_TRUE);
    case NUMBER_INTEGER:
    case NUMBER_ENUMERATED:
        return integer_ok(content, len);
    case NUMBER_BIT_STRING:
        return x509_bit_string_ok(content, len);
    case NUMBER_NULL:
        return len == 0; // X.690 section 8.8.2
    case NUMBER_OBJECT_IDENTIFIER:
    case NUMBER_RELATIVE_OID:
        // X.690 sections 8.19.2 and 8.20.2 give both the same rule.
        return x509_object_identifier_ok(content, len);
    case NUMBER_UTC_TIME:
        // X.690 section 11.8: "YYMMDDHHMMSSZ".
        return len == UTC_TIME_LEN && content[len - 1] == TIME_ZONE_UTC;
    case NUMBER_GENERALIZED_TIME:
        // X.690 section 11.7: the seconds, then a fraction or none, then
        // "Z".
        return len >= GENERALIZED_TIME_LEN_MIN && content[len - 1] == TIME_ZONE_UTC;
    case NUMBER_UTF8_STRING:
    case NUMBER_UNIVERSAL_STRING:
    case NUMBER_BMP_STRING:
        return characters_ok((uint8_t)number, content, len);
    default:
        return 1;
    }
}

int x509_value_ok(uint8_t tag, const uint8_t *content, size_t len) {
    if ((tag & TAG_CLASS_MASK) != 0) {
        return 1;
    }
    uint8_t number = tag & TAG_NUMBER_MASK;
    int constructed = (tag & TAG_CONSTRUCTED) != 0;
    if (constructed != constructed_only(number)) {
        return 0; // X.690 section 10.2, and the sections constructed_only names
    }
    return constructed || primitive_ok(number, content, len);
}

#endif
