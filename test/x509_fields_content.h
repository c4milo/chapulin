// The DER rules that x509_fields_content.c holds each value to, through
// the calls that give a value: an attribute's value of each universal
// type, an algorithm's parameters, the unique identifiers, and each
// OBJECT IDENTIFIER a reader gives. Included by test/x509_fields_shapes.h
// after test/x509_fields_lists.h, whose shapes and list readers it uses.
#ifndef CH_TEST_X509_FIELDS_CONTENT_H
#define CH_TEST_X509_FIELDS_CONTENT_H

// One value: its tag, its content, and whether DER writes it.
typedef struct {
    uint8_t tag;
    uint8_t content[18];
    size_t len;
    int ok;
} value_case;

// The answer of ch_x509_attribute_next for an attribute whose value is
// the case's. An attribute holds the value of any type (RFC 5280 section
// 4.1.2.4), so each rule shows there.
static int attribute_answer(const value_case *v) {
    uint8_t list[2 + 3 + 2 + sizeof v->content];
    size_t value_len = 2 + v->len;
    list[0] = 0x30;
    list[1] = (uint8_t)(3 + value_len);
    list[2] = 0x06;
    list[3] = 0x01;
    list[4] = 0x2a;
    list[5] = v->tag;
    list[6] = (uint8_t)v->len;
    memcpy(list + 7, v->content, v->len);
    return answer(next_attribute, list, 7 + v->len);
}

// Each type with a rule: the values DER writes, and one or more it does
// not, each at the rule's edge.
static const value_case simple_values[] = {
    {0x01, {0xff},             1, 1}, // BOOLEAN
    {0x01, {0x00},             1, 1},
    {0x01, {0x01},             1, 0}, // DER writes TRUE as 0xff
    {0x01, {0},                0, 0},
    {0x01, {0xff, 0xff},       2, 0},
    {0x02, {0x00},             1, 1}, // INTEGER
    {0x02, {0x00, 0x80},       2, 1},
    {0x02, {0},                0, 0},
    {0x02, {0x00, 0x01},       2, 0}, // a zero byte the value does not need
    {0x02, {0xff, 0x80},       2, 0}, // an 0xff byte the value does not need
    {0x0a, {0x05},             1, 1}, // ENUMERATED
    {0x0a, {0x00, 0x05},       2, 0},
    {0x03, {0x00},             1, 1}, // BIT STRING
    {0x03, {0x07, 0x80},       2, 1},
    {0x03, {0x00, 0xff},       2, 1},
    {0x03, {0},                0, 0}, // no count of unused bits
    {0x03, {0x01},             1, 0}, // unused bits and no byte
    {0x03, {0x08, 0x00},       2, 0}, // more than 7 unused bits
    {0x03, {0x07, 0x81},       2, 0}, // an unused bit set
    {0x03, {0x01, 0x01},       2, 0},
    {0x05, {0},                0, 1}, // NULL
    {0x05, {0x00},             1, 0},
    {0x06, {0x2a},             1, 1}, // OBJECT IDENTIFIER
    {0x06, {0x2a, 0x81, 0x01}, 3, 1},
    {0x06, {0},                0, 0},
    {0x06, {0x80, 0x01},       2, 0}, // a subidentifier that starts with padding
    {0x06, {0x2a, 0x80, 0x01}, 3, 0},
    {0x06, {0x2a, 0x81},       2, 0}, // a subidentifier cut short
    {0x0d, {0x05},             1, 1}, // RELATIVE-OID
    {0x0d, {0x85},             1, 0},
    {0x04, {0xff},             1, 1}, // OCTET STRING: no rule here
    {0x13, {0xff},             1, 1}, // PrintableString: no alphabet here
    {0x00, {0},                0, 0}, // end-of-contents
};

// The times, and the three string types whose characters take more than
// one byte.
static const value_case text_values[] = {
    {0x17, "260101000000Z",          13, 1}, // UTCTime
    {0x17, "2601010000Z",            11, 0},
    {0x17, "2601010000000",          13, 0},
    {0x18, "20600101000000Z",        15, 1}, // GeneralizedTime
    {0x18, "20600101000000.5Z",      17, 1},
    {0x18, "206001010000Z",          13, 0},
    {0x18, "206001010000000",        15, 0},
    {0x0c, {0},                      0,  1}, // UTF8String
    {0x0c, {0xc3, 0xa9},             2,  1},
    {0x0c, {0xc3},                   1,  0}, // a character cut short
    {0x0c, {0xc0, 0x80},             2,  0}, // not the shortest form
    {0x0c, {0xed, 0xa0, 0x80},       3,  0}, // a surrogate
    {0x1e, {0x00, 0x61},             2,  1}, // BMPString
    {0x1e, {0x00},                   1,  0},
    {0x1e, {0xd8, 0x00},             2,  0},
    {0x1c, {0x00, 0x00, 0x00, 0x61}, 4,  1}, // UniversalString
    {0x1c, {0x00, 0x00, 0x61},       3,  0},
    {0x1c, {0x00, 0x11, 0x00, 0x00}, 4,  0}, // above 0x10ffff
};

// The form of each tag: DER writes SEQUENCE and SET constructed, every
// other universal type primitive, and takes any form of a tag of another
// class.
static const value_case formed_values[] = {
    {0x30, {0},                0, 1},
    {0x31, {0},                0, 1},
    {0x10, {0},                0, 0}, // a SEQUENCE written primitive
    {0x24, {0},                0, 0}, // an OCTET STRING written constructed
    {0x2c, {0},                0, 0}, // a UTF8String written constructed
    {0x21, {0x01, 0x01, 0xff}, 3, 0}, // a BOOLEAN written constructed
    {0xa0, {0},                0, 1},
    {0x80, {0xff},             1, 1},
    {0x41, {0},                0, 1},
};

static void values_of_table_hold(const value_case *cases, size_t count) {
    for (size_t i = 0; i < count; i++) {
        int want = cases[i].ok ? 1 : CH_EPROTO;
        CHECK(attribute_answer(&cases[i]) == want);
    }
}

// An algorithm's parameters take the same rules as an attribute's value,
// and its OBJECT IDENTIFIER the rule of every other.
static void algorithm_contents_hold(void) {
    static const uint8_t boolean_one[] = {0x30, 0x06, 0x06, 0x01, 0x2a, 0x01, 0x01, 0x01};
    static const uint8_t null_with_a_byte[] = {0x30, 0x06, 0x06, 0x01, 0x2a, 0x05, 0x01, 0x00};
    static const uint8_t padded_type[] = {0x30, 0x04, 0x06, 0x02, 0x80, 0x01};
    static const uint8_t cut_type[] = {0x30, 0x04, 0x06, 0x02, 0x2a, 0x81};
    static const uint8_t long_type[] = {0x30, 0x05, 0x06, 0x03, 0x2a, 0x81, 0x01};
    const part refused[] = {PART(boolean_one), PART(null_with_a_byte), PART(padded_type),
                            PART(cut_type)};
    shape s = shape_least();
    ch_x509_fields f;
    for (size_t i = 0; i < COUNT(refused); i++) {
        s.algorithm = s.outer_algorithm = refused[i];
        CHECK(reads(&s, &f) == CH_EPROTO);
    }
    s.algorithm = s.outer_algorithm = (part)PART(long_type);
    CHECK(reads(&s, &f) == CH_OK && f.signature_algorithm.len == 3);
}

// Each unique identifier is a BIT STRING in DER.
static void unique_ids_hold(void) {
    static const uint8_t no_bit[] = {0x81, 0x01, 0x00};
    static const uint8_t seven_unused[] = {0x82, 0x02, 0x07, 0x80};
    static const uint8_t eight_unused[] = {0x81, 0x02, 0x08, 0x00};
    static const uint8_t unused_bit_set[] = {0x81, 0x02, 0x01, 0xab};
    static const uint8_t no_count[] = {0x82, 0x00};
    shape s = shape_least();
    ch_x509_fields f;
    s.version = (part)PART(version_2);
    s.tail = (part)PART(no_bit);
    CHECK(reads(&s, &f) == CH_OK);
    s.tail = (part)PART(seven_unused);
    CHECK(reads(&s, &f) == CH_OK);
    s.tail = (part)PART(eight_unused);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.tail = (part)PART(unused_bit_set);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.tail = (part)PART(no_count);
    CHECK(reads(&s, &f) == CH_EPROTO);
}

// The OBJECT IDENTIFIERs of an extendedKeyUsage and of a registeredID.
static void listed_identifiers_hold(void) {
    static const uint8_t object[] = {0x06, 0x03, 0x2a, 0x81, 0x01};
    static const uint8_t padded_object[] = {0x06, 0x02, 0x80, 0x01};
    static const uint8_t cut_object[] = {0x06, 0x02, 0x2a, 0x81};
    static const uint8_t registered[] = {CH_X509_GENERAL_NAME_REGISTERED_ID, 0x03, 0x2a, 0x81,
                                         0x01};
    static const uint8_t padded_registered[] = {CH_X509_GENERAL_NAME_REGISTERED_ID, 0x02, 0x80,
                                                0x01};
    static const uint8_t cut_registered[] = {CH_X509_GENERAL_NAME_REGISTERED_ID, 0x01, 0x81};
    CHECK(ANSWER(next_object, object) == 1);
    CHECK(ANSWER(next_object, padded_object) == CH_EPROTO);
    CHECK(ANSWER(next_object, cut_object) == CH_EPROTO);
    CHECK(ANSWER(next_general_name, registered) == 1);
    CHECK(ANSWER(next_general_name, padded_registered) == CH_EPROTO);
    CHECK(ANSWER(next_general_name, cut_registered) == CH_EPROTO);
}

static void contents_hold(void) {
    values_of_table_hold(simple_values, COUNT(simple_values));
    values_of_table_hold(text_values, COUNT(text_values));
    values_of_table_hold(formed_values, COUNT(formed_values));
    algorithm_contents_hold();
    unique_ids_hold();
    listed_identifiers_hold();
}

#endif
