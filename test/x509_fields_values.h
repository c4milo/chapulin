// The three readers of x509_fields.h that read extensions' values:
// ch_x509_object_next over a list of identifiers,
// ch_x509_basic_constraints_read and ch_x509_key_usage_read, on values
// built by hand, and every refusal the header states. A refusal writes
// nothing. Every KeyUsage the reader takes is the one encoding DER gives
// its bits, which this file writes itself. Included by
// test/x509_fields_test.c.
#ifndef CH_TEST_X509_FIELDS_VALUES_H
#define CH_TEST_X509_FIELDS_VALUES_H

// What a call writes where it writes nothing: a mark to compare with.
#define VALUE_MARK 0xa5

static ch_x509_basic_constraints constraints_of(const uint8_t *bytes, size_t len, int *result) {
    ch_x509_range value = {bytes, len};
    ch_x509_basic_constraints read;
    memset(&read, VALUE_MARK, sizeof read);
    *result = ch_x509_basic_constraints_read(&value, &read);
    return read;
}
#define CONSTRAINTS(array, result) constraints_of((array), sizeof(array), (result))

// Whether the call refuses the value and writes nothing. The call writes
// into this frame's struct, so its padding is compared too.
static int constraints_refused(const uint8_t *bytes, size_t len) {
    ch_x509_range value = {bytes, len};
    ch_x509_basic_constraints read;
    ch_x509_basic_constraints mark;
    memset(&read, VALUE_MARK, sizeof read);
    memset(&mark, VALUE_MARK, sizeof mark);
    int result = ch_x509_basic_constraints_read(&value, &read);
    return result == CH_EPROTO && memcmp(&read, &mark, sizeof read) == 0;
}
#define CONSTRAINTS_REFUSED(array) constraints_refused((array), sizeof(array))

static void basic_constraints_hold(void) {
    static const uint8_t empty[] = {0x30, 0x00};
    static const uint8_t ca[] = {0x30, 0x03, 0x01, 0x01, 0xff};
    static const uint8_t ca_path_3[] = {0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x03};
    static const uint8_t path_without_ca[] = {0x30, 0x03, 0x02, 0x01, 0x05};
    static const uint8_t path_128[] = {0x30, 0x07, 0x01, 0x01, 0xff, 0x02, 0x02, 0x00, 0x80};
    int result = 0;
    ch_x509_basic_constraints read = CONSTRAINTS(empty, &result);
    CHECK(result == CH_OK && read.ca == 0 && read.path_len.len == 0);
    read = CONSTRAINTS(ca, &result);
    CHECK(result == CH_OK && read.ca == 1 && read.path_len.len == 0);
    read = CONSTRAINTS(ca_path_3, &result);
    CHECK(result == CH_OK && read.ca == 1 && read.path_len.len == 1 &&
          read.path_len.bytes == ca_path_3 + 7);
    read = CONSTRAINTS(path_without_ca, &result);
    CHECK(result == CH_OK && read.ca == 0 && read.path_len.len == 1 &&
          read.path_len.bytes[0] == 0x05);
    read = CONSTRAINTS(path_128, &result);
    CHECK(result == CH_OK && read.path_len.len == 2 && read.path_len.bytes == path_128 + 7);

    static const uint8_t false_written[] = {0x30, 0x03, 0x01, 0x01, 0x00};
    static const uint8_t true_not_ff[] = {0x30, 0x03, 0x01, 0x01, 0x01};
    static const uint8_t negative[] = {0x30, 0x03, 0x02, 0x01, 0xff};
    static const uint8_t not_shortest[] = {0x30, 0x04, 0x02, 0x02, 0x00, 0x05};
    static const uint8_t empty_integer[] = {0x30, 0x02, 0x02, 0x00};
    static const uint8_t byte_in_sequence[] = {0x30, 0x04, 0x01, 0x01, 0xff, 0x00};
    static const uint8_t byte_after_sequence[] = {0x30, 0x00, 0x00};
    static const uint8_t a_set[] = {0x31, 0x00};
    static const uint8_t ca_after_path[] = {0x30, 0x06, 0x02, 0x01, 0x03, 0x01, 0x01, 0xff};
    static const uint8_t cut[] = {0x30, 0x03, 0x01, 0x01};
    CHECK(CONSTRAINTS_REFUSED(false_written));
    CHECK(CONSTRAINTS_REFUSED(true_not_ff));
    CHECK(CONSTRAINTS_REFUSED(negative));
    CHECK(CONSTRAINTS_REFUSED(not_shortest));
    CHECK(CONSTRAINTS_REFUSED(empty_integer));
    CHECK(CONSTRAINTS_REFUSED(byte_in_sequence));
    CHECK(CONSTRAINTS_REFUSED(byte_after_sequence));
    CHECK(CONSTRAINTS_REFUSED(a_set));
    CHECK(CONSTRAINTS_REFUSED(ca_after_path));
    CHECK(CONSTRAINTS_REFUSED(cut));
    CHECK(constraints_refused(empty, 0));

    ch_x509_range value = {ca, sizeof ca};
    ch_x509_range no_pointer = {NULL, 2};
    CHECK(ch_x509_basic_constraints_read(NULL, &read) == CH_EINVAL);
    CHECK(ch_x509_basic_constraints_read(&no_pointer, &read) == CH_EINVAL);
    CHECK(ch_x509_basic_constraints_read(&value, NULL) == CH_EINVAL);
}

// The one DER encoding of a KeyUsage whose bits are mask: a BIT STRING
// whose last bit is the highest bit set (X.690 section 11.2). Returns its
// length, 3 to 5 bytes.
static size_t key_usage_encode(uint16_t mask, uint8_t out[5]) {
    out[0] = 0x03;
    if (mask == 0) {
        out[1] = 0x01;
        out[2] = 0x00;
        return 3;
    }
    unsigned highest = 0;
    for (unsigned i = 0; i < 16; i++) {
        if (((mask >> i) & 1U) != 0) {
            highest = i;
        }
    }
    size_t data_len = highest / 8 + 1;
    out[1] = (uint8_t)(1 + data_len);
    out[2] = (uint8_t)(7 - highest % 8);
    for (size_t k = 0; k < data_len; k++) {
        uint8_t byte = 0;
        for (unsigned j = 0; j < 8; j++) {
            if (((mask >> (8 * k + j)) & 1U) != 0) {
                byte = (uint8_t)(byte | (0x80U >> j));
            }
        }
        out[3 + k] = byte;
    }
    return 2 + 1 + data_len;
}

// The reader's answer for one value. A refusal writes nothing.
static int key_usage_of(const uint8_t *bytes, size_t len, uint16_t *bits) {
    ch_x509_range value = {bytes, len};
    *bits = 0xa5a5;
    int result = ch_x509_key_usage_read(&value, bits);
    if (result != CH_OK) {
        CHECK(*bits == 0xa5a5);
    }
    return result;
}
#define KEY_USAGE(array, bits) key_usage_of((array), sizeof(array), (bits))

// Every mask of the nine named bits reads back from its encoding.
static void key_usage_masks_hold(void) {
    for (uint16_t mask = 0; mask < 0x200; mask++) {
        uint8_t der[5];
        size_t len = key_usage_encode(mask, der);
        uint16_t bits = 0;
        CHECK(key_usage_of(der, len, &bits) == CH_OK && bits == mask);
    }
}

// Every BIT STRING of one or two data bytes, and of two with any count
// of unused bits, is taken exactly when it is the encoding of the mask
// the reader gives.
static void key_usage_strings_hold(void) {
    for (unsigned unused = 0; unused < 256; unused++) {
        for (unsigned first = 0; first < 256; first++) {
            const uint8_t one[] = {0x03, 0x02, (uint8_t)unused, (uint8_t)first};
            uint16_t bits = 0;
            if (KEY_USAGE(one, &bits) == CH_OK) {
                uint8_t der[5];
                CHECK(key_usage_encode(bits, der) == sizeof one &&
                      memcmp(der, one, sizeof one) == 0);
            }
            for (unsigned second = 0; unused < 9 && second < 256; second++) {
                const uint8_t two[] = {0x03, 0x03, (uint8_t)unused, (uint8_t)first,
                                       (uint8_t)second};
                if (KEY_USAGE(two, &bits) == CH_OK) {
                    uint8_t der[5];
                    CHECK(key_usage_encode(bits, der) == sizeof two &&
                          memcmp(der, two, sizeof two) == 0);
                }
            }
        }
    }
}

static void key_usage_holds(void) {
    static const uint8_t none[] = {0x03, 0x01, 0x00};
    static const uint8_t signature_and_encipherment[] = {0x03, 0x02, 0x05, 0xa0};
    static const uint8_t decipher_only[] = {0x03, 0x03, 0x07, 0x00, 0x80};
    static const uint8_t all_nine[] = {0x03, 0x03, 0x07, 0xff, 0x80};
    uint16_t bits = 0;
    CHECK(KEY_USAGE(none, &bits) == CH_OK && bits == 0);
    CHECK(KEY_USAGE(signature_and_encipherment, &bits) == CH_OK &&
          bits == (CH_X509_KEY_USAGE_DIGITAL_SIGNATURE | CH_X509_KEY_USAGE_KEY_ENCIPHERMENT));
    CHECK(KEY_USAGE(decipher_only, &bits) == CH_OK && bits == CH_X509_KEY_USAGE_DECIPHER_ONLY);
    CHECK(KEY_USAGE(all_nine, &bits) == CH_OK && bits == 0x1ff);

    static const uint8_t none_with_unused[] = {0x03, 0x01, 0x01};
    static const uint8_t eight_unused[] = {0x03, 0x02, 0x08, 0x80};
    static const uint8_t trailing_zero[] = {0x03, 0x02, 0x00, 0x80};
    static const uint8_t unused_bit_set[] = {0x03, 0x02, 0x07, 0x81};
    static const uint8_t past_decipher_only[] = {0x03, 0x03, 0x06, 0x00, 0xc0};
    static const uint8_t three_bytes[] = {0x03, 0x04, 0x07, 0x00, 0x00, 0x80};
    static const uint8_t no_count[] = {0x03, 0x00};
    static const uint8_t an_octet_string[] = {0x04, 0x02, 0x07, 0x80};
    static const uint8_t byte_after[] = {0x03, 0x02, 0x07, 0x80, 0x00};
    static const uint8_t cut[] = {0x03, 0x02, 0x07};
    CHECK(KEY_USAGE(none_with_unused, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(eight_unused, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(trailing_zero, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(unused_bit_set, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(past_decipher_only, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(three_bytes, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(no_count, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(an_octet_string, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(byte_after, &bits) == CH_EPROTO);
    CHECK(KEY_USAGE(cut, &bits) == CH_EPROTO);
    CHECK(key_usage_of(none, 0, &bits) == CH_EPROTO);

    ch_x509_range value = {none, sizeof none};
    ch_x509_range no_pointer = {NULL, 3};
    CHECK(ch_x509_key_usage_read(NULL, &bits) == CH_EINVAL);
    CHECK(ch_x509_key_usage_read(&no_pointer, &bits) == CH_EINVAL);
    CHECK(ch_x509_key_usage_read(&value, NULL) == CH_EINVAL);
    key_usage_masks_hold();
    key_usage_strings_hold();
}

static void objects_hold(void) {
    static const uint8_t two[] = {0x06, 0x01, 0x2a, 0x06, 0x03, 0x2b, 0x06, 0x01};
    static const uint8_t empty_identifier[] = {0x06, 0x00};
    static const uint8_t an_octet_string[] = {0x04, 0x01, 0x2a};
    static const uint8_t cut[] = {0x06, 0x02, 0x2a};
    ch_x509_range rest = {two, sizeof two};
    ch_x509_range oid;
    CHECK(ch_x509_object_next(&rest, &oid) == 1);
    CHECK(oid.bytes == two + 2 && oid.len == 1 && rest.bytes == two + 3 && rest.len == 5);
    CHECK(ch_x509_object_next(&rest, &oid) == 1);
    CHECK(oid.bytes == two + 5 && oid.len == 3 && rest.len == 0);
    CHECK(ch_x509_object_next(&rest, &oid) == 0);
    CHECK(ANSWER(next_object, empty_identifier) == CH_EPROTO);
    CHECK(ANSWER(next_object, an_octet_string) == CH_EPROTO);
    CHECK(ANSWER(next_object, cut) == CH_EPROTO);
}

static void values_hold(void) {
    basic_constraints_hold();
    key_usage_holds();
    objects_hold();
}

#endif
