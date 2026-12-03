// The six calls of x509_fields.h that open a SEQUENCE or take one item
// off a list, on lists built by hand: each answer of each call, and the
// rule they share, that a refusal leaves the list as it was. Included by
// test/x509_fields_shapes.h.
#ifndef CH_TEST_X509_FIELDS_LISTS_H
#define CH_TEST_X509_FIELDS_LISTS_H

// One call of a list reader, through one signature, so one function
// checks the answers they share.
typedef int (*list_reader)(ch_x509_range *rest);

static int next_name(ch_x509_range *rest) {
    ch_x509_range attributes;
    return ch_x509_name_next(rest, &attributes);
}
static int next_attribute(ch_x509_range *rest) {
    ch_x509_attribute attribute;
    return ch_x509_attribute_next(rest, &attribute);
}
static int next_extension(ch_x509_range *rest) {
    ch_x509_extension extension;
    return ch_x509_extension_next(rest, &extension);
}
static int next_general_name(ch_x509_range *rest) {
    ch_x509_general_name name;
    return ch_x509_general_name_next(rest, &name);
}
static int next_object(ch_x509_range *rest) {
    ch_x509_range oid;
    return ch_x509_object_next(rest, &oid);
}

// The call's answer for a list, and that a list it did not take an item
// off is as it was.
static int answer(list_reader next, const uint8_t *bytes, size_t len) {
    ch_x509_range rest = {bytes, len};
    int got = next(&rest);
    if (got != 1) {
        CHECK(rest.bytes == bytes && rest.len == len);
    } else {
        CHECK(rest.len < len && rest.bytes + rest.len == bytes + len);
    }
    return got;
}
#define ANSWER(next, array) answer((next), (array), sizeof(array))

// What every list reader does with no list and with a list of no byte.
static void empty_lists_hold(void) {
    static const list_reader readers[] = {next_name, next_attribute, next_extension,
                                          next_general_name, next_object};
    static const uint8_t byte[1] = {0x30};
    for (size_t i = 0; i < COUNT(readers); i++) {
        ch_x509_range no_pointer = {NULL, 3};
        ch_x509_range no_bytes = {NULL, 0};
        CHECK(readers[i](NULL) == CH_EINVAL);
        CHECK(readers[i](&no_pointer) == CH_EINVAL);
        CHECK(readers[i](&no_bytes) == 0);
        CHECK(answer(readers[i], byte, 0) == 0);
        CHECK(answer(readers[i], byte, 1) == CH_EPROTO); // a tag and no length
    }
    ch_x509_range rest = {byte, 1};
    CHECK(ch_x509_name_next(&rest, NULL) == CH_EINVAL);
    CHECK(ch_x509_attribute_next(&rest, NULL) == CH_EINVAL);
    CHECK(ch_x509_extension_next(&rest, NULL) == CH_EINVAL);
    CHECK(ch_x509_general_name_next(&rest, NULL) == CH_EINVAL);
    CHECK(ch_x509_object_next(&rest, NULL) == CH_EINVAL);
}

static void names_hold(void) {
    static const uint8_t two_sets[] = {0x31, 0x02, 0x05, 0x00, 0x31, 0x01, 0x07};
    static const uint8_t empty_set[] = {0x31, 0x00};
    static const uint8_t a_sequence[] = {0x30, 0x02, 0x05, 0x00};
    static const uint8_t set_past_the_list[] = {0x31, 0x03, 0x05, 0x00};
    ch_x509_range rest = {two_sets, sizeof two_sets};
    ch_x509_range attributes;
    CHECK(ch_x509_name_next(&rest, &attributes) == 1);
    CHECK(attributes.bytes == two_sets + 2 && attributes.len == 2 && rest.bytes == two_sets + 4);
    CHECK(ch_x509_name_next(&rest, &attributes) == 1);
    CHECK(attributes.bytes == two_sets + 6 && attributes.len == 1 && rest.len == 0);
    CHECK(ch_x509_name_next(&rest, &attributes) == 0);
    // A RelativeDistinguishedName holds one attribute or more.
    CHECK(ANSWER(next_name, empty_set) == CH_EPROTO);
    CHECK(ANSWER(next_name, a_sequence) == CH_EPROTO);
    CHECK(ANSWER(next_name, set_past_the_list) == CH_EPROTO);
}

static void attributes_hold(void) {
    static const uint8_t two[] = {0x30, 0x06, 0x06, 0x01, 0x2a, 0x0c, 0x01, 'a',
                                  0x30, 0x05, 0x06, 0x01, 0x2b, 0x13, 0x00};
    static const uint8_t a_byte_after_the_value[] = {0x30, 0x06, 0x06, 0x01,
                                                     0x2a, 0x0c, 0x00, 0x00};
    static const uint8_t no_value[] = {0x30, 0x03, 0x06, 0x01, 0x2a};
    static const uint8_t no_type[] = {0x30, 0x04, 0x06, 0x00, 0x0c, 0x00};
    static const uint8_t long_tag[] = {0x30, 0x06, 0x06, 0x01, 0x2a, 0x1f, 0x01, 0x00};
    static const uint8_t a_set[] = {0x31, 0x05, 0x06, 0x01, 0x2a, 0x0c, 0x00};
    ch_x509_range rest = {two, sizeof two};
    ch_x509_attribute attribute;
    CHECK(ch_x509_attribute_next(&rest, &attribute) == 1);
    CHECK(attribute.type.len == 1 && attribute.type.bytes[0] == 0x2a);
    CHECK(attribute.value_tag == 0x0c && attribute.value.len == 1 &&
          attribute.value.bytes[0] == 'a');
    CHECK(ch_x509_attribute_next(&rest, &attribute) == 1);
    CHECK(attribute.type.bytes[0] == 0x2b && attribute.value_tag == 0x13);
    CHECK(attribute.value.len == 0 && rest.len == 0);
    CHECK(ch_x509_attribute_next(&rest, &attribute) == 0);
    CHECK(ANSWER(next_attribute, a_byte_after_the_value) == CH_EPROTO);
    CHECK(ANSWER(next_attribute, no_value) == CH_EPROTO);
    CHECK(ANSWER(next_attribute, no_type) == CH_EPROTO);
    CHECK(ANSWER(next_attribute, long_tag) == CH_EPROTO);
    CHECK(ANSWER(next_attribute, a_set) == CH_EPROTO);
}

static void extension_lists_hold(void) {
    static const uint8_t critical[] = {0x30, 0x09, 0x06, 0x01, 0x2a, 0x01,
                                       0x01, 0xff, 0x04, 0x01, 0x07};
    // DER writes no default value, so a critical of FALSE is not canonical.
    static const uint8_t written_false[] = {0x30, 0x08, 0x06, 0x01, 0x2a,
                                            0x01, 0x01, 0x00, 0x04, 0x00};
    static const uint8_t no_value[] = {0x30, 0x03, 0x06, 0x01, 0x2a};
    static const uint8_t a_byte_after_the_value[] = {0x30, 0x06, 0x06, 0x01,
                                                     0x2a, 0x04, 0x00, 0x00};
    ch_x509_range rest = {critical, sizeof critical};
    ch_x509_extension extension;
    CHECK(ch_x509_extension_next(&rest, &extension) == 1);
    CHECK(extension.critical == 1 && extension.id.len == 1 && extension.id.bytes[0] == 0x2a);
    CHECK(extension.value.len == 1 && extension.value.bytes[0] == 0x07 && rest.len == 0);
    CHECK(ANSWER(next_extension, written_false) == CH_EPROTO);
    CHECK(ANSWER(next_extension, no_value) == CH_EPROTO);
    CHECK(ANSWER(next_extension, a_byte_after_the_value) == CH_EPROTO);
}

// Each of GeneralName's nine tags is read, and no other tag is: a tag
// number past 8, a name of the wrong form, and a universal tag.
static void general_names_hold(void) {
    static const uint8_t tags[] = {
        CH_X509_GENERAL_NAME_OTHER,         CH_X509_GENERAL_NAME_EMAIL,
        CH_X509_GENERAL_NAME_DNS,           CH_X509_GENERAL_NAME_X400,
        CH_X509_GENERAL_NAME_DIRECTORY,     CH_X509_GENERAL_NAME_EDI_PARTY,
        CH_X509_GENERAL_NAME_URI,           CH_X509_GENERAL_NAME_IP,
        CH_X509_GENERAL_NAME_REGISTERED_ID,
    };
    static const uint8_t refused[] = {0x89, 0xa9, 0x80, 0xa2, 0xa7, 0x30, 0x0c, 0x9f, 0x42};
    for (size_t i = 0; i < COUNT(tags); i++) {
        const uint8_t list[] = {tags[i], 0x02, 'a', 'b', tags[i], 0x00};
        ch_x509_range rest = {list, sizeof list};
        ch_x509_general_name name;
        CHECK(ch_x509_general_name_next(&rest, &name) == 1);
        CHECK(name.tag == tags[i] && name.value.bytes == list + 2 && name.value.len == 2);
        // A registeredID holds an OBJECT IDENTIFIER, of one byte or more.
        int empty_answer = tags[i] == CH_X509_GENERAL_NAME_REGISTERED_ID ? CH_EPROTO : 1;
        CHECK(ch_x509_general_name_next(&rest, &name) == empty_answer);
        CHECK(empty_answer != 1 || (name.value.len == 0 && rest.len == 0));
    }
    for (size_t i = 0; i < COUNT(refused); i++) {
        const uint8_t list[] = {refused[i], 0x01, 'a'};
        CHECK(ANSWER(next_general_name, list) == CH_EPROTO);
    }
    static const uint8_t name_past_the_list[] = {CH_X509_GENERAL_NAME_DNS, 0x02, 'a'};
    CHECK(ANSWER(next_general_name, name_past_the_list) == CH_EPROTO);
}

static void sequences_hold(void) {
    static const uint8_t empty[] = {0x30, 0x00};
    static const uint8_t one[] = {0x30, 0x02, 0x05, 0x00};
    static const uint8_t a_byte_after[] = {0x30, 0x00, 0x00};
    static const uint8_t a_set[] = {0x31, 0x00};
    ch_x509_range tlv = {empty, sizeof empty};
    ch_x509_range content = {NULL, 7};
    CHECK(ch_x509_sequence_open(&tlv, &content) == CH_OK && content.len == 0);
    tlv = (ch_x509_range){one, sizeof one};
    CHECK(ch_x509_sequence_open(&tlv, &content) == CH_OK);
    CHECK(content.bytes == one + 2 && content.len == 2);
    content = (ch_x509_range){NULL, 7};
    tlv = (ch_x509_range){a_byte_after, sizeof a_byte_after};
    CHECK(ch_x509_sequence_open(&tlv, &content) == CH_EPROTO);
    tlv = (ch_x509_range){a_set, sizeof a_set};
    CHECK(ch_x509_sequence_open(&tlv, &content) == CH_EPROTO);
    tlv = (ch_x509_range){one, 0};
    CHECK(ch_x509_sequence_open(&tlv, &content) == CH_EPROTO);
    CHECK(content.bytes == NULL && content.len == 7); // a refusal writes nothing
    tlv = (ch_x509_range){NULL, 0};
    CHECK(ch_x509_sequence_open(&tlv, &content) == CH_EINVAL);
    CHECK(ch_x509_sequence_open(NULL, &content) == CH_EINVAL);
    tlv = (ch_x509_range){one, sizeof one};
    CHECK(ch_x509_sequence_open(&tlv, NULL) == CH_EINVAL);
}

static void lists_hold(void) {
    empty_lists_hold();
    names_hold();
    attributes_hold();
    extension_lists_hold();
    general_names_hold();
    sequences_hold();
}

#endif
