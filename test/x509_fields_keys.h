// The three readers of x509_fields.h that read a certificate's key and
// its key identifiers: ch_x509_public_key_read,
// ch_x509_subject_key_identifier_read and
// ch_x509_authority_key_identifier_read. On each minted certificate they
// must give what `cryptography` read (test/gen_x509_fields_vectors.py).
// On values built by hand they must give each field, and refuse each
// value the header refuses, with nothing written. Included by
// test/x509_fields_test.c.
#ifndef CH_TEST_X509_FIELDS_KEYS_H
#define CH_TEST_X509_FIELDS_KEYS_H

// What a call writes where it writes nothing: a mark to compare with.
#define KEYS_MARK 0x5a

// subjectKeyIdentifier and authorityKeyIdentifier: 2.5.29.14 and
// 2.5.29.35 (RFC 5280 sections 4.2.1.2 and 4.2.1.1).
static const uint8_t subject_key_identifier_id[] = {0x55, 0x1d, 0x0e};
static const uint8_t authority_key_identifier_id[] = {0x55, 0x1d, 0x23};

static int extension_is(const ch_x509_extension *extension, const uint8_t *id, size_t id_len) {
    return extension->id.len == id_len && memcmp(extension->id.bytes, id, id_len) == 0;
}

// The GeneralNames of an authorityCertIssuer against the ones
// `cryptography` read.
static void check_authority_issuer(const ch_x509_range *issuer, const fields_vector *v) {
    ch_x509_range rest = *issuer;
    ch_x509_general_name name;
    size_t seen = 0;
    int got = 0;
    while ((got = ch_x509_general_name_next(&rest, &name)) == 1) {
        CHECK(seen < v->authority_issuer_count);
        if (seen < v->authority_issuer_count) {
            CHECK(name.tag == v->authority_issuer[seen].tag &&
                  same(&name.value, &v->authority_issuer[seen].value));
        }
        seen++;
    }
    CHECK(got == 0 && seen == v->authority_issuer_count);
}

static void check_authority(const ch_x509_range *value, const fields_vector *v) {
    ch_x509_authority_key_identifier read;
    CHECK(ch_x509_authority_key_identifier_read(value, &read) == CH_OK);
    CHECK(read.has_key_identifier == v->has_authority_key_identifier);
    CHECK(same(&read.key_identifier, &v->authority_key_identifier));
    CHECK(same(&read.serial, &v->authority_serial));
    check_authority_issuer(&read.issuer, v);
}

// Each key identifier extension of a vector, read and compared, and each
// one the vector holds is found.
static void check_vector_identifiers(const ch_x509_fields *f, const fields_vector *v) {
    ch_x509_range rest = f->extensions;
    ch_x509_extension extension;
    ch_x509_range key_identifier;
    int subject_seen = 0;
    int authority_seen = 0;
    while (ch_x509_extension_next(&rest, &extension) == 1) {
        if (extension_is(&extension, subject_key_identifier_id, sizeof subject_key_identifier_id)) {
            CHECK(ch_x509_subject_key_identifier_read(&extension.value, &key_identifier) == CH_OK);
            CHECK(same(&key_identifier, &v->subject_key_identifier));
            subject_seen = 1;
        }
        if (extension_is(&extension, authority_key_identifier_id,
                         sizeof authority_key_identifier_id)) {
            check_authority(&extension.value, v);
            authority_seen = 1;
        }
    }
    CHECK(subject_seen == v->has_subject_key_identifier && authority_seen == v->has_authority);
}

static void check_vector_keys(const fields_vector *v) {
    ch_x509_fields f;
    ch_x509_public_key key;
    CHECK(ch_x509_fields_read(v->der.bytes, v->der.len, &f) == CH_OK);
    CHECK(ch_x509_public_key_read(&f.public_key_info, &key) == CH_OK);
    CHECK(same(&key.algorithm, &v->public_key_algorithm));
    CHECK(same(&key.parameters, &v->public_key_parameters));
    CHECK(same(&key.key, &v->public_key));
    CHECK(inside(&key.algorithm, &v->der) && inside(&key.key, &v->der));
    check_vector_identifiers(&f, v);
}

// Whether the call refuses the bytes as a SubjectPublicKeyInfo and
// writes nothing.
static int public_key_refused(const uint8_t *bytes, size_t len) {
    ch_x509_range range = {bytes, len};
    ch_x509_public_key read;
    ch_x509_public_key mark;
    memset(&read, KEYS_MARK, sizeof read);
    memset(&mark, KEYS_MARK, sizeof mark);
    int result = ch_x509_public_key_read(&range, &read);
    return result == CH_EPROTO && memcmp(&read, &mark, sizeof read) == 0;
}
#define PUBLIC_KEY_REFUSED(array) public_key_refused((array), sizeof(array))

static void public_key_holds(void) {
    // The identifier 1.2, then NULL parameters or none or a SEQUENCE,
    // then a key of two bytes or of none.
    static const uint8_t null_parameters[] = {0x30, 0x0c, 0x30, 0x05, 0x06, 0x01, 0x2a,
                                              0x05, 0x00, 0x03, 0x03, 0x00, 0xab, 0xcd};
    static const uint8_t no_parameters[] = {0x30, 0x08, 0x30, 0x03, 0x06,
                                            0x01, 0x2a, 0x03, 0x01, 0x00};
    static const uint8_t sequence_parameters[] = {0x30, 0x0d, 0x30, 0x07, 0x06, 0x01, 0x2a, 0x30,
                                                  0x02, 0x02, 0x00, 0x03, 0x02, 0x00, 0x01};
    ch_x509_range range = {null_parameters, sizeof null_parameters};
    ch_x509_public_key key;
    CHECK(ch_x509_public_key_read(&range, &key) == CH_OK);
    CHECK(key.algorithm.bytes == null_parameters + 6 && key.algorithm.len == 1);
    CHECK(key.parameters.bytes == null_parameters + 7 && key.parameters.len == 2);
    CHECK(key.key.bytes == null_parameters + 12 && key.key.len == 2);
    range = (ch_x509_range){no_parameters, sizeof no_parameters};
    CHECK(ch_x509_public_key_read(&range, &key) == CH_OK);
    CHECK(key.parameters.len == 0 && key.key.len == 0);
    range = (ch_x509_range){sequence_parameters, sizeof sequence_parameters};
    CHECK(ch_x509_public_key_read(&range, &key) == CH_OK);
    CHECK(key.parameters.bytes == sequence_parameters + 7 && key.parameters.len == 4);

    static const uint8_t unused_bit[] = {0x30, 0x09, 0x30, 0x03, 0x06, 0x01,
                                         0x2a, 0x03, 0x02, 0x01, 0x80};
    static const uint8_t no_key[] = {0x30, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2a};
    static const uint8_t two_keys[] = {0x30, 0x0b, 0x30, 0x03, 0x06, 0x01, 0x2a,
                                       0x03, 0x01, 0x00, 0x03, 0x01, 0x00};
    static const uint8_t no_algorithm[] = {0x30, 0x03, 0x03, 0x01, 0x00};
    static const uint8_t empty_identifier[] = {0x30, 0x07, 0x30, 0x02, 0x06,
                                               0x00, 0x03, 0x01, 0x00};
    static const uint8_t two_parameters[] = {0x30, 0x0c, 0x30, 0x07, 0x06, 0x01, 0x2a,
                                             0x05, 0x00, 0x05, 0x00, 0x03, 0x01, 0x00};
    static const uint8_t byte_after[] = {0x30, 0x08, 0x30, 0x03, 0x06, 0x01,
                                         0x2a, 0x03, 0x01, 0x00, 0x00};
    static const uint8_t a_set[] = {0x31, 0x08, 0x30, 0x03, 0x06, 0x01, 0x2a, 0x03, 0x01, 0x00};
    CHECK(PUBLIC_KEY_REFUSED(unused_bit));
    CHECK(PUBLIC_KEY_REFUSED(no_key));
    CHECK(PUBLIC_KEY_REFUSED(two_keys));
    CHECK(PUBLIC_KEY_REFUSED(no_algorithm));
    CHECK(PUBLIC_KEY_REFUSED(empty_identifier));
    CHECK(PUBLIC_KEY_REFUSED(two_parameters));
    CHECK(PUBLIC_KEY_REFUSED(byte_after));
    CHECK(PUBLIC_KEY_REFUSED(a_set));
    for (size_t cut = 0; cut < sizeof null_parameters; cut++) {
        CHECK(public_key_refused(null_parameters, cut));
    }

    ch_x509_range no_pointer = {NULL, 0};
    range = (ch_x509_range){null_parameters, sizeof null_parameters};
    CHECK(ch_x509_public_key_read(NULL, &key) == CH_EINVAL);
    CHECK(ch_x509_public_key_read(&no_pointer, &key) == CH_EINVAL);
    CHECK(ch_x509_public_key_read(&range, NULL) == CH_EINVAL);
}

static int subject_refused(const uint8_t *bytes, size_t len) {
    ch_x509_range value = {bytes, len};
    ch_x509_range read;
    ch_x509_range mark;
    memset(&read, KEYS_MARK, sizeof read);
    memset(&mark, KEYS_MARK, sizeof mark);
    int result = ch_x509_subject_key_identifier_read(&value, &read);
    return result == CH_EPROTO && memcmp(&read, &mark, sizeof read) == 0;
}
#define SUBJECT_REFUSED(array) subject_refused((array), sizeof(array))

static void subject_key_identifier_holds(void) {
    static const uint8_t two_bytes[] = {0x04, 0x02, 0x01, 0x02};
    static const uint8_t empty[] = {0x04, 0x00};
    ch_x509_range value = {two_bytes, sizeof two_bytes};
    ch_x509_range read;
    CHECK(ch_x509_subject_key_identifier_read(&value, &read) == CH_OK);
    CHECK(read.bytes == two_bytes + 2 && read.len == 2);
    value = (ch_x509_range){empty, sizeof empty};
    CHECK(ch_x509_subject_key_identifier_read(&value, &read) == CH_OK && read.len == 0);

    static const uint8_t byte_after[] = {0x04, 0x01, 0x01, 0x00};
    static const uint8_t context_tag[] = {0x80, 0x01, 0x01};
    static const uint8_t bit_string[] = {0x03, 0x02, 0x00, 0x01};
    static const uint8_t long_length[] = {0x04, 0x81, 0x01, 0x01};
    CHECK(SUBJECT_REFUSED(byte_after));
    CHECK(SUBJECT_REFUSED(context_tag));
    CHECK(SUBJECT_REFUSED(bit_string));
    CHECK(SUBJECT_REFUSED(long_length));
    for (size_t cut = 0; cut < sizeof two_bytes; cut++) {
        CHECK(subject_refused(two_bytes, cut));
    }

    ch_x509_range no_pointer = {NULL, 2};
    value = (ch_x509_range){two_bytes, sizeof two_bytes};
    CHECK(ch_x509_subject_key_identifier_read(NULL, &read) == CH_EINVAL);
    CHECK(ch_x509_subject_key_identifier_read(&no_pointer, &read) == CH_EINVAL);
    CHECK(ch_x509_subject_key_identifier_read(&value, NULL) == CH_EINVAL);
}

static int authority_refused(const uint8_t *bytes, size_t len) {
    ch_x509_range value = {bytes, len};
    ch_x509_authority_key_identifier read;
    ch_x509_authority_key_identifier mark;
    memset(&read, KEYS_MARK, sizeof read);
    memset(&mark, KEYS_MARK, sizeof mark);
    int result = ch_x509_authority_key_identifier_read(&value, &read);
    return result == CH_EPROTO && memcmp(&read, &mark, sizeof read) == 0;
}
#define AUTHORITY_REFUSED(array) authority_refused((array), sizeof(array))

// keyIdentifier 0x01, authorityCertIssuer of the dNSName a, and
// authorityCertSerialNumber 7.
static const uint8_t authority_all[] = {0x30, 0x0b, 0x80, 0x01, 0x01, 0xa1, 0x03,
                                        0x82, 0x01, 'a',  0x82, 0x01, 0x07};

static ch_x509_authority_key_identifier authority_of(const uint8_t *bytes, size_t len,
                                                     int *result) {
    ch_x509_range value = {bytes, len};
    ch_x509_authority_key_identifier read;
    memset(&read, KEYS_MARK, sizeof read);
    *result = ch_x509_authority_key_identifier_read(&value, &read);
    return read;
}
#define AUTHORITY(array, result) authority_of((array), sizeof(array), (result))

static void authority_fields_hold(void) {
    static const uint8_t key_alone[] = {0x30, 0x03, 0x80, 0x01, 0x01};
    static const uint8_t empty_key[] = {0x30, 0x02, 0x80, 0x00};
    static const uint8_t issuer_serial[] = {0x30, 0x08, 0xa1, 0x03, 0x82,
                                            0x01, 'a',  0x82, 0x01, 0x07};
    static const uint8_t none[] = {0x30, 0x00};
    static const uint8_t negative_serial[] = {0x30, 0x03, 0x82, 0x01, 0xff};
    int result = 0;
    ch_x509_authority_key_identifier read = AUTHORITY(authority_all, &result);
    CHECK(result == CH_OK && read.has_key_identifier == 1);
    CHECK(read.key_identifier.bytes == authority_all + 4 && read.key_identifier.len == 1);
    CHECK(read.issuer.bytes == authority_all + 7 && read.issuer.len == 3);
    CHECK(read.serial.bytes == authority_all + 12 && read.serial.len == 1);
    read = AUTHORITY(key_alone, &result);
    CHECK(result == CH_OK && read.has_key_identifier == 1 && read.key_identifier.len == 1);
    CHECK(read.issuer.len == 0 && read.serial.len == 0);
    read = AUTHORITY(empty_key, &result);
    CHECK(result == CH_OK && read.has_key_identifier == 1 && read.key_identifier.len == 0);
    read = AUTHORITY(issuer_serial, &result);
    CHECK(result == CH_OK && read.has_key_identifier == 0 && read.key_identifier.len == 0);
    CHECK(read.issuer.len == 3 && read.serial.len == 1);
    read = AUTHORITY(none, &result);
    CHECK(result == CH_OK && read.has_key_identifier == 0);
    CHECK(read.key_identifier.len == 0 && read.issuer.len == 0 && read.serial.len == 0);
    read = AUTHORITY(negative_serial, &result);
    CHECK(result == CH_OK && read.serial.len == 1 && read.serial.bytes[0] == 0xff);
}

static void authority_refusals_hold(void) {
    static const uint8_t serial_first[] = {0x30, 0x06, 0x82, 0x01, 0x07, 0x80, 0x01, 0x01};
    static const uint8_t issuer_first[] = {0x30, 0x08, 0xa1, 0x03, 0x82,
                                           0x01, 'a',  0x80, 0x01, 0x01};
    static const uint8_t two_keys[] = {0x30, 0x06, 0x80, 0x01, 0x01, 0x80, 0x01, 0x02};
    static const uint8_t empty_issuer[] = {0x30, 0x02, 0xa1, 0x00};
    static const uint8_t empty_serial[] = {0x30, 0x02, 0x82, 0x00};
    static const uint8_t serial_zero_pad[] = {0x30, 0x04, 0x82, 0x02, 0x00, 0x07};
    static const uint8_t serial_ones_pad[] = {0x30, 0x04, 0x82, 0x02, 0xff, 0x80};
    static const uint8_t constructed_key[] = {0x30, 0x02, 0xa0, 0x00};
    static const uint8_t primitive_issuer[] = {0x30, 0x03, 0x81, 0x01, 'a'};
    static const uint8_t fourth_field[] = {0x30, 0x02, 0x83, 0x00};
    static const uint8_t byte_after[] = {0x30, 0x00, 0x00};
    static const uint8_t a_set[] = {0x31, 0x00};
    CHECK(AUTHORITY_REFUSED(serial_first));
    CHECK(AUTHORITY_REFUSED(issuer_first));
    CHECK(AUTHORITY_REFUSED(two_keys));
    CHECK(AUTHORITY_REFUSED(empty_issuer));
    CHECK(AUTHORITY_REFUSED(empty_serial));
    CHECK(AUTHORITY_REFUSED(serial_zero_pad));
    CHECK(AUTHORITY_REFUSED(serial_ones_pad));
    CHECK(AUTHORITY_REFUSED(constructed_key));
    CHECK(AUTHORITY_REFUSED(primitive_issuer));
    CHECK(AUTHORITY_REFUSED(fourth_field));
    CHECK(AUTHORITY_REFUSED(byte_after));
    CHECK(AUTHORITY_REFUSED(a_set));
    for (size_t cut = 0; cut < sizeof authority_all; cut++) {
        CHECK(authority_refused(authority_all, cut));
    }

    ch_x509_authority_key_identifier read;
    ch_x509_range value = {authority_all, sizeof authority_all};
    ch_x509_range no_pointer = {NULL, 2};
    CHECK(ch_x509_authority_key_identifier_read(NULL, &read) == CH_EINVAL);
    CHECK(ch_x509_authority_key_identifier_read(&no_pointer, &read) == CH_EINVAL);
    CHECK(ch_x509_authority_key_identifier_read(&value, NULL) == CH_EINVAL);
}

static void keys_hold(void) {
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        check_vector_keys(&fields_vectors[i]);
    }
    public_key_holds();
    subject_key_identifier_holds();
    authority_fields_hold();
    authority_refusals_hold();
}

#endif
