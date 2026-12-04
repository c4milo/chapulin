// webpki_values_ok (docs/decisions.md 262) over each vector, which it
// takes, and over each vector with one byte changed for each of its
// refusals: a cut certificate, a value of the issuer's Name and of the
// subject's, the count of unused bits of the subjectPublicKeyInfo's key,
// an Extension's extnID tag, and a known extension's value. The call reads
// no signature, so a changed byte refuses nothing but the field it is in.
// Included by test/x509_fields_test.c.
#ifndef CH_TEST_X509_FIELDS_WEBPKI_VALUES_H
#define CH_TEST_X509_FIELDS_WEBPKI_VALUES_H

#include "webpki.h"
#include "x509_fields_read.h"

// A UTF8String's tag, and a byte that starts no character of UTF-8 (RFC
// 3629 section 3).
#define VALUES_TAG_UTF8_STRING 0x0c
#define VALUES_NO_CHARACTER 0xff
// The tag of NULL, which no known extension's value starts with, and of
// INTEGER, which no Extension's extnID takes.
#define VALUES_TAG_NULL 0x05
#define VALUES_TAG_INTEGER 0x02
// A count of unused bits over the 7 that a BIT STRING's first byte allows
// (X.690 section 8.6.2.2).
#define VALUES_UNUSED_OVER 8
// A short length takes one byte, so a TLV's tag sits two bytes before its
// content (X.690 section 8.1.3.4).
#define VALUES_SHORT_HEADER 2
#define VALUES_SHORT_MAX 127

// subjectKeyIdentifier, keyUsage and basicConstraints, extnIDs the check
// knows (RFC 5280 section 4.2.1).
static const uint8_t values_known_ids[][3] = {
    {0x55, 0x1d, 0x0e},
    {0x55, 0x1d, 0x0f},
    {0x55, 0x1d, 0x13},
};

static uint8_t values_copy[4096];

// The vector's bytes, copied so one byte can change.
static size_t values_copy_of(const fields_vector *v) {
    CHECK(v->der.len <= sizeof values_copy);
    memcpy(values_copy, v->der.bytes, v->der.len);
    return v->der.len;
}

// Writes to offset where in values_copy the content of the first
// attribute value of name starts, a Name that values_copy holds. Returns
// 0 for a Name that holds no RelativeDistinguishedName, as a vector's
// may.
static int values_first_attribute(const ch_x509_range *name, size_t *offset) {
    ch_x509_range rest;
    ch_x509_range set;
    ch_x509_attribute attribute;
    if (x509_sequence_open(name, &rest) != CH_OK || x509_name_next(&rest, &set) != 1) {
        return 0;
    }
    if (x509_attribute_next(&set, &attribute) != 1 || attribute.value.len == 0 ||
        attribute.value.len > VALUES_SHORT_MAX) {
        CHECK(0);
        return 0;
    }
    *offset = (size_t)(attribute.value.bytes - values_copy);
    return 1;
}

// The first Extension whose extnID is one of values_known_ids.
static int values_known_extension(const ch_x509_range *extensions, ch_x509_extension *found) {
    ch_x509_range rest = *extensions;
    while (x509_extension_next(&rest, found) == 1) {
        for (size_t i = 0; i < COUNT(values_known_ids); i++) {
            if (found->id.len == sizeof values_known_ids[i] &&
                memcmp(found->id.bytes, values_known_ids[i], found->id.len) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

// Changes the byte at offset, requires the call to refuse the copy, and
// puts the byte back.
static void values_refuse_at(size_t len, size_t offset, uint8_t byte) {
    uint8_t was = values_copy[offset];
    values_copy[offset] = byte;
    CHECK(webpki_values_ok(values_copy, len) == 0);
    values_copy[offset] = was;
}

// One Name's first attribute value as a UTF8String that holds no
// character. A Name with no attribute has no value to change.
static void values_refuse_name(size_t len, const ch_x509_range *name) {
    size_t value = 0;
    if (!values_first_attribute(name, &value)) {
        return;
    }
    uint8_t tag = values_copy[value - VALUES_SHORT_HEADER];
    values_copy[value - VALUES_SHORT_HEADER] = VALUES_TAG_UTF8_STRING;
    values_refuse_at(len, value, VALUES_NO_CHARACTER);
    values_copy[value - VALUES_SHORT_HEADER] = tag;
}

static void values_of_vector(const fields_vector *v) {
    size_t len = values_copy_of(v);
    ch_x509_fields f;
    ch_x509_public_key key;
    ch_x509_extension extension;
    CHECK(webpki_values_ok(values_copy, len) == 1);
    CHECK(webpki_values_ok(values_copy, len - 1) == 0);
    CHECK(x509_fields_read(values_copy, len, &f) == CH_OK);
    values_refuse_name(len, &f.issuer);
    values_refuse_name(len, &f.subject);
    CHECK(x509_public_key_read(&f.public_key_info, &key) == CH_OK);
    values_refuse_at(len, (size_t)(key.key.bytes - values_copy) - 1, VALUES_UNUSED_OVER);
    if (values_known_extension(&f.extensions, &extension)) {
        values_refuse_at(len, (size_t)(extension.id.bytes - values_copy) - VALUES_SHORT_HEADER,
                         VALUES_TAG_INTEGER);
        values_refuse_at(len, (size_t)(extension.value.bytes - values_copy), VALUES_TAG_NULL);
    }
    CHECK(webpki_values_ok(values_copy, len) == 1);
}

static void webpki_values_hold(void) {
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        values_of_vector(&fields_vectors[i]);
    }
}

#endif
