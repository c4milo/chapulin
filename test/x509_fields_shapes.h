// Certificates and lists built by hand for x509_fields.h's calls: the
// least certificate of each version, and one field wrong at a time. No
// tool mints these, and x509_fields.h states a refusal for each wrong
// one. Included by test/x509_fields_test.c after CHECK and COUNT.
#ifndef CH_TEST_X509_FIELDS_SHAPES_H
#define CH_TEST_X509_FIELDS_SHAPES_H

// Bytes under construction. Every TLV built here is under 128 bytes, so
// each length is one byte.
typedef struct {
    uint8_t b[192];
    size_t n;
} built;

static void put(built *o, const uint8_t *p, size_t n) {
    CHECK(o->n + n <= sizeof o->b);
    if (n != 0 && o->n + n <= sizeof o->b) {
        memcpy(o->b + o->n, p, n);
        o->n += n;
    }
}

static void put_tlv(built *o, uint8_t tag, const built *content) {
    CHECK(content->n < 0x80);
    const uint8_t header[2] = {tag, (uint8_t)content->n};
    put(o, header, sizeof header);
    put(o, content->b, content->n);
}

// One part of a certificate: the bytes of a whole field, or none.
typedef struct {
    const uint8_t *bytes;
    size_t len;
} part;
#define PART(array) {(array), sizeof(array)}
static const part no_part = {NULL, 0};

// The parts a case changes. tail is the bytes after subjectPublicKeyInfo.
typedef struct {
    part version;
    part serial;
    part algorithm;
    part not_after;
    part tail;
    part outer_algorithm;
    part signature;
} shape;

static const uint8_t version_1_written[] = {0xa0, 0x03, 0x02, 0x01, 0x00};
static const uint8_t version_2[] = {0xa0, 0x03, 0x02, 0x01, 0x01};
static const uint8_t version_3[] = {0xa0, 0x03, 0x02, 0x01, 0x02};
static const uint8_t version_4[] = {0xa0, 0x03, 0x02, 0x01, 0x03};
static const uint8_t serial_one[] = {0x02, 0x01, 0x01};
static const uint8_t algorithm_plain[] = {0x30, 0x03, 0x06, 0x01, 0x2a};
static const uint8_t algorithm_other[] = {0x30, 0x03, 0x06, 0x01, 0x2b};
static const uint8_t algorithm_null[] = {0x30, 0x05, 0x06, 0x01, 0x2a, 0x05, 0x00};
static const uint8_t algorithm_two_parameters[] = {0x30, 0x07, 0x06, 0x01, 0x2a,
                                                   0x05, 0x00, 0x05, 0x00};
static const uint8_t algorithm_no_type[] = {0x30, 0x02, 0x06, 0x00};
static const uint8_t empty_sequence[] = {0x30, 0x00};
static const uint8_t utc_2026[] = {0x17, 0x0d, '2', '6', '0', '1', '0', '1',
                                   '0',  '0',  '0', '0', '0', '0', 'Z'};
static const uint8_t utc_2027[] = {0x17, 0x0d, '2', '7', '0', '1', '0', '1',
                                   '0',  '0',  '0', '0', '0', '0', 'Z'};
static const uint8_t utc_no_zone[] = {0x17, 0x0d, '2', '7', '0', '1', '0', '1',
                                      '0',  '0',  '0', '0', '0', '0', '0'};
static const uint8_t utc_short[] = {0x17, 0x0b, '2', '7', '0', '1', '0',
                                    '1',  '0',  '0', '0', '0', 'Z'};
static const uint8_t generalized_2060[] = {0x18, 0x0f, '2', '0', '6', '0', '0', '1', '0',
                                           '1',  '0',  '0', '0', '0', '0', '0', 'Z'};
static const uint8_t signature_none[] = {0x03, 0x01, 0x00};
static const uint8_t signature_unused_bits[] = {0x03, 0x02, 0x01, 0x80};
static const uint8_t signature_no_count[] = {0x03, 0x00};
static const uint8_t signature_then_a_byte[] = {0x03, 0x01, 0x00, 0x00};
static const uint8_t unique_ids[] = {0x81, 0x02, 0x00, 0xaa, 0x82, 0x02, 0x00, 0xbb};
static const uint8_t unique_ids_swapped[] = {0x82, 0x02, 0x00, 0xbb, 0x81, 0x02, 0x00, 0xaa};
static const uint8_t one_extension[] = {0xa3, 0x09, 0x30, 0x07, 0x30, 0x05,
                                        0x06, 0x01, 0x2a, 0x04, 0x00};
static const uint8_t extensions_twice[] = {0xa3, 0x02, 0x30, 0x00, 0xa3, 0x02, 0x30, 0x00};
static const uint8_t extensions_then_a_byte[] = {0xa3, 0x03, 0x30, 0x00, 0x00};
static const uint8_t extensions_no_sequence[] = {0xa3, 0x02, 0x31, 0x00};

static shape shape_least(void) {
    const shape s = {no_part, PART(serial_one),      PART(algorithm_plain), PART(utc_2027),
                     no_part, PART(algorithm_plain), PART(signature_none)};
    return s;
}

static void build(const shape *s, built *cert) {
    built validity = {.n = 0};
    built tbs = {.n = 0};
    built body = {.n = 0};
    put(&validity, utc_2026, sizeof utc_2026);
    put(&validity, s->not_after.bytes, s->not_after.len);
    put(&tbs, s->version.bytes, s->version.len);
    put(&tbs, s->serial.bytes, s->serial.len);
    put(&tbs, s->algorithm.bytes, s->algorithm.len);
    put(&tbs, empty_sequence, sizeof empty_sequence); // issuer
    put_tlv(&tbs, 0x30, &validity);
    put(&tbs, empty_sequence, sizeof empty_sequence); // subject
    put(&tbs, empty_sequence, sizeof empty_sequence); // subjectPublicKeyInfo
    put(&tbs, s->tail.bytes, s->tail.len);
    put_tlv(&body, 0x30, &tbs);
    put(&body, s->outer_algorithm.bytes, s->outer_algorithm.len);
    put(&body, s->signature.bytes, s->signature.len);
    cert->n = 0;
    put_tlv(cert, 0x30, &body);
}

// Reads the certificate of a shape. The certificate's bytes stay until
// the next call, so the caller may read the ranges of *f.
static int reads(const shape *s, ch_x509_fields *f) {
    static built cert;
    build(s, &cert);
    return ch_x509_fields_read(cert.b, cert.n, f);
}

// The least certificate: 58 bytes, version 1, and each field where the
// builder put it.
static void least_certificate_is_read(void) {
    const shape s = shape_least();
    built cert;
    ch_x509_fields f;
    build(&s, &cert);
    CHECK(cert.n == 58);
    CHECK(ch_x509_fields_read(cert.b, cert.n, &f) == CH_OK);
    CHECK(f.version == 1 && f.tbs.bytes == cert.b + 2 && f.tbs.len == 48);
    CHECK(f.serial.len == 1 && f.serial.bytes[0] == 1);
    CHECK(f.issuer.len == 2 && f.subject.len == 2 && f.public_key_info.len == 2);
    CHECK(f.not_before.len == 13 && memcmp(f.not_before.bytes, utc_2026 + 2, 13) == 0);
    CHECK(f.not_after.len == 13 && memcmp(f.not_after.bytes, utc_2027 + 2, 13) == 0);
    CHECK(f.extensions.len == 0 && f.signature.len == 0 && f.signature_parameters.len == 0);
    CHECK(f.signature_algorithm.len == 1 && f.signature_algorithm.bytes[0] == 0x2a);
}

// Each version takes the fields RFC 5280 section 4.1 gives it, and
// refuses the others.
static void versions_hold(void) {
    shape s = shape_least();
    ch_x509_fields f;
    const part ids = PART(unique_ids);
    const part extension = PART(one_extension);
    s.tail = ids;
    CHECK(reads(&s, &f) == CH_EPROTO); // version 1 has no unique identifier
    s.tail = extension;
    CHECK(reads(&s, &f) == CH_EPROTO); // and no extensions
    s.version = (part)PART(version_2);
    CHECK(reads(&s, &f) == CH_EPROTO); // version 2 has no extensions
    s.tail = ids;
    CHECK(reads(&s, &f) == CH_OK && f.version == 2 && f.extensions.len == 0);
    s.tail = no_part;
    CHECK(reads(&s, &f) == CH_OK && f.version == 2);
    s.version = (part)PART(version_3);
    CHECK(reads(&s, &f) == CH_OK && f.version == 3 && f.extensions.len == 0);
    s.tail = ids;
    CHECK(reads(&s, &f) == CH_OK && f.version == 3 && f.extensions.len == 0);
    s.tail = (part)PART(unique_ids_swapped);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.version = (part)PART(version_1_written);
    s.tail = no_part;
    CHECK(reads(&s, &f) == CH_EPROTO); // DER writes no default value
    s.version = (part)PART(version_4);
    CHECK(reads(&s, &f) == CH_EPROTO);
}

// Version 3 with one extension is 74 bytes, and the extension is read.
static void extensions_hold(void) {
    shape s = shape_least();
    built cert;
    ch_x509_fields f;
    ch_x509_extension extension;
    s.version = (part)PART(version_3);
    s.tail = (part)PART(one_extension);
    build(&s, &cert);
    CHECK(cert.n == 74);
    CHECK(ch_x509_fields_read(cert.b, cert.n, &f) == CH_OK && f.extensions.len == 7);
    CHECK(ch_x509_extension_next(&f.extensions, &extension) == 1);
    CHECK(extension.id.len == 1 && extension.id.bytes[0] == 0x2a && extension.critical == 0);
    CHECK(extension.value.len == 0 && f.extensions.len == 0);
    CHECK(ch_x509_extension_next(&f.extensions, &extension) == 0);
    s.tail = (part)PART(extensions_twice);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.tail = (part)PART(extensions_then_a_byte);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.tail = (part)PART(extensions_no_sequence);
    CHECK(reads(&s, &f) == CH_EPROTO);
}

// One serial of each form: its INTEGER's bytes, and whether it is read.
typedef struct {
    uint8_t bytes[4];
    size_t len;
    int want;
} serial_case;

// The serial is an INTEGER in its shortest form. Its sign and its length
// are not this file's to judge.
static void serials_hold(void) {
    static const serial_case cases[] = {
        {{0x02, 0x00},             2, CH_EPROTO}, // no byte
        {{0x02, 0x02, 0x00, 0x01}, 4, CH_EPROTO}, // a zero byte the value does not need
        {{0x02, 0x02, 0xff, 0xff}, 4, CH_EPROTO}, // an 0xff byte the value does not need
        {{0x02, 0x02, 0x00, 0x80}, 4, CH_OK    },
        {{0x02, 0x02, 0xff, 0x7f}, 4, CH_OK    },
        {{0x02, 0x01, 0x80},       3, CH_OK    }, // a negative value
        {{0x02, 0x01, 0x00},       3, CH_OK    }, // zero
        {{0x04, 0x01, 0x01},       3, CH_EPROTO},
    };
    for (size_t i = 0; i < COUNT(cases); i++) {
        shape s = shape_least();
        ch_x509_fields f;
        s.serial.bytes = cases[i].bytes;
        s.serial.len = cases[i].len;
        CHECK(reads(&s, &f) == cases[i].want);
    }
}

// The two algorithm fields hold the same bytes, one OBJECT IDENTIFIER of
// a byte or more, and one parameters field at most.
static void algorithms_hold(void) {
    shape s = shape_least();
    ch_x509_fields f;
    s.outer_algorithm = (part)PART(algorithm_other);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.outer_algorithm = (part)PART(algorithm_null);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.algorithm = s.outer_algorithm;
    CHECK(reads(&s, &f) == CH_OK && f.signature_parameters.len == 2);
    CHECK(f.signature_parameters.bytes[0] == 0x05 && f.signature_algorithm.len == 1);
    s.algorithm = s.outer_algorithm = (part)PART(algorithm_two_parameters);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.algorithm = s.outer_algorithm = (part)PART(algorithm_no_type);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.algorithm = s.outer_algorithm = (part)PART(empty_sequence);
    CHECK(reads(&s, &f) == CH_EPROTO);
}

static void times_and_signatures_hold(void) {
    shape s = shape_least();
    ch_x509_fields f;
    s.not_after = (part)PART(generalized_2060);
    CHECK(reads(&s, &f) == CH_OK && f.not_after.len == 15 && f.not_after.bytes[14] == 'Z');
    s.not_after = (part)PART(utc_no_zone);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.not_after = (part)PART(utc_short);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.not_after = no_part;
    CHECK(reads(&s, &f) == CH_EPROTO);
    // A refusal at the last field leaves the caller's fields as they
    // were, though the call read every field before it.
    s = shape_least();
    s.signature = (part)PART(signature_unused_bits);
    memset(&f, 0, sizeof f);
    f.version = 9;
    CHECK(reads(&s, &f) == CH_EPROTO);
    CHECK(f.version == 9 && f.tbs.bytes == NULL && f.serial.bytes == NULL);
    s.signature = (part)PART(signature_no_count);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.signature = (part)PART(signature_then_a_byte);
    CHECK(reads(&s, &f) == CH_EPROTO);
    s.signature = no_part;
    CHECK(reads(&s, &f) == CH_EPROTO);
}

// The outer length in a longer form than it needs, and of no stated
// length: neither is DER. And a NULL pointer is the caller's mistake.
static void outer_lengths_hold(void) {
    const shape s = shape_least();
    built cert;
    built longer = {.n = 0};
    ch_x509_fields f;
    build(&s, &cert);
    const uint8_t long_form[] = {0x30, 0x81, (uint8_t)(cert.n - 2)};
    put(&longer, long_form, sizeof long_form);
    put(&longer, cert.b + 2, cert.n - 2);
    CHECK(ch_x509_fields_read(longer.b, longer.n, &f) == CH_EPROTO);
    cert.b[1] = 0x80;
    CHECK(ch_x509_fields_read(cert.b, cert.n, &f) == CH_EPROTO);
    CHECK(ch_x509_fields_read(NULL, 0, &f) == CH_EINVAL);
    CHECK(ch_x509_fields_read(cert.b, cert.n, NULL) == CH_EINVAL);
}

static void shapes_hold(void) {
    least_certificate_is_read();
    versions_hold();
    extensions_hold();
    serials_hold();
    algorithms_hold();
    times_and_signatures_hold();
    outer_lengths_hold();
}

#include "x509_fields_lists.h"

#include "x509_fields_content.h"

#endif
