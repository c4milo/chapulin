// Proves: six of the seven calls of x509_fields.c are memory safe and free
// of UB over any bytes, and that each keeps what x509_fields.h states.
// proof/x509_integer_harness.c proves the seventh, ch_x509_integer_read.
//
//   - ch_x509_fields_read, and x509_fields_read_uncompared, which skips
//     one compare of it (docs/decisions.md 265), answer CH_OK or
//     CH_EPROTO over any bytes of up to CERT_MAX. A refusal leaves
//     *fields as it was. On CH_OK every range lies inside the caller's
//     bytes, the version is 1, 2 or 3, each Time is 13 or 15 bytes that
//     end in 'Z', the serial is 1 byte or more, the signature algorithm
//     is 1 byte or more, and the certificate's outer SEQUENCE fills the
//     bytes;
//   - ch_x509_sequence_open answers CH_OK or CH_EPROTO, and on CH_OK the
//     content lies inside the TLV, after its first two bytes;
//   - each of the four calls that take an item off a list answers 1, 0
//     or CH_EPROTO over any list of up to LIST_MAX bytes. It answers 0
//     exactly for a list of no byte. On CH_EPROTO the list is as it was.
//     On 1 the rest is the end of the list as it was and is two bytes
//     shorter or more, and the item's ranges lie in the bytes the call
//     took. proof/x509_fields_lists_stub.c holds its callers to these
//     rules.
//
// x509_fields.c, x509_der.c, buf.c and ct.c are real.
//
// Bounds. CERT_MAX is 80 bytes. The least certificate the call accepts
// is 58 bytes: version 1, a serial of one byte, an algorithm of one
// byte, two empty Names, two UTCTimes, an empty key and an empty
// signature. Version 3 with one extension of a one-byte identifier is 74
// bytes, and parameters of two bytes in both algorithm fields make 78.
// A real certificate is longer in its Names, its key, its extensions and
// its signature, which the call reads as whole TLVs by their lengths.
// bin/x509_fields_test holds the calls on whole certificates.
#include "harness.h"

#include <string.h>

#include "x509_fields.h"
#include "x509_fields_read.h"

#define CERT_MAX 80
#define LIST_MAX 24

static uint8_t bytes[CERT_MAX];
static size_t bytes_len;

// Whether a range lies inside the first n of the harness's bytes. A
// range of no byte may have a NULL pointer: a field that is absent.
static int inside(const ch_x509_range *range, const uint8_t *base, size_t n) {
    if (range->len == 0 && range->bytes == NULL) {
        return 1;
    }
    return range->bytes >= base && range->bytes <= base + n &&
           range->len <= (size_t)(base + n - range->bytes);
}

static int is_time(const ch_x509_range *range) {
    return (range->len == 13 || range->len == 15) && range->bytes[range->len - 1] == 'Z';
}

static void prove_fields(void) {
    ch_x509_fields fields;
    memset(&fields, 0, sizeof fields);
    fields.version = 9;
    int rc = (nondet_u8() & 1U) ? ch_x509_fields_read(bytes, bytes_len, &fields)
                                : x509_fields_read_uncompared(bytes, bytes_len, &fields);
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "fields: the two results");
    if (rc != CH_OK) {
        __CPROVER_assert(fields.version == 9 && fields.tbs.bytes == NULL &&
                             fields.signature.bytes == NULL,
                         "fields: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(fields.version >= 1 && fields.version <= 3, "fields: a version");
    __CPROVER_assert(inside(&fields.tbs, bytes, bytes_len) && fields.tbs.len >= 2,
                     "fields: the TBSCertificate");
    __CPROVER_assert(inside(&fields.serial, bytes, bytes_len) && fields.serial.len >= 1,
                     "fields: the serial");
    __CPROVER_assert(inside(&fields.issuer, bytes, bytes_len) && fields.issuer.len >= 2 &&
                         fields.issuer.bytes[0] == 0x30,
                     "fields: the issuer is one SEQUENCE");
    __CPROVER_assert(inside(&fields.subject, bytes, bytes_len) && fields.subject.len >= 2 &&
                         fields.subject.bytes[0] == 0x30,
                     "fields: the subject is one SEQUENCE");
    __CPROVER_assert(inside(&fields.not_before, bytes, bytes_len) && is_time(&fields.not_before),
                     "fields: notBefore");
    __CPROVER_assert(inside(&fields.not_after, bytes, bytes_len) && is_time(&fields.not_after),
                     "fields: notAfter");
    __CPROVER_assert(inside(&fields.public_key_info, bytes, bytes_len) &&
                         fields.public_key_info.len >= 2,
                     "fields: the key");
    __CPROVER_assert(inside(&fields.extensions, bytes, bytes_len), "fields: the extensions");
    __CPROVER_assert(fields.version == 3 || fields.extensions.len == 0,
                     "fields: extensions need version 3");
    __CPROVER_assert(inside(&fields.signature_algorithm, bytes, bytes_len) &&
                         fields.signature_algorithm.len >= 1,
                     "fields: the signature algorithm");
    __CPROVER_assert(inside(&fields.signature_parameters, bytes, bytes_len),
                     "fields: the parameters");
    __CPROVER_assert(inside(&fields.signature, bytes, bytes_len), "fields: the signature");
    __CPROVER_assert(bytes[0] == 0x30 && bytes_len >= 2 && bytes[1] == bytes_len - 2,
                     "fields: the certificate fills the bytes");
}

static void prove_open(void) {
    ch_x509_range tlv = {bytes, bytes_len};
    ch_x509_range content = {NULL, 7};
    int rc = ch_x509_sequence_open(&tlv, &content);
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "open: the two results");
    if (rc != CH_OK) {
        __CPROVER_assert(content.bytes == NULL && content.len == 7,
                         "open: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(bytes[0] == 0x30, "open: a SEQUENCE");
    __CPROVER_assert(content.bytes >= bytes + 2 && content.bytes + content.len == bytes + bytes_len,
                     "open: the content ends the TLV");
}

// What one call of a list reader did, held to the four rules they share.
// item is the first range the call wrote, and before the list as it was.
static void check_step(int got, const ch_x509_range *before, const ch_x509_range *rest,
                       const ch_x509_range *item) {
    __CPROVER_assert(got == 1 || got == 0 || got == CH_EPROTO, "next: the three results");
    __CPROVER_assert((got == 0) == (before->len == 0), "next: 0 exactly for a list of no byte");
    if (got != 1) {
        __CPROVER_assert(rest->bytes == before->bytes && rest->len == before->len,
                         "next: the list is as it was");
        return;
    }
    __CPROVER_assert(rest->len + 2 <= before->len &&
                         rest->bytes + rest->len == before->bytes + before->len,
                     "next: the rest is the list's end, two bytes shorter or more");
    __CPROVER_assert(item->bytes >= before->bytes && item->bytes + item->len <= rest->bytes,
                     "next: the item lies in the bytes the call took");
}

static void prove_lists(void) {
    __CPROVER_assume(bytes_len <= LIST_MAX);
    ch_x509_range before = {bytes, bytes_len};
    ch_x509_range rest = before;
    uint8_t which = nondet_u8();
    if (which == 0) {
        ch_x509_range attributes = {NULL, 0};
        int got = ch_x509_name_next(&rest, &attributes);
        check_step(got, &before, &rest, &attributes);
        __CPROVER_assert(got != 1 || attributes.len >= 1, "name: a SET of one attribute or more");
    } else if (which == 1) {
        ch_x509_attribute attribute;
        memset(&attribute, 0, sizeof attribute);
        int got = ch_x509_attribute_next(&rest, &attribute);
        check_step(got, &before, &rest, &attribute.type);
        check_step(got, &before, &rest, &attribute.value);
        __CPROVER_assert(got != 1 || attribute.type.len >= 1, "attribute: a type");
        __CPROVER_assert(got == 1 || attribute.type.bytes == NULL,
                         "attribute: a refusal writes nothing");
    } else if (which == 2) {
        ch_x509_extension extension;
        memset(&extension, 0, sizeof extension);
        int got = ch_x509_extension_next(&rest, &extension);
        check_step(got, &before, &rest, &extension.id);
        check_step(got, &before, &rest, &extension.value);
        __CPROVER_assert(got != 1 || (extension.id.len >= 1 && extension.critical <= 1),
                         "extension: an identifier and a flag");
        __CPROVER_assert(got == 1 || extension.id.bytes == NULL,
                         "extension: a refusal writes nothing");
    } else {
        ch_x509_general_name name;
        memset(&name, 0, sizeof name);
        int got = ch_x509_general_name_next(&rest, &name);
        check_step(got, &before, &rest, &name.value);
        __CPROVER_assert(got != 1 || (name.tag & 0xc0) == 0x80, "general name: a context tag");
        __CPROVER_assert(got == 1 || name.value.bytes == NULL,
                         "general name: a refusal writes nothing");
    }
}

int main(void) {
    fill_nondet(bytes, sizeof bytes);
    bytes_len = nondet_size_t();
    __CPROVER_assume(bytes_len <= sizeof bytes);
    uint8_t which = nondet_u8();
    if (which == 0) {
        prove_fields();
    } else if (which == 1) {
        prove_open();
    } else {
        prove_lists();
    }
    return 0;
}
