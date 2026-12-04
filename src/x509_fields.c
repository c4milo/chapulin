// Readers of a certificate's fields. Contract in x509_fields.h. This is a certificate file
// (INV-5): it reads DER through x509_der.c's canonical readers, gives the caller ranges inside
// the bytes it passed, and returns no verdict about a certificate. A session calls it only
// through webpki_values.c and x509_extension_check.h's checks (docs/decisions.md 265). Outside a
// TRUST=webpki build it holds nothing, and x509_fields.h's includes keep the unit from being
// empty.
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include <string.h>

#include "buf.h"
#include "ct.h"
#include "x509_der.h"
#include "x509_fields_content.h"
#include "x509_fields_read.h"

#define TAG_INTEGER 0x02
#define TAG_OBJECT_IDENTIFIER 0x06
#define TAG_SEQUENCE 0x30
#define TAG_SET 0x31
// TBSCertificate's four tagged fields (RFC 5280 section 4.1): version is
// [0] EXPLICIT, the two unique identifiers [1] and [2] IMPLICIT BIT
// STRING, and extensions [3] EXPLICIT.
#define TAG_VERSION 0xa0
#define TAG_ISSUER_UNIQUE_ID 0x81
#define TAG_SUBJECT_UNIQUE_ID 0x82
#define TAG_EXTENSIONS 0xa3
// The five bits of a tag byte that hold its number, all set: the first
// byte of a tag number of 31 or more (X.690 section 8.1.2.4), which no
// field of a certificate has.
#define TAG_NUMBER_LONG_FORM 0x1f
// A Time's tag byte and its length byte, which x509_read_time checks.
#define TIME_HEADER_LEN 2
// The longest content x509_der.c's readers give, and the longest INTEGER
// ch_x509_integer_read takes.
#define CONTENT_LEN_MAX 0xffffU

// Version ::= INTEGER { v1(0), v2(1), v3(2) } DEFAULT v1, inside [0]. DER
// leaves a default value out (X.690 section 11.5), so v1 is no bytes and
// the two encodings below are the only others.
static const uint8_t version_v2[] = {TAG_VERSION, 0x03, TAG_INTEGER, 0x01, 0x01};
static const uint8_t version_v3[] = {TAG_VERSION, 0x03, TAG_INTEGER, 0x01, 0x02};

static void range_clear(ch_x509_range *range) {
    range->bytes = NULL;
    range->len = 0;
}

// What is left of a reader, as a range. The reader is at its end after.
static int rest_of(rbuf *r, ch_x509_range *range) {
    range->len = rb_left(r);
    range->bytes = rb_bytes(r, range->len);
    return range->bytes != NULL;
}

// The bytes a read took: those between a copy of the reader made before
// the read and the reader after it.
static int taken(rbuf before, const rbuf *after, ch_x509_range *range) {
    range->len = rb_left(&before) - rb_left(after);
    range->bytes = rb_bytes(&before, range->len);
    return range->bytes != NULL;
}

// Whether the next byte is tag. r is not advanced.
static int tag_follows(const rbuf *r, uint8_t tag) {
    rbuf next = *r;
    uint8_t got = rb_u8(&next);
    return !next.err && got == tag;
}

// One TLV of tag: content becomes a reader over its content.
static int read_content(rbuf *r, uint8_t tag, rbuf *content) {
    size_t len = 0;
    if (!x509_read_header(r, tag, &len)) {
        return 0;
    }
    const uint8_t *bytes = rb_bytes(r, len);
    if (bytes == NULL) {
        return 0;
    }
    rb_init(content, bytes, len);
    return 1;
}

// One TLV of any tag whose number is under 31, which holds a value that
// DER writes (x509_value_ok): its tag and its content.
static int read_any(rbuf *r, uint8_t *tag, ch_x509_range *content) {
    uint8_t got = rb_u8(r);
    size_t len = 0;
    if (r->err || (got & TAG_NUMBER_LONG_FORM) == TAG_NUMBER_LONG_FORM || !x509_read_len(r, &len)) {
        return 0;
    }
    content->bytes = rb_bytes(r, len);
    content->len = len;
    *tag = got;
    return content->bytes != NULL && x509_value_ok(got, content->bytes, len);
}

// One OBJECT IDENTIFIER in DER: its content.
static int read_oid(rbuf *r, ch_x509_range *content) {
    size_t len = 0;
    if (!x509_read_header(r, TAG_OBJECT_IDENTIFIER, &len)) {
        return 0;
    }
    content->bytes = rb_bytes(r, len);
    content->len = len;
    return content->bytes != NULL && x509_object_identifier_ok(content->bytes, len);
}

// One TLV of tag, read as a whole and not opened.
static int read_whole(rbuf *r, uint8_t tag, ch_x509_range *whole) {
    rbuf before = *r;
    return x509_skip(r, tag) && taken(before, r, whole);
}

static int read_version(rbuf *t, uint8_t *version) {
    if (!tag_follows(t, TAG_VERSION)) {
        *version = 1;
        return 1;
    }
    const uint8_t *bytes = rb_bytes(t, sizeof version_v3);
    if (bytes == NULL) {
        return 0;
    }
    // The certificate is public; ct_memeq is INV-16's comparator either way.
    if (ct_memeq(bytes, version_v2, sizeof version_v2)) {
        *version = 2;
        return 1;
    }
    *version = 3;
    return ct_memeq(bytes, version_v3, sizeof version_v3) != 0;
}

// Whether the content of an INTEGER is in its shortest form: its first
// nine bits are not all 0 and not all 1 (X.690 section 8.3.2).
static int integer_is_shortest(const uint8_t *content, size_t len) {
    if (len < 2) {
        return 1;
    }
    int next_top_bit = (content[1] & 0x80) != 0;
    return !(content[0] == 0x00 && !next_top_bit) && !(content[0] == 0xff && next_top_bit);
}

// serialNumber: an INTEGER of one byte or more. Its sign and its length
// are a profile's rules (RFC 5280 section 4.1.2.2), which this file does
// not judge.
static int read_serial(rbuf *t, ch_x509_range *content) {
    size_t len = 0;
    if (!x509_read_header(t, TAG_INTEGER, &len) || len == 0) {
        return 0;
    }
    content->bytes = rb_bytes(t, len);
    content->len = len;
    return content->bytes != NULL && integer_is_shortest(content->bytes, len);
}

// AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER,
// parameters ANY OPTIONAL }: its whole TLV, the content of the OBJECT
// IDENTIFIER, and the whole TLV of the parameters, or no bytes.
static int read_algorithm(rbuf *r, ch_x509_range *whole, ch_x509_range *oid,
                          ch_x509_range *parameters) {
    rbuf before = *r;
    rbuf a;
    if (!read_content(r, TAG_SEQUENCE, &a) || !read_oid(&a, oid)) {
        return 0;
    }
    range_clear(parameters);
    if (rb_left(&a) != 0) {
        rbuf before_parameters = a;
        uint8_t tag = 0;
        ch_x509_range content;
        if (!read_any(&a, &tag, &content) || rb_left(&a) != 0 ||
            !taken(before_parameters, &a, parameters)) {
            return 0;
        }
    }
    return taken(before, r, whole);
}

// One Time: its content. x509_read_time holds it to a UTCTime of 13
// bytes or a GeneralizedTime of 15 that ends in 'Z'.
static int read_time(rbuf *v, ch_x509_range *content) {
    rbuf before = *v;
    ch_x509_range whole;
    if (!x509_read_time(v) || !taken(before, v, &whole)) {
        return 0;
    }
    rbuf tlv;
    rb_init(&tlv, whole.bytes, whole.len);
    rb_skip(&tlv, TIME_HEADER_LEN);
    return rest_of(&tlv, content) && rb_left(&tlv) == 0;
}

// Validity ::= SEQUENCE { notBefore Time, notAfter Time }.
static int read_validity(rbuf *t, ch_x509_fields *out) {
    rbuf v;
    return read_content(t, TAG_SEQUENCE, &v) && read_time(&v, &out->not_before) &&
           read_time(&v, &out->not_after) && rb_left(&v) == 0;
}

// issuerUniqueID [1] or subjectUniqueID [2], each an IMPLICIT BIT STRING
// that may be absent (RFC 5280 section 4.1): when the next byte is tag,
// one TLV of it whose content is a BIT STRING's.
static int read_unique_id(rbuf *t, uint8_t tag) {
    if (!tag_follows(t, tag)) {
        return 1;
    }
    rbuf u;
    ch_x509_range content;
    return read_content(t, tag, &u) && rest_of(&u, &content) &&
           x509_bit_string_ok(content.bytes, content.len);
}

// extensions [3] EXPLICIT SEQUENCE OF Extension, or nothing.
static int read_extensions(rbuf *t, ch_x509_range *extensions) {
    if (!tag_follows(t, TAG_EXTENSIONS)) {
        return 1;
    }
    rbuf outer;
    rbuf list;
    return read_content(t, TAG_EXTENSIONS, &outer) && read_content(&outer, TAG_SEQUENCE, &list) &&
           rb_left(&outer) == 0 && rest_of(&list, extensions);
}

// The fields after subjectPublicKeyInfo, which fill the TBSCertificate.
// The unique identifiers need version 2 or 3 and the extensions version
// 3 (RFC 5280 section 4.1), so a field a version does not have is bytes
// left over.
static int read_tbs_tail(rbuf *t, ch_x509_fields *out) {
    range_clear(&out->extensions);
    if (out->version >= 2 &&
        (!read_unique_id(t, TAG_ISSUER_UNIQUE_ID) || !read_unique_id(t, TAG_SUBJECT_UNIQUE_ID))) {
        return 0;
    }
    if (out->version == 3 && !read_extensions(t, &out->extensions)) {
        return 0;
    }
    return !t->err && rb_left(t) == 0;
}

// TBSCertificate's content. *algorithm becomes the whole TLV of its
// signature field, which the caller compares with the outer one.
static int read_tbs(rbuf *t, ch_x509_fields *out, ch_x509_range *algorithm) {
    ch_x509_range oid;
    ch_x509_range parameters;
    return read_version(t, &out->version) && read_serial(t, &out->serial) &&
           read_algorithm(t, algorithm, &oid, &parameters) &&
           read_whole(t, TAG_SEQUENCE, &out->issuer) && read_validity(t, out) &&
           read_whole(t, TAG_SEQUENCE, &out->subject) &&
           read_whole(t, TAG_SEQUENCE, &out->public_key_info) && read_tbs_tail(t, out);
}

static int same_bytes(const ch_x509_range *a, const ch_x509_range *b) {
    return a->len == b->len && ct_memeq(a->bytes, b->bytes, a->len) != 0;
}

// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
// signatureValue }, which fills the caller's bytes. With compare, the outer
// signatureAlgorithm must equal the TBSCertificate's signature field.
static int read_certificate(const uint8_t *der, size_t der_len, ch_x509_fields *out, int compare) {
    rbuf r;
    rbuf c;
    rbuf t;
    ch_x509_range tbs_algorithm;
    ch_x509_range outer_algorithm;
    rb_init(&r, der, der_len);
    if (!read_content(&r, TAG_SEQUENCE, &c) || rb_left(&r) != 0) {
        return 0;
    }
    rbuf before_tbs = c;
    if (!read_content(&c, TAG_SEQUENCE, &t) || !taken(before_tbs, &c, &out->tbs) ||
        !read_tbs(&t, out, &tbs_algorithm)) {
        return 0;
    }
    if (!read_algorithm(&c, &outer_algorithm, &out->signature_algorithm,
                        &out->signature_parameters)) {
        return 0;
    }
    if (compare && !same_bytes(&tbs_algorithm, &outer_algorithm)) { // RFC 5280 section 4.1.1.2
        return 0;
    }
    return x509_read_bitstring(&c, &out->signature.bytes, &out->signature.len) && !c.err &&
           rb_left(&c) == 0;
}

static int read_fields(const uint8_t *der, size_t der_len, ch_x509_fields *fields, int compare) {
    if (der == NULL || fields == NULL) {
        return CH_EINVAL;
    }
    ch_x509_fields read;
    if (!read_certificate(der, der_len, &read, compare)) {
        return CH_EPROTO;
    }
    *fields = read;
    return CH_OK;
}

int x509_fields_read(const uint8_t *der, size_t der_len, ch_x509_fields *fields) {
    return read_fields(der, der_len, fields, 1);
}

int x509_fields_read_uncompared(const uint8_t *der, size_t der_len, ch_x509_fields *fields) {
    return read_fields(der, der_len, fields, 0);
}

int x509_sequence_open(const ch_x509_range *tlv, ch_x509_range *content) {
    if (tlv == NULL || tlv->bytes == NULL || content == NULL) {
        return CH_EINVAL;
    }
    rbuf r;
    rbuf c;
    ch_x509_range opened;
    rb_init(&r, tlv->bytes, tlv->len);
    if (!read_content(&r, TAG_SEQUENCE, &c) || rb_left(&r) != 0 || !rest_of(&c, &opened)) {
        return CH_EPROTO;
    }
    *content = opened;
    return CH_OK;
}

int x509_public_key_read(const ch_x509_range *public_key_info, ch_x509_public_key *key) {
    if (public_key_info == NULL || public_key_info->bytes == NULL || key == NULL) {
        return CH_EINVAL;
    }
    rbuf r;
    rbuf s;
    ch_x509_range whole;
    ch_x509_public_key read;
    rb_init(&r, public_key_info->bytes, public_key_info->len);
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
    // subjectPublicKey BIT STRING } (RFC 5280 section 4.1), which fills
    // the range.
    if (!read_content(&r, TAG_SEQUENCE, &s) || rb_left(&r) != 0 ||
        !read_algorithm(&s, &whole, &read.algorithm, &read.parameters) ||
        !x509_read_bitstring(&s, &read.key.bytes, &read.key.len) || s.err || rb_left(&s) != 0) {
        return CH_EPROTO;
    }
    *key = read;
    return CH_OK;
}

// Whether a caller's rest is one a reader can take: a range with bytes.
// A rest of no byte may have a NULL pointer.
static int rest_ok(const ch_x509_range *rest) {
    return rest != NULL && (rest->bytes != NULL || rest->len == 0);
}

int x509_name_next(ch_x509_range *rest, ch_x509_range *attributes) {
    if (!rest_ok(rest) || attributes == NULL) {
        return CH_EINVAL;
    }
    if (rest->len == 0) {
        return 0;
    }
    rbuf r;
    rbuf set;
    ch_x509_range content;
    rb_init(&r, rest->bytes, rest->len);
    // RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
    // AttributeTypeAndValue (RFC 5280 section 4.1.2.4).
    if (!read_content(&r, TAG_SET, &set) || rb_left(&set) == 0 || !rest_of(&set, &content)) {
        return CH_EPROTO;
    }
    *attributes = content;
    (void)rest_of(&r, rest);
    return 1;
}

int x509_attribute_next(ch_x509_range *rest, ch_x509_attribute *attribute) {
    if (!rest_ok(rest) || attribute == NULL) {
        return CH_EINVAL;
    }
    if (rest->len == 0) {
        return 0;
    }
    rbuf r;
    rbuf a;
    ch_x509_attribute read;
    rb_init(&r, rest->bytes, rest->len);
    // AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value
    // ANY } (RFC 5280 section 4.1.2.4).
    if (!read_content(&r, TAG_SEQUENCE, &a) || !read_oid(&a, &read.type) ||
        !read_any(&a, &read.value_tag, &read.value) || rb_left(&a) != 0) {
        return CH_EPROTO;
    }
    *attribute = read;
    (void)rest_of(&r, rest);
    return 1;
}

int x509_extension_next(ch_x509_range *rest, ch_x509_extension *extension) {
    if (!rest_ok(rest) || extension == NULL) {
        return CH_EINVAL;
    }
    if (rest->len == 0) {
        return 0;
    }
    rbuf r;
    x509_extension read;
    rb_init(&r, rest->bytes, rest->len);
    if (!x509_read_extension(&r, rest->len, &read)) {
        return CH_EPROTO;
    }
    extension->id.bytes = read.oid;
    extension->id.len = read.oid_len;
    extension->critical = read.critical != 0;
    extension->value.bytes = read.value;
    extension->value.len = read.value_len;
    (void)rest_of(&r, rest);
    return 1;
}

// Whether a tag byte is one of GeneralName's nine (RFC 5280 section
// 4.2.1.6): otherName, x400Address, directoryName and ediPartyName are
// constructed, and the five others primitive.
static int general_name_tag_ok(uint8_t tag) {
    switch (tag) {
    case CH_X509_GENERAL_NAME_OTHER:
    case CH_X509_GENERAL_NAME_EMAIL:
    case CH_X509_GENERAL_NAME_DNS:
    case CH_X509_GENERAL_NAME_X400:
    case CH_X509_GENERAL_NAME_DIRECTORY:
    case CH_X509_GENERAL_NAME_EDI_PARTY:
    case CH_X509_GENERAL_NAME_URI:
    case CH_X509_GENERAL_NAME_IP:
    case CH_X509_GENERAL_NAME_REGISTERED_ID:
        return 1;
    default:
        return 0;
    }
}

int x509_general_name_next(ch_x509_range *rest, ch_x509_general_name *name) {
    if (!rest_ok(rest) || name == NULL) {
        return CH_EINVAL;
    }
    if (rest->len == 0) {
        return 0;
    }
    rbuf r;
    ch_x509_general_name read;
    rb_init(&r, rest->bytes, rest->len);
    if (!read_any(&r, &read.tag, &read.value) || !general_name_tag_ok(read.tag)) {
        return CH_EPROTO;
    }
    // registeredID [8] IMPLICIT OBJECT IDENTIFIER (RFC 5280 section
    // 4.2.1.6).
    if (read.tag == CH_X509_GENERAL_NAME_REGISTERED_ID &&
        !x509_object_identifier_ok(read.value.bytes, read.value.len)) {
        return CH_EPROTO;
    }
    *name = read;
    (void)rest_of(&r, rest);
    return 1;
}

#ifdef CH_X509_FIELDS
// Writes the absolute value of the len bytes of two's complement at
// content to the len bytes at out. For a value below zero that is the
// complement of each byte, plus 1 (X.690 section 8.3.3): the loop adds
// the 1 at the last byte and carries it up.
static void integer_abs(const uint8_t *content, size_t len, uint8_t below_zero, uint8_t *out) {
    uint8_t flip = below_zero != 0 ? 0xff : 0x00;
    unsigned carry = below_zero;
    for (size_t i = len; i > 0; i--) {
        unsigned sum = (unsigned)(uint8_t)(content[i - 1] ^ flip) + carry;
        out[i - 1] = (uint8_t)sum;
        carry = sum >> 8;
    }
}

int ch_x509_integer_read(const ch_x509_range *content, uint8_t *out, size_t out_cap,
                         size_t *out_len, uint8_t *negative) {
    if (!rest_ok(content) || out == NULL || out_len == NULL || negative == NULL) {
        return CH_EINVAL;
    }
    size_t len = content->len;
    if (len == 0 || len > CONTENT_LEN_MAX || !integer_is_shortest(content->bytes, len)) {
        return CH_EPROTO;
    }
    if (out_cap < len) {
        return CH_ECAP;
    }
    uint8_t below_zero = (uint8_t)(content->bytes[0] >> 7);
    integer_abs(content->bytes, len, below_zero, out);
    // The shortest form leaves one leading byte of 0 at most: the byte
    // before a positive value whose top bit is set, and the top byte of
    // a value such as -129, whose content is ff 7f.
    size_t skip = len > 1 && out[0] == 0 ? 1 : 0;
    memmove(out, out + skip, len - skip);
    *out_len = len - skip;
    *negative = below_zero;
    return CH_OK;
}

#endif // CH_X509_FIELDS

#endif // CH_TRUST_WEBPKI
