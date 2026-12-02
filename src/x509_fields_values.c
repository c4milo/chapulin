// Readers of three extensions' values: basicConstraints, keyUsage and the
// identifiers of an extendedKeyUsage. Contract in x509_fields.h. This is
// a certificate file (INV-5), as x509_fields.c is: it reads DER through
// x509_der.c's canonical readers, gives the caller values and ranges
// inside the bytes it passed, and judges no value against a profile.
// Outside an X509_FIELDS build it holds nothing.
#include "x509_fields.h"

#ifdef CH_X509_FIELDS

#include "buf.h"
#include "x509_der.h"

#define TAG_BOOLEAN 0x01
#define TAG_INTEGER 0x02
#define TAG_BIT_STRING 0x03
#define TAG_OBJECT_IDENTIFIER 0x06
#define TAG_SEQUENCE 0x30

// cA TRUE, the BOOLEAN whole: DER writes TRUE as 0xff (X.690 section
// 11.1), and leaves out a FALSE that is the default (X.690 section 11.5).
static const uint8_t ca_true[] = {TAG_BOOLEAN, 0x01, 0xff};

// KeyUsage names nine bits, digitalSignature (0) to decipherOnly (8)
// (RFC 5280 section 4.2.1.3). Their BIT STRING holds two bytes of bits
// at most, and the second of them holds bit 8 alone.
#define KEY_USAGE_BITS 9
#define KEY_USAGE_BYTES_MAX 2
#define KEY_USAGE_SECOND_BYTE_BITS 0x80
// The bits of a byte that the count of unused bits marks unused.
#define UNUSED_MASK(unused) ((uint8_t)((1U << (unused)) - 1U))

// Whether the next byte is tag. r is not advanced.
static int tag_follows(const rbuf *r, uint8_t tag) {
    rbuf next = *r;
    uint8_t got = rb_u8(&next);
    return !next.err && got == tag;
}

// The content of an INTEGER that is not negative and is in its shortest
// form (X.690 section 8.3.2): its first nine bits are not all 0, and its
// top bit is clear.
static int read_unsigned(rbuf *r, ch_x509_range *content) {
    size_t len = 0;
    if (!x509_read_header(r, TAG_INTEGER, &len) || len == 0) {
        return 0;
    }
    const uint8_t *bytes = rb_bytes(r, len);
    if (bytes == NULL || (bytes[0] & 0x80) != 0) {
        return 0;
    }
    if (len > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0) {
        return 0;
    }
    content->bytes = bytes;
    content->len = len;
    return 1;
}

int ch_x509_basic_constraints_read(const ch_x509_range *value,
                                   ch_x509_basic_constraints *constraints) {
    if (value == NULL || (value->bytes == NULL && value->len != 0) || constraints == NULL) {
        return CH_EINVAL;
    }
    rbuf r;
    size_t len = 0;
    ch_x509_basic_constraints read = {
        0, {NULL, 0}
    };
    rb_init(&r, value->bytes, value->len);
    // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
    // pathLenConstraint INTEGER (0..MAX) OPTIONAL } (RFC 5280 section
    // 4.2.1.9), which fills the value.
    if (!x509_read_header(&r, TAG_SEQUENCE, &len) || len != rb_left(&r)) {
        return CH_EPROTO;
    }
    if (tag_follows(&r, TAG_BOOLEAN)) {
        if (!x509_read_exact(&r, ca_true, sizeof ca_true)) {
            return CH_EPROTO;
        }
        read.ca = 1;
    }
    if (rb_left(&r) != 0 && !read_unsigned(&r, &read.path_len)) {
        return CH_EPROTO;
    }
    if (r.err || rb_left(&r) != 0) {
        return CH_EPROTO;
    }
    *constraints = read;
    return CH_OK;
}

// The bits of a named bit list's last byte: the lowest bit in use must
// be 1, since DER removes the trailing 0 bits (X.690 section 11.2.2), and
// the unused bits must be 0 (X.690 section 11.2.1).
static int last_byte_ok(uint8_t last, uint8_t unused) {
    return (last & UNUSED_MASK(unused)) == 0 && ((last >> unused) & 1U) == 1U;
}

// Whether the data_len bytes of bits at data, whose last byte has unused
// bits that the count before them counts, are a KeyUsage in DER. The
// count is 0 to 7 (X.690 section 8.6.2.2), and a string of no bit counts
// 0 (X.690 section 8.6.2.3).
static int key_usage_bits_ok(const uint8_t *data, size_t data_len, uint8_t unused) {
    if (unused > 7 || (data_len == 0 && unused != 0)) {
        return 0;
    }
    if (data_len > 0 && !last_byte_ok(data[data_len - 1], unused)) {
        return 0;
    }
    // A bit past decipherOnly has no name in the type.
    return data_len < KEY_USAGE_BYTES_MAX || (data[1] & (uint8_t)~KEY_USAGE_SECOND_BYTE_BITS) == 0;
}

// The mask of the bits at data. A BIT STRING's first bit is the most
// significant bit of its first byte (X.690 section 8.6.2.1), so bit i of
// the string is bit 7 - i % 8 of byte i / 8.
static uint16_t key_usage_mask(const uint8_t *data, size_t data_len) {
    uint16_t mask = 0;
    for (size_t i = 0; i < KEY_USAGE_BITS; i++) {
        size_t byte = i / 8;
        if (byte < data_len && ((data[byte] >> (7 - i % 8)) & 1U) != 0) {
            mask = (uint16_t)(mask | (1U << i));
        }
    }
    return mask;
}

int ch_x509_key_usage_read(const ch_x509_range *value, uint16_t *bits) {
    if (value == NULL || (value->bytes == NULL && value->len != 0) || bits == NULL) {
        return CH_EINVAL;
    }
    rbuf r;
    size_t len = 0;
    rb_init(&r, value->bytes, value->len);
    // KeyUsage ::= BIT STRING, which fills the value: a count of unused
    // bits, then up to two bytes of bits.
    if (!x509_read_header(&r, TAG_BIT_STRING, &len) || len != rb_left(&r) || len == 0 ||
        len > 1 + KEY_USAGE_BYTES_MAX) {
        return CH_EPROTO;
    }
    uint8_t unused = rb_u8(&r);
    const uint8_t *data = rb_bytes(&r, len - 1);
    if (r.err || data == NULL || !key_usage_bits_ok(data, len - 1, unused)) {
        return CH_EPROTO;
    }
    *bits = key_usage_mask(data, len - 1);
    return CH_OK;
}

int ch_x509_object_next(ch_x509_range *rest, ch_x509_range *oid) {
    if (rest == NULL || (rest->bytes == NULL && rest->len != 0) || oid == NULL) {
        return CH_EINVAL;
    }
    if (rest->len == 0) {
        return 0;
    }
    rbuf r;
    size_t len = 0;
    rb_init(&r, rest->bytes, rest->len);
    if (!x509_read_header(&r, TAG_OBJECT_IDENTIFIER, &len) || len == 0) {
        return CH_EPROTO;
    }
    const uint8_t *bytes = rb_bytes(&r, len);
    if (bytes == NULL) {
        return CH_EPROTO;
    }
    oid->bytes = bytes;
    oid->len = len;
    rest->len = rb_left(&r);
    rest->bytes = rb_bytes(&r, rest->len);
    return 1;
}

#endif // CH_X509_FIELDS
