// Proves: the three calls of x509_fields_values.c are memory safe and
// free of UB over any bytes, and each keeps what x509_fields.h states:
//
//   - ch_x509_object_next answers 1, 0 or CH_EPROTO over any list of up
//     to VALUE_MAX bytes, 0 exactly for a list of no byte. On CH_EPROTO
//     the list and the identifier are as they were. On 1 the rest is the
//     end of the list as it was and is shorter, and the identifier is one
//     byte or more of the bytes the call took;
//   - ch_x509_basic_constraints_read answers CH_OK or CH_EPROTO over any
//     value of up to VALUE_MAX bytes, and a refusal writes nothing. On
//     CH_OK cA is 0 or 1, and a pathLenConstraint lies in the value, is
//     not negative and is in its shortest form;
//   - ch_x509_key_usage_read answers CH_OK or CH_EPROTO over any value of
//     up to VALUE_MAX bytes, and a refusal writes nothing. On CH_OK the
//     mask holds the nine named bits alone, and the value is the one DER
//     encoding of that mask, which this harness writes itself. A second
//     arm proves that the call reads every mask of the nine bits from
//     that encoding.
//
// x509_fields_values.c, x509_der.c and buf.c are real.
//
// Bounds. VALUE_MAX is 10 bytes. The longest KeyUsage is 5 bytes. A
// BasicConstraints of 10 bytes holds cA and a pathLenConstraint of 2
// bytes, and the reader reads the INTEGER's content by its length. A list
// of 10 bytes holds up to five identifiers. bin/x509_fields_test holds
// every KeyUsage of up to two bytes of bits.
#include "harness.h"

#include <string.h>

#include "x509_fields.h"

uint16_t nondet_u16(void);

#define VALUE_MAX 10
#define KEY_USAGE_LEN_MAX 5
#define KEY_USAGE_NAMED 0x1ffU

static uint8_t bytes[VALUE_MAX];
static size_t bytes_len;

static void prove_object(void) {
    ch_x509_range before = {bytes, bytes_len};
    ch_x509_range rest = before;
    ch_x509_range oid = {NULL, 0};
    int got = ch_x509_object_next(&rest, &oid);
    __CPROVER_assert(got == 1 || got == 0 || got == CH_EPROTO, "object: the three results");
    __CPROVER_assert((got == 0) == (before.len == 0), "object: 0 exactly for a list of no byte");
    if (got != 1) {
        __CPROVER_assert(rest.bytes == before.bytes && rest.len == before.len &&
                             oid.bytes == NULL && oid.len == 0,
                         "object: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(rest.len < before.len && rest.bytes + rest.len == before.bytes + before.len,
                     "object: the rest is the list's end, and shorter");
    __CPROVER_assert(oid.len >= 1 && oid.bytes >= before.bytes && oid.bytes + oid.len <= rest.bytes,
                     "object: the identifier lies in the bytes the call took");
}

static void prove_constraints(void) {
    ch_x509_range value = {bytes, bytes_len};
    ch_x509_basic_constraints read;
    ch_x509_basic_constraints mark;
    fill_nondet((uint8_t *)&read, sizeof read);
    memcpy(&mark, &read, sizeof read);
    int got = ch_x509_basic_constraints_read(&value, &read);
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "constraints: two results");
    if (got != CH_OK) {
        __CPROVER_assert(memcmp(&read, &mark, sizeof read) == 0,
                         "constraints: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(read.ca <= 1, "constraints: cA is 0 or 1");
    if (read.path_len.len == 0) {
        return;
    }
    const uint8_t *p = read.path_len.bytes;
    size_t n = read.path_len.len;
    __CPROVER_assert(p >= bytes && p + n <= bytes + bytes_len, "constraints: the path lies in it");
    __CPROVER_assert((p[0] & 0x80) == 0, "constraints: the path is not negative");
    __CPROVER_assert(n == 1 || p[0] != 0 || (p[1] & 0x80) != 0,
                     "constraints: the path is in its shortest form");
}

// The one DER encoding of a KeyUsage of mask (X.690 section 11.2),
// written apart from the reader. Returns its length.
static size_t key_usage_encode(uint16_t mask, uint8_t out[KEY_USAGE_LEN_MAX]) {
    out[0] = 0x03;
    if (mask == 0) {
        out[1] = 0x01;
        out[2] = 0x00;
        return 3;
    }
    unsigned highest = (mask & 0x100U) != 0 ? 8U : 0U;
    for (unsigned i = 0; i < 8; i++) {
        if ((mask & 0x100U) == 0 && ((mask >> i) & 1U) != 0) {
            highest = i;
        }
    }
    size_t data_len = highest / 8 + 1;
    out[1] = (uint8_t)(1 + data_len);
    out[2] = (uint8_t)(7 - highest % 8);
    uint8_t first = 0;
    for (unsigned j = 0; j < 8; j++) {
        first = (uint8_t)(first | (((mask >> j) & 1U) << (7 - j)));
    }
    out[3] = first;
    out[4] = 0x80;
    return 2 + 1 + data_len;
}

static void prove_key_usage(void) {
    ch_x509_range value = {bytes, bytes_len};
    uint16_t bits = nondet_u16();
    uint16_t mark = bits;
    int got = ch_x509_key_usage_read(&value, &bits);
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "key usage: two results");
    if (got != CH_OK) {
        __CPROVER_assert(bits == mark, "key usage: a refusal writes nothing");
        return;
    }
    __CPROVER_assert((bits & ~KEY_USAGE_NAMED) == 0, "key usage: the nine named bits alone");
    uint8_t der[KEY_USAGE_LEN_MAX];
    size_t der_len = key_usage_encode(bits, der);
    __CPROVER_assert(der_len == bytes_len && memcmp(der, bytes, der_len) == 0,
                     "key usage: the value is the one encoding of its bits");
}

static void prove_key_usage_complete(void) {
    uint16_t mask = nondet_u16();
    __CPROVER_assume((mask & ~KEY_USAGE_NAMED) == 0);
    uint8_t der[KEY_USAGE_LEN_MAX];
    size_t der_len = key_usage_encode(mask, der);
    ch_x509_range value = {der, der_len};
    uint16_t bits = 0;
    __CPROVER_assert(ch_x509_key_usage_read(&value, &bits) == CH_OK && bits == mask,
                     "key usage: every mask reads from its encoding");
}

int main(void) {
    fill_nondet(bytes, sizeof bytes);
    bytes_len = nondet_size_t();
    __CPROVER_assume(bytes_len <= sizeof bytes);
    uint8_t which = nondet_u8();
    if (which == 0) {
        prove_object();
    } else if (which == 1) {
        prove_constraints();
    } else if (which == 2) {
        prove_key_usage();
    } else {
        prove_key_usage_complete();
    }
    return 0;
}
