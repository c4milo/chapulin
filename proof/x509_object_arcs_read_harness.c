// Proves: ch_x509_object_arcs_read (docs/decisions.md 281) is memory safe
// and free of UB over any content of up to CONTENT_MAX bytes and any
// arc_max, and keeps what x509_fields.h states:
//
//   - it answers CH_EINVAL exactly for a NULL pointer, and for a range of
//     a NULL pointer under a length that is not 0;
//   - it answers CH_EPROTO exactly for content that is no OBJECT
//     IDENTIFIER's content: no byte, a subidentifier that starts with a
//     byte of 0x80, or a last byte that does not end a subidentifier
//     (X.690 section 8.19.2);
//   - it answers CH_ECAP exactly for the rest where arc_max is
//     oid->len or less, or where a subidentifier passes 64 bits;
//   - on CH_OK it writes one arc more than the content holds
//     subidentifiers, and no more;
//   - on any other answer it writes nothing.
//
// x509_object_arcs_values_harness.c includes this file with
// ARCS_CHECK_VALUES set, and proves one claim more over fewer bytes: on
// CH_OK the first two arcs are X and Y with X * 40 + Y the first
// subidentifier, X at most 2 and Y below 40 where X is below 2 (X.690
// section 8.19.4), and each later arc is its subidentifier. At 11 bytes
// the two claims in one formula took 136 s, past the fast tier's two
// minutes, and apart they take a fraction of it.
//
// The harness tells a subidentifier past 64 bits by its count of digits
// alone: a subidentifier of k digits with no padding is at least
// 128^(k - 1), and below 128^k, so it passes 64 bits for k of 11 or more,
// and for k of 10 with a first digit above 1, since 128^9 is 2^63. The
// array of arcs holds CONTENT_MAX + 1 entries, the most the call may
// write, so a write past them is a write past the array, whatever arc_max
// says. x509_fields_content.c and buf.c are real.
#include "harness.h"

#include "x509_fields.h"

// One subidentifier of ten bytes, the least that passes 64 bits, and one
// byte more, so that the next subidentifier may pass it too.
#ifndef CONTENT_MAX
#define CONTENT_MAX 11
#endif
#define ARCS_ROOM (CONTENT_MAX + 1)
#define ARM_NULL_OID 1
#define ARM_NULL_ARCS 2
#define ARM_NULL_COUNT 3
#define ARM_NULL_BYTES 4
#define ARC_SENTINEL 0xa5a5a5a5a5a5a5a5ULL
#define COUNT_SENTINEL ((size_t)0xa5a5)
#define DIGITS_64_BITS 10

static uint8_t content[CONTENT_MAX];
static uint64_t arcs[ARCS_ROOM];

// The harness's own reading of the len bytes at start: the value of each
// whole subidentifier, which wraps where wide is set, their count, and
// whether the content is an OBJECT IDENTIFIER's content.
typedef struct {
    uint64_t values[CONTENT_MAX];
    size_t count;
    int well_formed;
    int wide;
} reading;

static void read_content(const uint8_t *start, size_t len, reading *out) {
    uint64_t value = 0;
    size_t digits = 0;
    uint8_t lead = 0;
    int padded = 0;
    out->count = 0;
    out->wide = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t byte = start[i];
        if (digits == 0) {
            lead = byte & 0x7f;
            padded |= byte == 0x80;
        }
        value = (value << 7) | (byte & 0x7f);
        digits++;
        if ((byte & 0x80) == 0) {
            out->wide |= digits > DIGITS_64_BITS || (digits == DIGITS_64_BITS && lead > 1);
            out->values[out->count] = value;
            out->count++;
            value = 0;
            digits = 0;
        }
    }
    out->well_formed = len != 0 && !padded && digits == 0;
}

static int untouched_from(size_t from) {
    int same = 1;
    for (size_t i = from; i < ARCS_ROOM; i++) {
        same &= arcs[i] == ARC_SENTINEL;
    }
    return same;
}

#ifdef ARCS_CHECK_VALUES
// Whether arcs holds the reading's arcs: the first subidentifier split
// into X and Y, and each later one as it is.
static int arcs_hold(const reading *r) {
    int split = arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] < 40) && r->values[0] >= arcs[0] * 40 &&
                arcs[1] == r->values[0] - arcs[0] * 40;
    for (size_t i = 1; i < r->count; i++) {
        split &= arcs[i + 1] == r->values[i];
    }
    return split;
}
#endif

int main(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= CONTENT_MAX);
    fill_nondet(content, CONTENT_MAX);
    const uint8_t *start = content + (CONTENT_MAX - len);
    ch_x509_range oid = {start, len};
    size_t arc_max = nondet_size_t();
    uint8_t arm = nondet_u8();
    if (arm == ARM_NULL_BYTES) {
        oid.bytes = NULL;
    }
    for (size_t i = 0; i < ARCS_ROOM; i++) {
        arcs[i] = ARC_SENTINEL;
    }
    size_t count = COUNT_SENTINEL;
    int refused = arm == ARM_NULL_OID || arm == ARM_NULL_ARCS || arm == ARM_NULL_COUNT ||
                  (arm == ARM_NULL_BYTES && len != 0);
    int got = ch_x509_object_arcs_read(arm == ARM_NULL_OID ? NULL : &oid,
                                       arm == ARM_NULL_ARCS ? NULL : arcs, arc_max,
                                       arm == ARM_NULL_COUNT ? NULL : &count);
    __CPROVER_assert((got == CH_EINVAL) == refused, "CH_EINVAL exactly for a NULL pointer");
    if (refused) {
        __CPROVER_assert(count == COUNT_SENTINEL && untouched_from(0),
                         "nothing written on CH_EINVAL");
        return 0;
    }
    reading r;
    read_content(oid.bytes == NULL ? content : start, len, &r);
    __CPROVER_assert((got == CH_EPROTO) == !r.well_formed,
                     "CH_EPROTO exactly for no identifier's content");
    __CPROVER_assert((got == CH_ECAP) == (r.well_formed && (arc_max <= len || r.wide)),
                     "CH_ECAP exactly for a short room or a subidentifier past 64 bits");
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO || got == CH_ECAP, "no other answer");
    if (got != CH_OK) {
        __CPROVER_assert(count == COUNT_SENTINEL && untouched_from(0), "nothing written");
        return 0;
    }
    __CPROVER_assert(count == r.count + 1, "one arc more than the subidentifiers");
    __CPROVER_assert(untouched_from(count), "no arc written past the count");
#ifdef ARCS_CHECK_VALUES
    __CPROVER_assert(arcs_hold(&r), "the arcs are the subidentifiers, the first split in two");
#endif
    return 0;
}
