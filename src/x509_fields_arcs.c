// ch_x509_object_arcs_read (docs/decisions.md 281): the arcs of an
// OBJECT IDENTIFIER. Contract in x509_fields.h. This is a certificate
// file (INV-5), as x509_fields.c is: it reads a range that the other
// readers gave, and no session calls it. It holds the content to
// x509_fields_content.c's rule first, so it takes the identifiers that
// the other readers give. Outside an X509_FIELDS build it holds nothing.
#include "x509_fields.h"

#ifdef CH_X509_FIELDS

#include "buf.h"
#include "x509_fields_content.h"

// A subidentifier's bytes: the high bit says that another byte follows,
// and the low seven bits are the next digit in base 128 (X.690 section
// 8.19.2).
#define SUBIDENTIFIER_MORE 0x80
#define SUBIDENTIFIER_DIGIT 0x7f
#define SUBIDENTIFIER_DIGIT_BITS 7
// A value whose bits above the low 57 hold a 1 does not take one more
// digit of seven bits in 64 bits.
#define SUBIDENTIFIER_CARRY_SHIFT (64 - SUBIDENTIFIER_DIGIT_BITS)
// The first subidentifier is X * 40 + Y. X is 0 or 1 with Y below 40,
// or X is 2 with any Y (X.690 section 8.19.4). So a value below 40 is
// under X 0, one below 80 under X 1, and any other under X 2.
#define FIRST_ARC_STEP 40
#define FIRST_ARC_ONE 1
#define FIRST_ARC_TWO 2

// Reads one subidentifier off r to *value. Returns 0 for a value of more
// than 64 bits. r holds content that x509_object_identifier_ok took, so
// each subidentifier ends inside it.
static int subidentifier_read(rbuf *r, uint64_t *value) {
    uint64_t read = 0;
    uint8_t byte = SUBIDENTIFIER_MORE;
    while ((byte & SUBIDENTIFIER_MORE) != 0 && rb_left(r) != 0) {
        byte = rb_u8(r);
        if ((read >> SUBIDENTIFIER_CARRY_SHIFT) != 0) {
            return 0;
        }
        read = (read << SUBIDENTIFIER_DIGIT_BITS) | (byte & SUBIDENTIFIER_DIGIT);
    }
    *value = read;
    return 1;
}

// The count of arcs in content, or 0 for a subidentifier of more than 64
// bits. Writes no arc.
static size_t arcs_counted(const ch_x509_range *oid) {
    rbuf r;
    rb_init(&r, oid->bytes, oid->len);
    size_t count = 1; // the first subidentifier holds two arcs
    uint64_t value = 0;
    while (rb_left(&r) != 0) {
        if (!subidentifier_read(&r, &value)) {
            return 0;
        }
        count++;
    }
    return count;
}

// Writes the arcs of content, which arcs_counted counted, to arcs.
static void arcs_write(const ch_x509_range *oid, uint64_t *arcs) {
    rbuf r;
    rb_init(&r, oid->bytes, oid->len);
    uint64_t first = 0;
    (void)subidentifier_read(&r, &first);
    uint64_t first_arc = 0;
    if (first >= FIRST_ARC_TWO * FIRST_ARC_STEP) {
        first_arc = FIRST_ARC_TWO;
    } else if (first >= FIRST_ARC_STEP) {
        first_arc = FIRST_ARC_ONE;
    }
    arcs[0] = first_arc;
    arcs[1] = first - first_arc * FIRST_ARC_STEP;
    size_t count = 2;
    while (rb_left(&r) != 0) {
        (void)subidentifier_read(&r, &arcs[count]);
        count++;
    }
}

int ch_x509_object_arcs_read(const ch_x509_range *oid, uint64_t *arcs, size_t arc_max,
                             size_t *arc_count) {
    if (oid == NULL || arcs == NULL || arc_count == NULL ||
        (oid->bytes == NULL && oid->len != 0)) {
        return CH_EINVAL;
    }
    // X.690 section 8.19.2: one subidentifier or more, each in its fewest
    // bytes, the last one whole.
    if (!x509_object_identifier_ok(oid->bytes, oid->len)) {
        return CH_EPROTO;
    }
    if (arc_max <= oid->len) {
        return CH_ECAP;
    }
    size_t count = arcs_counted(oid);
    if (count == 0) {
        return CH_ECAP;
    }
    arcs_write(oid, arcs);
    *arc_count = count;
    return CH_OK;
}

#endif // CH_X509_FIELDS
