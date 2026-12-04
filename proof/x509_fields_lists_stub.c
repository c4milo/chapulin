// Four readers of x509_fields.c, under the names of x509_fields_read.h,
// which the harnesses of x509_extension_names.c,
// x509_extension_policies.c and x509_extension_resources.c link in place
// of that file (docs/decisions.md 264).
//
// Each stub holds its caller to what x509_fields.h states and what
// proof/x509_fields_harness.c proves of the shipped body.
// x509_sequence_open gives a content that ends the TLV after its first
// two bytes, or writes nothing. Each call that takes an item off a list
// returns 0 exactly for a list of no byte. It returns CH_EPROTO with
// nothing written and the list as it was, or 1 with the list two bytes
// shorter or more and the item's ranges in the bytes it took. A
// GeneralName's tag is a context tag. Each stub returns any answer that
// those rules allow, so a harness that links the stubs proves its file
// for every answer of the readers.
#include "x509_fields_read.h"

uint8_t nondet_u8(void);
size_t nondet_size_t(void);

// The least TLV: a tag byte and a length byte.
#define TLV_LEN_MIN 2
// The class bits of a tag byte, and those of a context tag (X.690
// section 8.1.2.2).
#define TAG_CLASS_MASK 0xc0
#define TAG_CLASS_CONTEXT 0x80

static void range_is_the_callers(const ch_x509_range *range) {
    __CPROVER_assert(range->len == 0 || __CPROVER_r_ok(range->bytes, range->len),
                     "a reader reads the caller's bytes");
}

int x509_sequence_open(const ch_x509_range *tlv, ch_x509_range *content) {
    range_is_the_callers(tlv);
    size_t len = nondet_size_t();
    if (!(nondet_u8() & 1U) || tlv->len < TLV_LEN_MIN || len > tlv->len - TLV_LEN_MIN) {
        return CH_EPROTO;
    }
    content->bytes = tlv->bytes + (tlv->len - len);
    content->len = len;
    return CH_OK;
}

// The first step of a list reader. Returns 1 with *item a range in the
// bytes taken and *rest past them, or 0 or CH_EPROTO with *rest as it was.
static int take_item(ch_x509_range *rest, ch_x509_range *item) {
    range_is_the_callers(rest);
    if (rest->len == 0) {
        return 0;
    }
    size_t taken = nondet_size_t();
    size_t start = nondet_size_t();
    size_t len = nondet_size_t();
    if (!(nondet_u8() & 1U) || taken < TLV_LEN_MIN || taken > rest->len || start > taken ||
        len > taken - start) {
        return CH_EPROTO;
    }
    item->bytes = rest->bytes + start;
    item->len = len;
    rest->bytes += taken;
    rest->len -= taken;
    return 1;
}

int x509_name_next(ch_x509_range *rest, ch_x509_range *attributes) {
    ch_x509_range item;
    int got = take_item(rest, &item);
    if (got == 1) {
        *attributes = item;
    }
    return got;
}

int x509_attribute_next(ch_x509_range *rest, ch_x509_attribute *attribute) {
    ch_x509_range before = *rest;
    ch_x509_range type;
    int got = take_item(rest, &type);
    if (got != 1) {
        return got;
    }
    size_t start = nondet_size_t();
    size_t len = nondet_size_t();
    size_t taken = before.len - rest->len;
    __CPROVER_assume(start <= taken && len <= taken - start);
    attribute->type = type;
    attribute->value_tag = nondet_u8();
    attribute->value.bytes = before.bytes + start;
    attribute->value.len = len;
    return 1;
}

int x509_general_name_next(ch_x509_range *rest, ch_x509_general_name *name) {
    ch_x509_range value;
    int got = take_item(rest, &value);
    if (got != 1) {
        return got;
    }
    uint8_t tag = nondet_u8();
    __CPROVER_assume((tag & TAG_CLASS_MASK) == TAG_CLASS_CONTEXT);
    name->tag = tag;
    name->value = value;
    return 1;
}
