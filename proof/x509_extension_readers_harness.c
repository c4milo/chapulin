// Proves the readers that x509_extension_check.c shares with the other
// four x509_extension_*.c files (docs/decisions.md 261), over a reader of
// any BYTES_MAX bytes at any offset and with any error. Each reader keeps
// the contract that proof/x509_extension_readers_stub.c holds its callers
// to:
//
//   - a reader stays inside its bytes, and its bytes and length do not
//     change;
//   - a call that takes a TLV had a reader with no error, and leaves it
//     with none. It moves the reader past two bytes or more, its first
//     byte is the tag, and its content is the last bytes it took;
//   - x509_extension_any takes a tag number under 31 and writes the tag
//     byte. x509_extension_oid takes an OBJECT IDENTIFIER of one byte or
//     more. x509_extension_unsigned takes one byte or more whose top bit
//     is clear, and writes whether the value is 0;
//   - a refusal moves the reader toward its end, or leaves it;
//   - x509_extension_tag_follows answers 1 only for a reader with no
//     error whose next byte is the tag, and moves nothing.
//     x509_extension_end and x509_extension_bytes_are answer as their
//     header states.
//
// x509_der.c, buf.c and ct.c are real. It links
// proof/x509_fields_content_stub.c in place of x509_fields_content.c and
// proof/x509_extension_checks_stub.c in place of the other files, as the
// harness of the checks in x509_extension_check.c does.
#include "harness.h"

#include "x509_extension_check.h"

#define BYTES_MAX 12
#define TAG_OBJECT_IDENTIFIER 0x06
#define TAG_NUMBER_LONG_FORM 0x1f
#define INTEGER_SIGN_BIT 0x80
#define TLV_LEN_MIN 2

static uint8_t bytes[BYTES_MAX];

int nondet_int(void);

// What one call that may take a TLV did: start and error are the
// reader's offset and error before the call.
static void check_take(int got, const rbuf *r, size_t start, int error,
                       const ch_x509_range *content) {
    __CPROVER_assert(got == 1 || got == 0, "a reader answers 1 or 0");
    __CPROVER_assert(r->off >= start && r->off <= r->len, "a reader moves toward its end");
    if (got != 1) {
        return;
    }
    __CPROVER_assert(error == 0 && r->err == 0, "a reader with an error takes nothing");
    __CPROVER_assert(r->off >= start + TLV_LEN_MIN, "a TLV takes two bytes or more");
    if (content != NULL) {
        __CPROVER_assert(content->bytes >= r->p + start + TLV_LEN_MIN &&
                             content->bytes + content->len == r->p + r->off,
                         "the content is the last bytes taken");
    }
}

static void prove_reader(rbuf *r, uint8_t which, uint8_t tag) {
    size_t start = r->off;
    int error = r->err;
    ch_x509_range content = {NULL, 0};
    if (which == 0) {
        int got = x509_extension_open(r, tag, &content);
        check_take(got, r, start, error, &content);
        __CPROVER_assert(got != 1 || r->p[start] == tag, "open: the tag");
    } else if (which == 1) {
        uint8_t got_tag = 0;
        int got = x509_extension_any(r, &got_tag);
        check_take(got, r, start, error, NULL);
        __CPROVER_assert(got != 1 || (got_tag == r->p[start] &&
                                      (got_tag & TAG_NUMBER_LONG_FORM) != TAG_NUMBER_LONG_FORM),
                         "any: the tag byte, of a number under 31");
    } else if (which == 2) {
        int got = x509_extension_oid(r, &content);
        check_take(got, r, start, error, &content);
        __CPROVER_assert(got != 1 || (r->p[start] == TAG_OBJECT_IDENTIFIER && content.len >= 1),
                         "oid: an OBJECT IDENTIFIER of one byte or more");
    } else {
        // A copy of the reader opens the same TLV, so the harness sees the
        // content that x509_extension_unsigned read.
        rbuf copy = *r;
        int opened = x509_extension_open(&copy, tag, &content);
        uint8_t zero = 7;
        int got = x509_extension_unsigned(r, tag, &zero);
        check_take(got, r, start, error, NULL);
        __CPROVER_assert(got == 1 || zero == 7, "unsigned: a refusal writes nothing");
        __CPROVER_assert(got != 1 || (opened && copy.off == r->off && content.len >= 1 &&
                                      (content.bytes[0] & INTEGER_SIGN_BIT) == 0),
                         "unsigned: one byte or more, not below zero");
        __CPROVER_assert(got != 1 || zero == (content.len == 1 && content.bytes[0] == 0),
                         "unsigned: whether the value is 0");
    }
}

static void prove_predicates(const rbuf *r, uint8_t tag) {
    rbuf before = *r;
    int follows = x509_extension_tag_follows(r, tag);
    __CPROVER_assert(r->off == before.off && r->err == before.err, "tag_follows moves nothing");
    __CPROVER_assert(follows == (r->err == 0 && r->off < r->len && r->p[r->off] == tag),
                     "tag_follows: the next byte is the tag");
    int end = x509_extension_end(r);
    __CPROVER_assert(end == (r->err == 0 && r->off == r->len), "end: no error and no byte left");
    size_t want_len = nondet_size_t();
    __CPROVER_assume(want_len <= BYTES_MAX);
    int same = x509_extension_bytes_are(r->p, r->len, bytes, want_len);
    __CPROVER_assert(same == 0 || same == 1, "bytes_are answers 1 or 0");
    __CPROVER_assert(!same || r->len == want_len, "bytes_are: the same length");
}

int main(void) {
    size_t len = nondet_size_t();
    size_t off = nondet_size_t();
    __CPROVER_assume(len <= BYTES_MAX && off <= len);
    fill_nondet(bytes, BYTES_MAX);
    rbuf r;
    rb_init(&r, bytes + (BYTES_MAX - len), len);
    r.off = off;
    r.err = nondet_int();
    uint8_t which = nondet_u8();
    uint8_t tag = nondet_u8();
    if (which < 4) {
        prove_reader(&r, which, tag);
    } else {
        prove_predicates(&r, tag);
    }
    __CPROVER_assert(r.p == bytes + (BYTES_MAX - len) && r.len == len,
                     "a reader's bytes and length do not change");
    return 0;
}
