// The readers that x509_extension_check.c shares with the other four
// x509_extension_*.c files, which the harnesses of those files link in
// place of x509_extension_check.c (docs/decisions.md 264).
//
// Each stub holds its caller to the contract that
// proof/x509_extension_readers_harness.c proves of the shipped body. The
// reader's bytes are the caller's, and a reader with an error takes
// nothing. A call that takes a TLV moves the reader past two bytes or
// more, its first byte is the tag, and its content is the last bytes it
// took. A refusal may move the reader toward its end and may set its
// error. Each stub returns any answer that the contract allows. So a
// harness that links the stubs proves its file for every answer of the
// readers, and the harness of the readers proves the readers to it.
//
// The shipped readers call x509_der.c, whose length loop runs once for
// each byte of a length. A list in a list would unwind that loop at each
// call of each pass, and the formula of a value of 12 bytes did not leave
// symbolic execution in 25 minutes.
#include "x509_extension_check.h"

uint8_t nondet_u8(void);
size_t nondet_size_t(void);
int nondet_int(void);

// The rule of X.690 section 8.1.2.4 that x509_extension_any holds a tag
// byte to: a tag number under 31.
#define TAG_NUMBER_LONG_FORM 0x1f
#define TAG_INTEGER 0x02
#define TAG_OBJECT_IDENTIFIER 0x06
#define INTEGER_SIGN_BIT 0x80
// The least TLV: a tag byte and a length byte.
#define TLV_LEN_MIN 2

static void reader_is_the_callers(const rbuf *r) {
    __CPROVER_assert(r->off <= r->len, "a reader stays inside its bytes");
    __CPROVER_assert(r->len == 0 || __CPROVER_r_ok(r->p, r->len),
                     "a reader reads the caller's bytes");
}

// A refusal: the reader may move toward its end and may hold an error.
static int refuse(rbuf *r) {
    size_t off = nondet_size_t();
    __CPROVER_assume(off >= r->off && off <= r->len);
    r->off = off;
    r->err = nondet_int();
    return 0;
}

// One TLV of tag at r. On 1, *content is its content and r is past it.
static int take(rbuf *r, uint8_t tag, ch_x509_range *content) {
    reader_is_the_callers(r);
    size_t taken = nondet_size_t();
    size_t content_len = nondet_size_t();
    if (r->err || !(nondet_u8() & 1U) || taken < TLV_LEN_MIN || taken > rb_left(r) ||
        content_len > taken - TLV_LEN_MIN || r->p[r->off] != tag) {
        return refuse(r);
    }
    size_t start = r->off;
    content->bytes = r->p + start + taken - content_len;
    content->len = content_len;
    r->off = start + taken;
    return 1;
}

int x509_extension_tag_follows(const rbuf *r, uint8_t tag) {
    (void)tag;
    reader_is_the_callers(r);
    return !r->err && rb_left(r) > 0 && (nondet_u8() & 1U);
}

int x509_extension_end(const rbuf *r) {
    reader_is_the_callers(r);
    return !r->err && rb_left(r) == 0;
}

int x509_extension_bytes_are(const uint8_t *a, size_t len, const uint8_t *want, size_t want_len) {
    __CPROVER_assert(len == 0 || __CPROVER_r_ok(a, len), "a compare reads the caller's bytes");
    __CPROVER_assert(want_len == 0 || __CPROVER_r_ok(want, want_len),
                     "a compare reads its constant");
    return len == want_len && (nondet_u8() & 1U);
}

int x509_extension_open(rbuf *r, uint8_t tag, ch_x509_range *content) {
    return take(r, tag, content);
}

int x509_extension_any(rbuf *r, uint8_t *tag) {
    ch_x509_range content;
    uint8_t got = r->off < r->len ? r->p[r->off] : 0;
    if ((got & TAG_NUMBER_LONG_FORM) == TAG_NUMBER_LONG_FORM) {
        return refuse(r);
    }
    if (!take(r, got, &content)) {
        return 0;
    }
    if (tag != NULL) {
        *tag = got;
    }
    return 1;
}

int x509_extension_oid(rbuf *r, ch_x509_range *oid) {
    return take(r, TAG_OBJECT_IDENTIFIER, oid) && (oid->len != 0 || refuse(r));
}

int x509_extension_unsigned(rbuf *r, uint8_t tag, uint8_t *zero) {
    ch_x509_range content;
    if (!take(r, tag, &content)) {
        return 0;
    }
    if (content.len == 0 || (content.bytes[0] & INTEGER_SIGN_BIT) != 0) {
        return refuse(r);
    }
    if (zero != NULL) {
        *zero = content.len == 1 && content.bytes[0] == 0;
    }
    return 1;
}
