// The three calls of x509_fields_content.c, which the harnesses of
// x509_fields.c and x509_fields_values.c link in place of that file.
//
// Each stub holds its caller to the contract x509_fields_content.h
// states: the call reads the len bytes at content and no other byte. Each
// returns any answer that the contract allows: an OBJECT IDENTIFIER and a
// BIT STRING of no byte are refused, and any other value may be taken or
// refused. So a harness that links the stubs proves its reader for every
// answer of the content rules. proof/x509_content_harness.c proves the
// shipped bodies to the same contract, and to the rules of X.690 that
// each one holds.
//
// The shipped rules loop once for each byte of content, and the string
// rule calls ch_x509_character_next once for each character. A harness of
// a reader over 80 bytes would unwind each of those loops 81 times, so
// the stubs keep each reader's formula the one it was before the rules.
#include "x509_fields_content.h"

uint8_t nondet_u8(void);

static int any_answer(const uint8_t *content, size_t len) {
    __CPROVER_assert(len == 0 || __CPROVER_r_ok(content, len),
                     "a content rule reads the caller's bytes");
    return nondet_u8() & 1U;
}

int x509_object_identifier_ok(const uint8_t *content, size_t len) {
    return any_answer(content, len) && len != 0;
}

int x509_bit_string_ok(const uint8_t *content, size_t len) {
    return any_answer(content, len) && len != 0;
}

int x509_value_ok(uint8_t tag, const uint8_t *content, size_t len) {
    (void)tag;
    return any_answer(content, len);
}
