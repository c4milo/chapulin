// The check of an x400Address in x509_extension_or_address.c, which the
// harness of x509_extension_names.c links in place of that file
// (docs/decisions.md 264). The stub reads the caller's bytes and returns
// any answer, 1 or 0. proof/x509_extension_or_address_harness.c proves
// the shipped body over any content.
#include "x509_extension_check.h"

uint8_t nondet_u8(void);

int x509_extension_or_address(const ch_x509_range *content) {
    __CPROVER_assert(content->len == 0 || __CPROVER_r_ok(content->bytes, content->len),
                     "a check reads the caller's bytes");
    return nondet_u8() & 1U;
}
