// Proves x509_extension_or_address.c (docs/decisions.md 264): the check
// of an x400Address's content, one ORAddress, as
// proof/x509_extension_entry.h states. The content here is the
// SEQUENCE's content, so a content of no byte lacks the
// built-in-standard-attributes and is refused. One extension attribute
// takes 13 bytes, so VALUE_MAX is 16.
#define VALUE_MAX 16

#include "x509_extension_entry.h"

static int check(uint8_t which, const ch_x509_range *value) {
    (void)which;
    return x509_extension_or_address(value);
}

static int empty_may_be_taken(uint8_t which) {
    (void)which;
    return 0;
}
