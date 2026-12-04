// The body of the five harnesses of x509_extension_resources.c
// (docs/decisions.md 264), one for each arm: x509_extension_address_blocks
// (arm 0, ipAddrBlocks), x509_extension_as_identifiers (arm 1,
// autonomousSysIds), x509_extension_proxy (arm 2, proxyCertInfo),
// x509_extension_address_choice (arm 3, one IPAddressChoice read alone)
// and x509_extension_as_choice (arm 4, one ASIdentifierChoice read alone,
// under either of its tags). Each proves its check as
// proof/x509_extension_entry.h states. A harness includes
// x509_extension_resources.c before this file, to reach its static
// functions: an address range inside an IPAddrBlocks takes 10 bytes
// before its content, so a value of VALUE_MAX bytes does not reach its
// second address through arm 0.
#ifndef CH_PROOF_X509_EXTENSION_RESOURCES_CASES_H
#define CH_PROOF_X509_EXTENSION_RESOURCES_CASES_H

#define VALUE_MAX 12

#include "x509_extension_entry.h"

#define TAG_CHOICE_FIRST 0xa0

static int check(uint8_t which, const ch_x509_range *value) {
    rbuf r;
    rb_init(&r, value->bytes, value->len);
    switch (which) {
    case 0:
        return x509_extension_address_blocks_ok(value);
    case 1:
        return x509_extension_as_identifiers_ok(value);
    case 2:
        return x509_extension_proxy_ok(value);
    case 3:
        return address_choice_ok(&r);
    default:
        return as_choice_ok(&r, (uint8_t)(TAG_CHOICE_FIRST + (nondet_u8() & 1U)));
    }
}

static int empty_may_be_taken(uint8_t which) {
    (void)which;
    return 0;
}

#endif // CH_PROOF_X509_EXTENSION_RESOURCES_CASES_H
