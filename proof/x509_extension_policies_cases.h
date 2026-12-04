// The body of the four harnesses of x509_extension_policies.c
// (docs/decisions.md 261), one for each arm: x509_extension_policies (arm
// 0, certificatePolicies), x509_extension_policy_mappings (arm 1),
// x509_extension_user_notice (arm 2, one user notice read alone) and
// x509_extension_qualifier (arm 3, one policy qualifier read alone). Each
// proves its check as proof/x509_extension_entry.h states. A harness
// includes x509_extension_policies.c before this file, to reach its
// static functions: a qualifier inside a certificatePolicies takes 9
// bytes before its content, so a value of VALUE_MAX bytes does not reach
// a notice's numbers through arm 0.
#ifndef CH_PROOF_X509_EXTENSION_POLICIES_CASES_H
#define CH_PROOF_X509_EXTENSION_POLICIES_CASES_H

#define VALUE_MAX 12

#include "x509_extension_entry.h"

static int check(uint8_t which, const ch_x509_range *value) {
    rbuf r;
    rb_init(&r, value->bytes, value->len);
    switch (which) {
    case 0:
        return x509_extension_policies_ok(value);
    case 1:
        return x509_extension_policy_mappings_ok(value);
    case 2:
        return user_notice_ok(&r);
    default:
        return qualifier_ok(&r, nondet_u8() & 1U);
    }
}

static int empty_may_be_taken(uint8_t which) {
    (void)which;
    return 0;
}

#endif // CH_PROOF_X509_EXTENSION_POLICIES_CASES_H
