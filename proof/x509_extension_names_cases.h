// The body of the five harnesses of x509_extension_names.c
// (docs/decisions.md 261), one for each check:
//
//   - x509_extension_alternative_names, arm 0: subjectAltName and
//     issuerAltName;
//   - x509_extension_general_name, arm 1: one GeneralName of any context
//     tag, under each length rule of an iPAddress;
//   - x509_extension_access, arm 2: the two information accesses;
//   - x509_extension_name_constraints, arm 3;
//   - x509_extension_distribution_points, arm 4: the two lists of CRL
//     distribution points.
//
// Each proves its check, with every GeneralName and Name it holds, as
// proof/x509_extension_entry.h states. Each links
// proof/x509_extension_or_address_stub.c in place of
// x509_extension_or_address.c, which
// proof/x509_extension_or_address_harness.c proves.
#ifndef CH_PROOF_X509_EXTENSION_NAMES_CASES_H
#define CH_PROOF_X509_EXTENSION_NAMES_CASES_H

#define VALUE_MAX 12

#include "x509_extension_entry.h"

#define TAG_CLASS_MASK 0xc0
#define TAG_CLASS_CONTEXT 0x80

// One GeneralName of any context tag, whose content is value.
static int general_name_ok(const ch_x509_range *value) {
    ch_x509_general_name name;
    name.tag = nondet_u8();
    __CPROVER_assume((name.tag & TAG_CLASS_MASK) == TAG_CLASS_CONTEXT);
    name.value = *value;
    uint8_t rule = nondet_u8();
    __CPROVER_assume(rule <= X509_IP_RANGE);
    return x509_extension_general_name(&name, (x509_ip_rule)rule);
}

static int check(uint8_t which, const ch_x509_range *value) {
    switch (which) {
    case 0:
        return x509_extension_alternative_names_ok(value);
    case 1:
        return general_name_ok(value);
    case 2:
        return x509_extension_access_ok(value);
    case 3:
        return x509_extension_name_constraints_ok(value);
    default:
        return x509_extension_distribution_points_ok(value);
    }
}

// A GeneralName of no byte is an empty IA5String, which the call takes.
static int empty_may_be_taken(uint8_t which) {
    return which == 1;
}

#endif // CH_PROOF_X509_EXTENSION_NAMES_CASES_H
