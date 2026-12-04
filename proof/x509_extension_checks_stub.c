// The checks of x509_extension_names.c, x509_extension_policies.c and
// x509_extension_resources.c, which the harnesses of
// x509_extension_check.c link in place of those files (docs/decisions.md
// 264). Each stub reads the caller's bytes and returns any answer, 1 or
// 0, but for a value of no byte, which each check refuses. So a harness
// that links the stubs proves x509_extension_check.c for every answer of
// the other files, and the harnesses of those files prove them, and that
// refusal, over any value. x509_extension_general_names gets no value of
// no byte from x509_extension_check.c, so its stub may take one.
#include "x509_extension_check.h"

uint8_t nondet_u8(void);

static int reads(const ch_x509_range *value) {
    __CPROVER_assert(value->len == 0 || __CPROVER_r_ok(value->bytes, value->len),
                     "a check reads the caller's bytes");
    return nondet_u8() & 1U;
}

static int any_answer(const ch_x509_range *value) {
    return reads(value) && value->len != 0;
}

int x509_extension_alternative_names_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_access_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_name_constraints_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_distribution_points_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_policies_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_policy_mappings_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_address_blocks_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_as_identifiers_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_proxy_ok(const ch_x509_range *value) {
    return any_answer(value);
}

int x509_extension_general_names(const ch_x509_range *content, x509_ip_rule ip_rule,
                                 size_t *directory_names) {
    (void)ip_rule;
    if (directory_names != NULL) {
        *directory_names = 0;
    }
    return reads(content);
}
