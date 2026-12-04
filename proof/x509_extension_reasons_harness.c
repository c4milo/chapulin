// Proves reasons_ok of x509_extension_names.c (docs/decisions.md 264) read
// alone: the ReasonFlags of one DistributionPoint, as
// proof/x509_extension_entry.h states. The harness includes
// x509_extension_names.c to reach the static function. In
// x509_extension_distribution_points the ReasonFlags is one field of a
// DistributionPoint in a list. With the bound on the count of unused bits
// removed, that formula gave no verdict in 2,400 seconds, and this one
// fails at once.
#define VALUE_MAX 12
#define ARM_FIRST 0
#define ARM_LAST 0

#include "x509_extension_names.c"

#include "x509_extension_entry.h"

static int check(uint8_t which, const ch_x509_range *value) {
    (void)which;
    rbuf r;
    rb_init(&r, value->bytes, value->len);
    return reasons_ok(&r);
}

static int empty_may_be_taken(uint8_t which) {
    (void)which;
    return 0;
}
