// The body that the harnesses of x509_extension_names.c,
// x509_extension_policies.c, x509_extension_resources.c and
// x509_extension_or_address.c share (docs/decisions.md 264). Each harness
// defines VALUE_MAX, and a function check(which, value) that calls one of
// its file's checks by which. A harness that proves only the checks
// ARM_FIRST to ARM_LAST defines the two before it includes this file.
// cbmc unwinds each loop to one bound in each harness, and a list in a
// shallow check holds more items than the same list deep in another, so
// a harness of one check can take that check's own bounds.
//
// Each harness links proof/x509_extension_readers_stub.c in place of
// x509_extension_check.c, and proof/x509_fields_lists_stub.c in place of
// x509_fields.c. Each proves, over any value of up to VALUE_MAX bytes and
// every answer of those readers: the check's memory accesses and UB
// checks; that it answers 1 or 0; and that it refuses a value of no byte.
// The value ends where its array ends, so a read past its length is a
// read past the array.
#ifndef CH_PROOF_X509_EXTENSION_ENTRY_H
#define CH_PROOF_X509_EXTENSION_ENTRY_H

#include "harness.h"

#include "x509_extension_check.h"

#ifndef ARM_FIRST
#define ARM_FIRST 0
#endif
#ifndef ARM_LAST
#define ARM_LAST UINT8_MAX
#endif

static uint8_t value_bytes[VALUE_MAX];

static int check(uint8_t which, const ch_x509_range *value);
// Whether the check by which may take a value of no byte.
static int empty_may_be_taken(uint8_t which);

int main(void) {
    size_t value_len = nondet_size_t();
    __CPROVER_assume(value_len <= VALUE_MAX);
    fill_nondet(value_bytes, VALUE_MAX);
    const ch_x509_range value = {value_bytes + (VALUE_MAX - value_len), value_len};
#if ARM_FIRST == ARM_LAST
    // A constant arm lets cbmc drop the other checks before it unwinds.
    const uint8_t which = ARM_FIRST;
#else
    uint8_t which = nondet_u8();
    __CPROVER_assume(which >= ARM_FIRST && which <= ARM_LAST);
#endif
    int got = check(which, &value);
    __CPROVER_assert(got == 1 || got == 0, "a check answers 1 or 0");
    __CPROVER_assert(value_len != 0 || got == 0 || empty_may_be_taken(which),
                     "a value of no byte is refused");
    return 0;
}

#endif // CH_PROOF_X509_EXTENSION_ENTRY_H
