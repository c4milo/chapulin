// Proves ch_x509_extension_value_check (docs/decisions.md 264) for each of
// the 21 extnIDs of its table, over any value of up to VALUE_MAX bytes:
// the call's memory accesses and UB checks; that it answers CH_OK or
// CH_EPROTO; and that it refuses a value of no byte. The value ends where
// its array ends, so a read past its length is a read past the array.
//
// The checks of x509_extension_check.c are real.
// proof/x509_extension_checks_stub.c stands for those of the other four
// files, whose harnesses prove them.
//
// The harness calls the check once for each extnID, on a branch of its
// own, with the extnID's bytes as constants. cbmc then folds the compare
// against each row of the check's table, and each branch holds the one
// check that its extnID selects. x509_extension_unknown proves a
// symbolic extnID.
#define VALUE_MAX 12
#define EXTENSION_COUNT 21
#define ID_MAX 9

#include "harness.h"

#include "x509_fields.h"

static const uint8_t ids[EXTENSION_COUNT][ID_MAX] = {
    {0x55, 0x1d, 0x09}, // subjectDirectoryAttributes
    {0x55, 0x1d, 0x0e}, // subjectKeyIdentifier
    {0x55, 0x1d, 0x0f}, // keyUsage
    {0x55, 0x1d, 0x11}, // subjectAltName
    {0x55, 0x1d, 0x12}, // issuerAltName
    {0x55, 0x1d, 0x13}, // basicConstraints
    {0x55, 0x1d, 0x1e}, // nameConstraints
    {0x55, 0x1d, 0x1f}, // cRLDistributionPoints
    {0x55, 0x1d, 0x20}, // certificatePolicies
    {0x55, 0x1d, 0x21}, // policyMappings
    {0x55, 0x1d, 0x23}, // authorityKeyIdentifier
    {0x55, 0x1d, 0x24}, // policyConstraints
    {0x55, 0x1d, 0x25}, // extKeyUsage
    {0x55, 0x1d, 0x2e}, // freshestCRL
    {0x55, 0x1d, 0x36}, // inhibitAnyPolicy
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01}, // authorityInfoAccess
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x07}, // ipAddrBlocks
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x08}, // autonomousSysIds
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0b}, // subjectInfoAccess
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e}, // proxyCertInfo
    {0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01}, // nsCertType
};
static const size_t id_lens[EXTENSION_COUNT] = {3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                                                3, 3, 3, 3, 8, 8, 8, 8, 8, 9};

static uint8_t value_bytes[VALUE_MAX];

static void prove_one(const uint8_t *id, size_t id_len, size_t value_len) {
    ch_x509_extension extension = {
        .critical = nondet_u8() & 1U,
        .id = {id,                                    id_len   },
        .value = {value_bytes + (VALUE_MAX - value_len), value_len},
    };
    int got = ch_x509_extension_value_check(&extension);
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "a known extnID: two results");
    __CPROVER_assert(value_len != 0 || got == CH_EPROTO, "a value of no byte is refused");
}

int main(void) {
    size_t value_len = nondet_size_t();
    uint8_t pick = nondet_u8();
    __CPROVER_assume(value_len <= VALUE_MAX && pick < EXTENSION_COUNT);
    fill_nondet(value_bytes, VALUE_MAX);
    for (size_t i = 0; i < EXTENSION_COUNT; i++) {
        if (pick == i) {
            prove_one(ids[i], id_lens[i], value_len);
        }
    }
    return 0;
}
