// Proves: ch_x509_extension_value_check (docs/decisions.md 261) is memory
// safe and free of UB over any extnID of up to ID_MAX bytes, and keeps
// what x509_fields.h states for an extnID that it does not know and for
// a NULL pointer:
//
//   - it answers CH_EINVAL exactly for a NULL extension and for a NULL
//     pointer under a length that is not 0;
//   - it answers CH_OK for every other extnID that is none of the 21 it
//     knows. The harness states the 21 again, so a table that loses one
//     or adds one fails here.
//
// The four harnesses that proof/x509_extension_cases.h serves prove the
// 21 checks. For an extnID that the table does not hold, no check reads
// the value, so VALUE_MAX is 2 bytes: a symbolic extnID reaches each of
// the 21 checks on a path that the solver must refute, and a longer value
// makes those paths longer. The extnID and the value each end where their
// array ends, so a read past a length is a read past the array.
#include "harness.h"

#include "x509_fields.h"

#define ID_MAX 9
#define VALUE_MAX 2
// The length of the identifiers below: arc 2.5.29's take 3 bytes, id-pe's
// 8 and nsCertType 9.
#define ID_CE_LEN 3
#define ID_PE_LEN 8
#define ID_CE_COUNT 15
#define ID_PE_END 20

static const uint8_t known[][ID_MAX] = {
    {0x55, 0x1d, 0x09},
    {0x55, 0x1d, 0x0e},
    {0x55, 0x1d, 0x0f},
    {0x55, 0x1d, 0x11},
    {0x55, 0x1d, 0x12},
    {0x55, 0x1d, 0x13},
    {0x55, 0x1d, 0x1e},
    {0x55, 0x1d, 0x1f},
    {0x55, 0x1d, 0x20},
    {0x55, 0x1d, 0x21},
    {0x55, 0x1d, 0x23},
    {0x55, 0x1d, 0x24},
    {0x55, 0x1d, 0x25},
    {0x55, 0x1d, 0x2e},
    {0x55, 0x1d, 0x36},
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01},
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x07},
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x08},
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0b},
    {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e},
    {0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01},
};
#define KNOWN_COUNT (sizeof known / sizeof known[0])

static size_t known_len(size_t i) {
    if (i < ID_CE_COUNT) {
        return ID_CE_LEN;
    }
    return i < ID_PE_END ? ID_PE_LEN : ID_MAX;
}

static int same_id(const uint8_t *id, size_t id_len, size_t i) {
    if (id_len != known_len(i)) {
        return 0;
    }
    int same = 1;
    for (size_t k = 0; k < id_len; k++) {
        same &= id[k] == known[i][k];
    }
    return same;
}

static int is_known(const uint8_t *id, size_t id_len) {
    int found = 0;
    for (size_t i = 0; i < KNOWN_COUNT; i++) {
        found |= same_id(id, id_len, i);
    }
    return found;
}

static uint8_t id_bytes[ID_MAX];
static uint8_t value_bytes[VALUE_MAX];

int main(void) {
    size_t id_len = nondet_size_t();
    size_t value_len = nondet_size_t();
    __CPROVER_assume(id_len <= ID_MAX && value_len <= VALUE_MAX);
    fill_nondet(id_bytes, ID_MAX);
    fill_nondet(value_bytes, VALUE_MAX);
    const uint8_t *id = id_bytes + (ID_MAX - id_len);
    ch_x509_extension extension = {
        .critical = nondet_u8() & 1U,
        .id = {id,                                    id_len   },
        .value = {value_bytes + (VALUE_MAX - value_len), value_len},
    };
    // arm 1 makes the extnID's pointer NULL, arm 2 the value's, and arm
    // 3 passes no extension.
    uint8_t arm = nondet_u8();
    int null_id = arm == 1;
    int null_value = arm == 2;
    if (null_id) {
        extension.id.bytes = NULL;
    }
    if (null_value) {
        extension.value.bytes = NULL;
    }
    int refused = arm == 3 || (null_id && id_len != 0) || (null_value && value_len != 0);
    __CPROVER_assume(refused || !is_known(id, id_len));
    int got = ch_x509_extension_value_check(arm == 3 ? NULL : &extension);
    __CPROVER_assert((got == CH_EINVAL) == refused, "CH_EINVAL exactly for a NULL pointer");
    __CPROVER_assert(refused || got == CH_OK, "an extnID the call does not know is taken");
    return 0;
}
