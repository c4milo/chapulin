// Proves: ch_x509_public_key_check (docs/decisions.md 266) is memory safe
// and free of UB over any algorithm of up to ID_MAX bytes, any parameters
// of up to PARAMETERS_MAX and any key of up to KEY_MAX, and keeps what
// x509_fields.h states:
//
//   - it answers CH_EINVAL exactly for a NULL key and for a NULL pointer
//     under a length that is not 0;
//   - it answers CH_OK only for one of its four identifiers, with the
//     parameters and the key's length of that identifier: rsaEncryption's
//     NULL and a SEQUENCE, a point of 65, 97 or 133 bytes in the
//     uncompressed form, and no parameters with 32 bytes for id-Ed25519
//     and 2592 for id-ml-dsa-87. The harness states the four again, so a
//     table that gains one fails here.
//
// x509_der.c, buf.c and ct.c are real. The content rules and the three
// curves' checks are stubs that read their bytes and return any answer
// that their contracts allow (proof/x509_fields_content_stub.c,
// proof/x509_public_key_check_stub.c).
// The build is a host server object's, so the P-521 arm is in the
// formula. Each range ends where its array ends, so a read past a length
// is a read past the array. The key's array is a local of main, whose
// bytes CBMC leaves unconstrained.
#include "harness.h"

#include "x509_fields.h"

#define ID_MAX 9
#define PARAMETERS_MAX 10
// An ML-DSA-87 key and one byte.
#define KEY_MAX 2593
#define ARM_NULL_KEY 4

static const uint8_t id_rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const uint8_t id_ec[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
static const uint8_t id_ed25519[] = {0x2b, 0x65, 0x70};
static const uint8_t id_ml_dsa_87[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};

static int same(const uint8_t *bytes, size_t len, const uint8_t *want, size_t want_len) {
    if (len != want_len) {
        return 0;
    }
    int equal = 1;
    for (size_t i = 0; i < len; i++) {
        equal &= bytes[i] == want[i];
    }
    return equal;
}

static uint8_t id_bytes[ID_MAX];
static uint8_t parameters_bytes[PARAMETERS_MAX];

int main(void) {
    uint8_t key_bytes[KEY_MAX];
    size_t id_len = nondet_size_t();
    size_t parameters_len = nondet_size_t();
    size_t key_len = nondet_size_t();
    __CPROVER_assume(id_len <= ID_MAX && parameters_len <= PARAMETERS_MAX && key_len <= KEY_MAX);
    fill_nondet(id_bytes, ID_MAX);
    fill_nondet(parameters_bytes, PARAMETERS_MAX);
    const uint8_t *id = id_bytes + (ID_MAX - id_len);
    const uint8_t *parameters = parameters_bytes + (PARAMETERS_MAX - parameters_len);
    const uint8_t *key_start = key_bytes + (KEY_MAX - key_len);
    ch_x509_public_key key = {
        .algorithm = {id,         id_len        },
        .parameters = {parameters, parameters_len},
        .key = {key_start,  key_len       },
    };
    // Arms 1 to 3 make one range's pointer NULL, and arm 4 passes no key.
    uint8_t arm = nondet_u8();
    if (arm == 1) {
        key.algorithm.bytes = NULL;
    }
    if (arm == 2) {
        key.parameters.bytes = NULL;
    }
    if (arm == 3) {
        key.key.bytes = NULL;
    }
    int refused = arm == ARM_NULL_KEY || (arm == 1 && id_len != 0) ||
                  (arm == 2 && parameters_len != 0) || (arm == 3 && key_len != 0);
    int got = ch_x509_public_key_check(arm == ARM_NULL_KEY ? NULL : &key);
    __CPROVER_assert((got == CH_EINVAL) == refused, "CH_EINVAL exactly for a NULL pointer");
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO || got == CH_EINVAL, "one of three answers");

    int rsa = same(id, id_len, id_rsa, sizeof id_rsa);
    int ec = same(id, id_len, id_ec, sizeof id_ec);
    int ed25519 = same(id, id_len, id_ed25519, sizeof id_ed25519);
    int ml_dsa_87 = same(id, id_len, id_ml_dsa_87, sizeof id_ml_dsa_87);
    if (got == CH_OK) {
        __CPROVER_assert(rsa || ec || ed25519 || ml_dsa_87, "CH_OK only for the four identifiers");
        __CPROVER_assert(!rsa || (parameters_len == 2 && parameters[0] == 0x05 &&
                                  parameters[1] == 0x00 && key_len >= 2 && key_start[0] == 0x30),
                         "rsaEncryption's NULL and a SEQUENCE");
        __CPROVER_assert(!ec || ((key_len == 65 || key_len == 97 || key_len == 133) &&
                                 (key_len == 65 || key_start[0] == 0x04)),
                         "a point of a curve's length");
        __CPROVER_assert(!ed25519 || (parameters_len == 0 && key_len == 32), "Ed25519's 32 bytes");
        __CPROVER_assert(!ml_dsa_87 || (parameters_len == 0 && key_len == 2592),
                         "ML-DSA-87's 2592 bytes");
    }
    return 0;
}
