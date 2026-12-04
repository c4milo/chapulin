// Proves: ch_x509_rsa_public_key_read (docs/decisions.md 276) is memory
// safe and free of UB over any algorithm of up to ID_MAX bytes, any
// parameters of up to PARAMETERS_MAX and any key of up to KEY_MAX, and
// keeps what x509_fields.h states:
//
//   - it answers CH_EINVAL exactly for a NULL pointer, and for a range of
//     a NULL pointer under a length that is not 0;
//   - it answers CH_OK exactly where ch_x509_public_key_check answers
//     CH_OK for an rsaEncryption key;
//   - on CH_OK the modulus is the first INTEGER's content and the
//     exponent the second's, each of one byte or more with its sign bit
//     clear, inside the key's bytes, and the exponent ends where the key
//     ends;
//   - on any other answer it writes nothing.
//
// x509_der.c, buf.c, ct.c and the content rules of x509_fields_content.c
// are real, so the reader and the check give one answer for one key. The
// three curves' checks are stubs that read their bytes and return any
// answer that their contracts allow (proof/x509_public_key_check_stub.c).
// The key's 13 bytes hold a SEQUENCE of two INTEGERs of 3 bytes each and
// one byte more. Each range ends where its array ends, so a read past a
// length is a read past the array.
#include "harness.h"

#include "x509_fields.h"

#define ID_MAX 9
#define PARAMETERS_MAX 2
// A SEQUENCE of two INTEGERs of up to 3 bytes each, and one byte.
#define KEY_MAX 13
#define ARM_NULL_KEY 4
#define ARM_NULL_MODULUS 5
#define ARM_NULL_EXPONENT 6
#define INTEGER_SIGN_BIT 0x80

static const uint8_t id_rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};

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

// Whether range lies inside the len bytes at start, with one byte or more
// and its sign bit clear.
static int positive_inside(const ch_x509_range *range, const uint8_t *start, size_t len) {
    return range->bytes >= start && range->len >= 1 && range->len <= len &&
           range->bytes - start <= (ptrdiff_t)(len - range->len) &&
           (range->bytes[0] & INTEGER_SIGN_BIT) == 0;
}

static uint8_t id_bytes[ID_MAX];
static uint8_t parameters_bytes[PARAMETERS_MAX];
static uint8_t key_bytes[KEY_MAX];
static const uint8_t mark = 0;

int main(void) {
    size_t id_len = nondet_size_t();
    size_t parameters_len = nondet_size_t();
    size_t key_len = nondet_size_t();
    __CPROVER_assume(id_len <= ID_MAX && parameters_len <= PARAMETERS_MAX && key_len <= KEY_MAX);
    fill_nondet(id_bytes, ID_MAX);
    fill_nondet(parameters_bytes, PARAMETERS_MAX);
    fill_nondet(key_bytes, KEY_MAX);
    const uint8_t *key_start = key_bytes + (KEY_MAX - key_len);
    ch_x509_public_key key = {
        .algorithm = {id_bytes + (ID_MAX - id_len),                         id_len        },
        .parameters = {parameters_bytes + (PARAMETERS_MAX - parameters_len), parameters_len},
        .key = {key_start,                                            key_len       },
    };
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
    int refused = arm == ARM_NULL_KEY || arm == ARM_NULL_MODULUS || arm == ARM_NULL_EXPONENT ||
                  (arm == 1 && id_len != 0) || (arm == 2 && parameters_len != 0) ||
                  (arm == 3 && key_len != 0);
    ch_x509_range modulus = {&mark, 1};
    ch_x509_range exponent = {&mark, 1};
    int got = ch_x509_rsa_public_key_read(arm == ARM_NULL_KEY ? NULL : &key,
                                          arm == ARM_NULL_MODULUS ? NULL : &modulus,
                                          arm == ARM_NULL_EXPONENT ? NULL : &exponent);
    __CPROVER_assert((got == CH_EINVAL) == refused, "CH_EINVAL exactly for a NULL pointer");
    if (refused) {
        return 0;
    }
    int checked = ch_x509_public_key_check(&key);
    int rsa = same(key.algorithm.bytes, id_len, id_rsa, sizeof id_rsa);
    __CPROVER_assert((got == CH_OK) == (rsa && checked == CH_OK),
                     "CH_OK exactly where the check takes an rsaEncryption key");
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "CH_OK or CH_EPROTO");
    if (got != CH_OK) {
        __CPROVER_assert(modulus.bytes == &mark && modulus.len == 1 && exponent.bytes == &mark &&
                             exponent.len == 1,
                         "nothing written");
        return 0;
    }
    __CPROVER_assert(positive_inside(&modulus, key_start, key_len) &&
                         positive_inside(&exponent, key_start, key_len),
                     "two positive INTEGERs inside the key");
    __CPROVER_assert(modulus.bytes + modulus.len < exponent.bytes,
                     "the modulus before the exponent");
    __CPROVER_assert(exponent.bytes + exponent.len == key_start + key_len,
                     "the exponent ends where the key ends");
    return 0;
}
