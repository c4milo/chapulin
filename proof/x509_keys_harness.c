// Proves: the three readers of a certificate's key and key identifiers
// are memory safe and free of UB over any bytes, and each keeps what
// x509_fields.h states:
//
//   - ch_x509_public_key_read answers CH_OK or CH_EPROTO over any range
//     of up to KEYS_MAX bytes, and a refusal writes nothing. On CH_OK the
//     algorithm is one byte or more, and the algorithm, the parameters
//     and the key lie in the range in that order, the key at its end;
//   - ch_x509_subject_key_identifier_read answers CH_OK or CH_EPROTO over
//     any value of up to KEYS_MAX bytes, and a refusal writes nothing. On
//     CH_OK the identifier is the value's last bytes, after a tag and a
//     length of two bytes or more;
//   - ch_x509_authority_key_identifier_read answers CH_OK or CH_EPROTO
//     over any value of up to KEYS_MAX bytes, and a refusal writes
//     nothing. On CH_OK has_key_identifier is 0 or 1, a keyIdentifier that
//     is absent has no byte, the three fields lie in the value in the
//     order of their tags, and a serial is in its shortest form.
//
// x509_fields.c, x509_fields_values.c, x509_der.c, buf.c and ct.c are
// real.
//
// Bounds. KEYS_MAX is 12 bytes. The least SubjectPublicKeyInfo is 10
// bytes: an algorithm of one byte and a key of none, so 12 bytes reach
// parameters of two bytes or a key of two. An AuthorityKeyIdentifier of
// 12 bytes holds all three fields. bin/x509_fields_test reads every
// minted certificate's key and identifiers against `cryptography`.
#include "harness.h"

#include <string.h>

#include "x509_fields.h"

#define KEYS_MAX 12

static uint8_t bytes[KEYS_MAX];
static size_t bytes_len;

// Whether a range lies in the harness's bytes. A range of no byte may
// have no pointer.
static int inside(const ch_x509_range *range) {
    if (range->len == 0 && range->bytes == NULL) {
        return 1;
    }
    return range->bytes >= bytes && range->bytes + range->len <= bytes + bytes_len;
}

static void prove_public_key(void) {
    ch_x509_range info = {bytes, bytes_len};
    ch_x509_public_key read;
    ch_x509_public_key mark;
    fill_nondet((uint8_t *)&read, sizeof read);
    memcpy(&mark, &read, sizeof read);
    int got = ch_x509_public_key_read(&info, &read);
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "public key: two results");
    if (got != CH_OK) {
        __CPROVER_assert(memcmp(&read, &mark, sizeof read) == 0,
                         "public key: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(read.algorithm.len >= 1 && inside(&read.algorithm) &&
                         inside(&read.parameters) && inside(&read.key),
                     "public key: the three parts lie in the range");
    __CPROVER_assert(read.parameters.len == 0 ||
                         read.algorithm.bytes + read.algorithm.len <= read.parameters.bytes,
                     "public key: the parameters follow the algorithm");
    __CPROVER_assert(read.algorithm.bytes + read.algorithm.len <= read.key.bytes &&
                         read.key.bytes + read.key.len == bytes + bytes_len,
                     "public key: the key ends the range");
}

static void prove_subject(void) {
    ch_x509_range value = {bytes, bytes_len};
    ch_x509_range read;
    ch_x509_range mark;
    fill_nondet((uint8_t *)&read, sizeof read);
    memcpy(&mark, &read, sizeof read);
    int got = ch_x509_subject_key_identifier_read(&value, &read);
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "subject: two results");
    if (got != CH_OK) {
        __CPROVER_assert(memcmp(&read, &mark, sizeof read) == 0,
                         "subject: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(read.bytes >= bytes + 2 && read.bytes + read.len == bytes + bytes_len,
                     "subject: the identifier ends the value, after its tag and length");
}

// Whether an INTEGER's content of one byte or more is in its shortest
// form (X.690 section 8.3.2), written apart from the reader.
static int shortest(const ch_x509_range *content) {
    if (content->len < 2) {
        return content->len == 1;
    }
    uint8_t first = content->bytes[0];
    uint8_t top = (uint8_t)(content->bytes[1] & 0x80);
    return !(first == 0x00 && top == 0) && !(first == 0xff && top != 0);
}

// Whether range a ends at or before range b starts, where both hold a
// byte.
static int before(const ch_x509_range *a, const ch_x509_range *b) {
    return a->len == 0 || b->len == 0 || a->bytes + a->len <= b->bytes;
}

static void prove_authority(void) {
    ch_x509_range value = {bytes, bytes_len};
    ch_x509_authority_key_identifier read;
    ch_x509_authority_key_identifier mark;
    fill_nondet((uint8_t *)&read, sizeof read);
    memcpy(&mark, &read, sizeof read);
    int got = ch_x509_authority_key_identifier_read(&value, &read);
    __CPROVER_assert(got == CH_OK || got == CH_EPROTO, "authority: two results");
    if (got != CH_OK) {
        __CPROVER_assert(memcmp(&read, &mark, sizeof read) == 0,
                         "authority: a refusal writes nothing");
        return;
    }
    __CPROVER_assert(read.has_key_identifier <= 1, "authority: the flag is 0 or 1");
    __CPROVER_assert(read.has_key_identifier == 1 || read.key_identifier.len == 0,
                     "authority: an absent keyIdentifier has no byte");
    __CPROVER_assert(inside(&read.key_identifier) && inside(&read.issuer) && inside(&read.serial),
                     "authority: the three fields lie in the value");
    __CPROVER_assert(before(&read.key_identifier, &read.issuer) &&
                         before(&read.key_identifier, &read.serial) &&
                         before(&read.issuer, &read.serial),
                     "authority: the fields keep the order of their tags");
    __CPROVER_assert(read.serial.len == 0 || shortest(&read.serial),
                     "authority: a serial is in its shortest form");
}

int main(void) {
    fill_nondet(bytes, sizeof bytes);
    bytes_len = nondet_size_t();
    __CPROVER_assume(bytes_len <= sizeof bytes);
    uint8_t which = nondet_u8();
    if (which == 0) {
        prove_public_key();
    } else if (which == 1) {
        prove_subject();
    } else {
        prove_authority();
    }
    return 0;
}
