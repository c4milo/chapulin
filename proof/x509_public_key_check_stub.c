// The three checks of a curve point that x509_public_key_check.c calls,
// which the harness x509_public_key_check links in place of p256_ecdh.c,
// p384_wide_point.c and p521_ecdh.c.
//
// Each stub holds its caller to the contract of its header: the call
// reads one whole point inside the caller's bytes, and the P-384 decoder
// writes one point to the caller's buffer. Each returns 1 or 0, so the
// harness proves the key check for every answer that a curve gives. The
// P-256 and P-521 checks return 0 for a first byte other than 0x04, the
// uncompressed form that their headers state they read alone. The
// curves' own harnesses and tests hold the checks themselves
// (docs/verification.md).
#include "p256_ecdh.h"
#include "p384_wide_point.h"
#include "p521_ecdh.h"

// SEC 1 section 2.3.3's first byte of an uncompressed point.
#define UNCOMPRESSED 0x04

uint8_t nondet_u8(void);

int p256_ecdh_point_valid(uint8_t widemul, const uint8_t point[P256_POINT_LEN]) {
    __CPROVER_assert(widemul == 0, "the key check runs P-256's portable arithmetic");
    __CPROVER_assert(__CPROVER_r_ok(point, P256_POINT_LEN), "a P-256 point inside the key");
    return point[0] == UNCOMPRESSED && (nondet_u8() & 1U);
}

int p384_wide_point_decode(p384_wide_point *q, const uint8_t pub[P384_PUB_LEN]) {
    __CPROVER_assert(__CPROVER_w_ok(q, sizeof *q), "a P-384 point's buffer");
    __CPROVER_assert(__CPROVER_r_ok(pub, P384_PUB_LEN), "a P-384 point inside the key");
    return nondet_u8() & 1U;
}

int p521_ecdh_point_valid(const uint8_t point[P521_POINT_LEN]) {
    __CPROVER_assert(__CPROVER_r_ok(point, P521_POINT_LEN), "a P-521 point inside the key");
    return point[0] == UNCOMPRESSED && (nondet_u8() & 1U);
}
