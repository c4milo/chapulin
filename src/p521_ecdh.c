// Ephemeral Diffie-Hellman over P-521 (see p521_ecdh.h for the
// contracts). Three entries live here: key generation, the peer-point
// check and the exchange itself. The addition is complete and the
// multiply is a Montgomery ladder (p521_point.c), so the private scalar
// only picks which running point is which. The branches this file does
// have read public values, and each one says so at the line.
#include "p521_ecdh.h"

#include <stddef.h>

#include "ct.h"
#include "p521_field.h"
#include "p521_point.h"

#define WORDS P521_SCALAR_WORDS
// The draw's first byte holds bits 520 to 527, and a scalar keeps bit 520
// alone of them.
#define DRAW_TOP_BYTE_MASK 0x01U

// The order n of secp521r1's generator, least significant word first.
// test/gen_p521_vectors.py recomputes it from SEC 2's value and stops if
// any word here differs.
//
// n = 0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
//     fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
static const uint32_t N[WORDS] = {0x91386409, 0xbb6fb71e, 0x899c47ae, 0x3bb5c9b8, 0xf709a5d0,
                                  0x7fcc0148, 0xbf2f966b, 0x51868783, 0xfffffffa, 0xffffffff,
                                  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                  0xffffffff, 0x000001ff};

// Reads 66 big-endian bytes into a scalar's words, as p521_fe_from_bytes
// reads an element. Bits 521 to 527 hold what the first byte's top seven
// bits hold, and the range check refuses a scalar with any of them set.
static void scalar_from_bytes(p521_scalar *k, const uint8_t in[P521_SCALAR_LEN]) {
    for (int i = 0; i < WORDS; i++) {
        k->word[i] = 0;
    }
    for (int j = 0; j < P521_SCALAR_LEN; j++) {
        k->word[j >> 2] |= (uint32_t)in[P521_SCALAR_LEN - 1 - j] << ((j & 3) << 3);
    }
}

// All ones when k holds a scalar in [1, n-1], zero otherwise. The borrow
// out of k - n is all ones exactly when k < n, as p521_field.c's
// sub_words makes it, and the zero test is p521_field.c's form.
static uint32_t scalar_in_range_mask(const p521_scalar *k) {
    uint64_t borrow = 0;
    uint64_t diff = 0;
    uint32_t bits = 0;
    for (int i = 0; i < WORDS; i++) {
        diff = (uint64_t)k->word[i] - N[i] - borrow;
        borrow = (diff >> 32) & 1;
        bits |= k->word[i];
    }
    uint32_t below = (uint32_t)(diff >> 32);
    uint32_t nonzero = bits | (~bits + 1U); // bit 31 is set exactly when k is nonzero
    uint32_t zero = (nonzero >> 31) - 1U;
    return below & ~zero;
}

int p521_ecdh_keygen(const uint8_t draw[P521_SCALAR_LEN], uint8_t priv[P521_SCALAR_LEN],
                     uint8_t pub[P521_POINT_LEN]) {
    p521_scalar k;
    p521_point product;

    scalar_from_bytes(&k, draw);
    k.word[WORDS - 1] &= (1U << (P521_SCALAR_BITS & 31)) - 1U;
    // The one branch on the draw. It reads whether the draw is in range,
    // which is the return code, and nothing else about it.
    uint32_t in_range = scalar_in_range_mask(&k);
    CT_DECLASSIFY(&in_range, sizeof in_range);
    if (in_range == 0) {
        ct_wipe(&k, sizeof k);
        ct_wipe(priv, P521_SCALAR_LEN);
        ct_wipe(pub, P521_POINT_LEN);
        return 0;
    }

    p521_point_base_mul(&product, &k);
    pub[0] = 0x04; // SEC 1 section 2.3.3, uncompressed
    // ok is all ones here: a scalar in [1, n-1] times a generator of a
    // prime-order group is never the point at infinity. Both outputs pass
    // through the mask anyway, so a zero return leaves zero bytes behind on
    // every path, as p256_ecdh.c has it.
    uint32_t ok = p521_point_affine(pub + 1, pub + 1 + P521_FE_LEN, &product);
    for (size_t i = 0; i < P521_SCALAR_LEN; i++) {
        priv[i] = draw[i] & (uint8_t)ok;
    }
    priv[0] &= DRAW_TOP_BYTE_MASK;
    for (size_t i = 0; i < P521_POINT_LEN; i++) {
        pub[i] &= (uint8_t)ok;
    }

    ct_wipe(&k, sizeof k);
    ct_wipe(&product, sizeof product);
    return (int)(ok & 1U);
}

int p521_ecdh_point_valid(const uint8_t point[P521_POINT_LEN]) {
    p521_point peer;
    return (int)(p521_point_from_bytes(&peer, point) & 1U);
}

int p521_ecdh(const uint8_t priv[P521_SCALAR_LEN], const uint8_t point[P521_POINT_LEN],
              uint8_t out[P521_SECRET_LEN]) {
    p521_scalar k;
    p521_point peer;
    p521_point product;

    scalar_from_bytes(&k, priv);
    // Both branches read public values: the peer's point arrived on the
    // wire, and a private key out of range is the caller's own error,
    // which the return code reports.
    uint32_t in_range = scalar_in_range_mask(&k);
    CT_DECLASSIFY(&in_range, sizeof in_range);
    if (p521_point_from_bytes(&peer, point) == 0 || in_range == 0) {
        ct_wipe(&k, sizeof k);
        ct_wipe(out, P521_SECRET_LEN);
        return 0;
    }

    p521_point_mul(&product, &k, &peer);
    uint32_t ok = p521_point_affine(out, NULL, &product);
    // The product is the point at infinity only when the scalar is a
    // multiple of n, which the range check above refused. The mask takes
    // the bytes anyway.
    for (size_t i = 0; i < P521_SECRET_LEN; i++) {
        out[i] &= (uint8_t)ok;
    }

    ct_wipe(&k, sizeof k);
    ct_wipe(&product, sizeof product);
    return (int)(ok & 1U);
}
