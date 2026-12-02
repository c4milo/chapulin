// Constant-time P-521 point arithmetic over p521_field.[ch], for the
// server's secp521r1 key exchange (docs/decisions.md 261). p521_ecdh.c is
// its one caller.
//
// Every routine is constant time in every operand: the trip count is a
// literal, no branch reads a coordinate or a scalar bit, and no memory
// index comes from either. This file reads no precomputed table: it
// computes every multiple it adds, as p256_point.c does.
// p521_point_from_bytes is the one exception, and it says so at its own
// contract: it reads a peer's point, which arrived in the clear.
//
// Coordinates are homogeneous projective (X : Y : Z), standing for the
// affine point (X/Z, Y/Z), with Z = 0 the point at infinity. Every
// coordinate is a plain p521_fe: the field has no Montgomery domain.
#ifndef CH_P521_POINT_H
#define CH_P521_POINT_H

#include <stdint.h>

#include "p521_field.h"

// One point in SEC 1 section 2.3.3's uncompressed form: the byte 0x04,
// then X, then Y, each 66 bytes big-endian. RFC 9846 §4.3.8.2 fixes this
// form for a key share (rfc9846.txt:2261-2275).
#define P521_POINT_LEN 133

// A scalar: 521 bits in seventeen little-endian 32-bit words, bits 521
// to 543 zero. p521_ecdh.c reads one from 66 big-endian bytes and checks
// its range.
#define P521_SCALAR_WORDS 17
#define P521_SCALAR_BITS 521
typedef struct {
    uint32_t word[P521_SCALAR_WORDS];
} p521_scalar;

typedef struct {
    p521_fe x;
    p521_fe y;
    p521_fe z;
} p521_point;

// The point at infinity, (0 : 1 : 0), which is the ladder's starting
// accumulator and the value p521_point_add returns for P + (-P).
extern const p521_point p521_point_infinity;

// secp521r1's generator G.
extern const p521_point p521_point_generator;

// o = a + b, by the complete addition formula for a = -3 of Renes,
// Costello and Batina (2016), Algorithm 4. It holds for every pair of
// points on the curve, the point at infinity and a = b among them, so a
// doubling is an addition of a point to itself. o may alias a or b.
void p521_point_add(p521_point *o, const p521_point *a, const p521_point *b);

// Exchanges a and b when mask is all ones, leaves both when mask is zero.
void p521_point_cswap(p521_point *a, p521_point *b, uint32_t mask);

// o = k*p, by a Montgomery ladder of P521_SCALAR_BITS rounds, each one
// addition and one doubling whatever the bit holds. k is a scalar below
// 2^521 and p a point on the curve. Wipes its own accumulators.
void p521_point_mul(p521_point *o, const p521_scalar *k, const p521_point *p);

// o = k*G.
void p521_point_base_mul(p521_point *o, const p521_scalar *k);

// Reads a peer's point in the form P521_POINT_LEN states and returns all
// ones when it is one this file computes with: the leading byte is 0x04,
// X and Y are both below p, and the pair satisfies y^2 = x^3 - 3x + b,
// the three steps of RFC 9846 §4.3.8.2's validation
// (rfc9846.txt:2277-2286). Returns zero otherwise. The branches here read the peer's
// bytes, which are public. o holds the point with Z = 1 when the answer
// is all ones.
//
// The point at infinity has no uncompressed encoding, and (0, 0) is not
// on the curve, so both fail. secp521r1 has prime order and cofactor 1,
// so every point that satisfies the equation generates the whole group.
uint32_t p521_point_from_bytes(p521_point *o, const uint8_t in[P521_POINT_LEN]);

// Writes a's affine X, and its Y when y is not NULL, each P521_FE_LEN
// big-endian bytes. Returns all ones when a is finite, and zero for the
// point at infinity, whose bytes it leaves zero. Wipes its own values.
uint32_t p521_point_affine(uint8_t x[P521_FE_LEN], uint8_t y[P521_FE_LEN], const p521_point *a);

#endif
