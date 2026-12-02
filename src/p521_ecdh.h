// Ephemeral Diffie-Hellman over NIST P-521 (SEC 2 secp521r1), the group
// a host server selects last (docs/decisions.md 258). A host server object
// outside PROFILE=cnsa2 holds it, and no other object does.
//
// The private scalar is secret, so every routine below runs the same
// instruction sequence whatever the scalar holds: no branch and no memory
// index reads it, and every choice is mask arithmetic. The arithmetic
// under it is p521_point.[ch] over p521_field.[ch], which carry the same
// rule.
//
// Two branches exist here, and each reads a value the caller already
// learns from the return code: the verdict on a peer's point, which
// arrives on the wire, and p521_ecdh_keygen's verdict on a draw, which
// tells the caller to draw again.
//
// Encoding. A point travels in SEC 1 section 2.3.3's uncompressed form:
// the byte 0x04, then X, then Y, each 66 bytes big-endian (RFC 9846
// §4.3.8.2, rfc9846.txt:2261-2275). A scalar and a shared secret are 66
// big-endian bytes. The shared secret keeps its leading zeros (RFC 9846
// §7.4.2, rfc9846.txt:4266-4276).
//
// A host object compiles this file a second time as p521_ecdh_native.c,
// with p521_point.c and p521_field.c, on the native multiply
// (widemul_native.h). A caller calls widemul.h's dispatchers,
// widemul_p521_ecdh_keygen, widemul_p521_ecdh_point_valid and
// widemul_p521_ecdh, with the answer of its session.
//
// Cost. One key exchange runs 1,042 point additions: the ladder takes one
// scalar bit a round, 521 rounds, and each round adds and doubles
// whatever the bit holds. The file holds no table of multiples of the
// generator, so a public key costs the same as a shared secret.
#ifndef CH_P521_ECDH_H
#define CH_P521_ECDH_H

#include <stdint.h>

#include "p521_field.h"
#include "p521_point.h"

#define P521_SCALAR_LEN 66 // a private scalar, big-endian
#define P521_SECRET_LEN 66 // the shared X coordinate, big-endian

// How many draws a caller of p521_ecdh_keygen makes before it stops. A
// draw keeps its low 521 bits, and n is above 2^521 - 2^259, so one draw
// is out of range with probability below 2^-261. A caller that reaches
// the fourth refusal holds a generator that wrote nothing, or wrote a
// constant at or above n, and treats that as the programmer error rand.h's
// contract makes it, as P256_ECDH_DRAWS does.
#define P521_ECDH_DRAWS 4

// Turns 66 drawn bytes into a key pair: priv = the draw's low 521 bits,
// pub = priv * G. Returns 1, or 0 when those bits are not in [1, n-1] and
// the caller must draw again, at most P521_ECDH_DRAWS times in all. The
// caller owns the draw, so no draw lands in this file, which INV-4
// requires. On 0 both outputs are zeroed.
int p521_ecdh_keygen(const uint8_t draw[P521_SCALAR_LEN], uint8_t priv[P521_SCALAR_LEN],
                     uint8_t pub[P521_POINT_LEN]);

// Returns 1 when point is a point this file computes with
// (p521_point_from_bytes), and 0 otherwise.
int p521_ecdh_point_valid(const uint8_t point[P521_POINT_LEN]);

// out = the X coordinate of priv * point, the ECDH shared secret of SEC 1
// section 3.3.1. Returns 1, or 0 when point fails p521_ecdh_point_valid
// or priv is not in [1, n-1]. On 0 out is zeroed.
int p521_ecdh(const uint8_t priv[P521_SCALAR_LEN], const uint8_t point[P521_POINT_LEN],
              uint8_t out[P521_SECRET_LEN]);

#ifdef CH_CPU_RUNTIME
// The native copies of the three entries above (p521_ecdh_native.c, widemul_native.h), which
// widemul.h's dispatchers call for WIDEMUL_CONSTANT_TIME.
int p521_ecdh_keygen_native(const uint8_t draw[P521_SCALAR_LEN], uint8_t priv[P521_SCALAR_LEN],
                            uint8_t pub[P521_POINT_LEN]);
int p521_ecdh_point_valid_native(const uint8_t point[P521_POINT_LEN]);
int p521_ecdh_native(const uint8_t priv[P521_SCALAR_LEN], const uint8_t point[P521_POINT_LEN],
                     uint8_t out[P521_SECRET_LEN]);
#endif

#endif
