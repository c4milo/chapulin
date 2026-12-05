// Ephemeral Diffie-Hellman over NIST P-256 (SEC 2 secp256r1), the group
// rfc9846.txt:4548-4549 makes a MUST for key exchange.
//
// The private scalar is secret, so every routine below runs the same
// instruction sequence whatever the scalar holds: no branch and no
// memory index reads it, and every choice is mask arithmetic. The
// arithmetic under it is p256_point.[ch] over p256_field.[ch] and
// p256_scalar.[ch], which carry the same rule and which p256_sign.c
// calls too, so one addition formula and one scalar multiplication
// serve both signing and key exchange. p256.c holds a P-256 as well and
// this file calls none of it: that file verifies signatures over public
// inputs, so its multiply and its point addition branch on their
// operands.
//
// Two branches exist here, and each reads a value the caller already
// learns from the return code. p256_ecdh_point_valid's verdict on a
// peer's point is public: the point arrives on the wire. And
// p256_ecdh_keygen's verdict on a draw tells the caller to draw again;
// it reads whether the draw is below n and nothing else about it.
//
// Encoding. A point travels in SEC 1 section 2.3.3's uncompressed form:
// the byte 0x04, then X, then Y, each 32 bytes big-endian. A scalar and
// a shared secret are 32 big-endian bytes. The compressed forms are not
// read, and a peer that sends one is refused.
//
// Cost. On p256_point.c one key exchange runs 512 point additions: the
// ladder takes one scalar bit per round, and each round adds and doubles
// whatever the bit is. That file holds no precomputed multiple of the
// generator, so there a public key costs the same as a shared secret, and
// a device object spends no memory on a table. A host session whose
// caller stated its multiply runs the wide files (docs/decisions.md 94 and
// 109): a public key is 43 additions of entries of an 86 KiB table of
// multiples of the generator, each read by a masked scan over its row of
// 32, and a shared
// secret is 253 doublings and 71 additions over eight multiples of the
// peer's point, each read by the same scan.
#ifndef CH_P256_ECDH_H
#define CH_P256_ECDH_H

#include <stdint.h>

// P256_SCALAR_LEN and P256_POINT_LEN are the files that own those two
// encodings: a scalar is p256_scalar.h's and a point is p256_point.h's,
// and this file spells neither a second time.
#include "p256_point.h"
#include "p256_scalar.h"

#define P256_SECRET_LEN 32 // the shared X coordinate, big-endian

// How many draws a caller of p256_ecdh_keygen makes before it stops. One
// draw is out of range with probability below 2^-32, so four in a row
// from a working generator happen with probability below 2^-128. A
// caller that reaches the fourth refusal holds a generator that wrote
// nothing, or wrote a constant at or above n, and treats that as the
// programmer error rand.h's contract makes it, the way every draw site
// treats an all-zero draw.
#define P256_ECDH_DRAWS 4

// Each call below takes first the answer its field and scalar multiplies
// run under, a WIDEMUL_ value, which it hands to widemul.h's dispatchers.
// A session passes its own (widemul_answer).

// Turns 32 drawn bytes into a key pair: priv = draw, pub = draw * G.
// Returns 1, or 0 when the draw is not in [1, n-1] and the caller must
// draw again, at most P256_ECDH_DRAWS times in all. A draw is out of
// range with probability below 2^-32. The caller owns the draw, so no
// draw lands in this file, which INV-4 requires. On 0 both
// outputs are zeroed, so a caller that ignores the return code publishes
// no key rather than a wrong one.
int p256_ecdh_keygen(uint8_t widemul, const uint8_t draw[P256_SCALAR_LEN],
                     uint8_t priv[P256_SCALAR_LEN], uint8_t pub[P256_POINT_LEN]);

// Returns 1 when point is a point this file will compute with: the
// leading byte is 0x04, X and Y are both below the field prime p, and
// the pair satisfies y^2 = x^3 - 3x + b.
//
// What that leaves out, and why. The point at infinity has no
// uncompressed encoding — SEC 1 section 2.3.3 gives it the single byte
// 0x00 — and (0, 0) does not satisfy the curve equation, so both fail
// above. Subgroup membership is not checked and does not need to be:
// secp256r1 has prime order and cofactor 1, so every point that
// satisfies the curve equation generates the whole group.
int p256_ecdh_point_valid(uint8_t widemul, const uint8_t point[P256_POINT_LEN]);

// out = the X coordinate of priv * point, the ECDH shared secret of SEC
// 1 section 3.3.1. Returns 1, or 0 when point fails
// p256_ecdh_point_valid, when priv is not in [1, n-1], or when the
// product is the point at infinity, which the two range checks already
// rule out. On 0 out is zeroed.
int p256_ecdh(uint8_t widemul, const uint8_t priv[P256_SCALAR_LEN],
              const uint8_t point[P256_POINT_LEN], uint8_t out[P256_SECRET_LEN]);

// The three calls above with a description of the CPU first: cpu is a
// session's ch_cfg.cpu, which widemul.h's dispatchers read beside widemul.
// In an x86-64 host object, under WIDEMUL_CONSTANT_TIME, a value that holds
// CH_CPU_BMI2_ADX runs the point arithmetic on p256_adx.h's field, whose
// products are MULX's (docs/decisions.md 171). Every other value, and every
// value in a device object, gives the call above under the same answer. A
// session passes CH_CFG_CPU (cpu.h), which is 0 in a device object, and the
// calls above pass 0.
int p256_ecdh_keygen_cpu(uint32_t cpu, uint8_t widemul, const uint8_t draw[P256_SCALAR_LEN],
                         uint8_t priv[P256_SCALAR_LEN], uint8_t pub[P256_POINT_LEN]);
int p256_ecdh_point_valid_cpu(uint32_t cpu, uint8_t widemul, const uint8_t point[P256_POINT_LEN]);
int p256_ecdh_cpu(uint32_t cpu, uint8_t widemul, const uint8_t priv[P256_SCALAR_LEN],
                  const uint8_t point[P256_POINT_LEN], uint8_t out[P256_SECRET_LEN]);

// The bytes of stack that p256_ecdh_keygen_cpu and p256_ecdh_cpu wipe below their own frame
// after their work (docs/decisions.md 286), in both objects. The length covers the deepest frames
// that the 32-bit field's point arithmetic wrote under each compiler measured. The wide files
// wipe below their own calls (p256_wide_wipe.h). bin/p256_ecdh_wipe_test and
// bin/p256_ecdh_wipe_test_host measure the depth, and require it inside the length.
#define P256_ECDH_BELOW_LEN 1536

#endif
