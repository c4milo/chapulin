// Constant-time arithmetic modulo the NIST P-521 field prime p = 2^521 - 1
// (SEC 2 secp521r1), for the server's secp521r1 key exchange
// (docs/decisions.md 261).
//
// Every routine below runs the same instruction sequence whatever the
// operand values are. No branch and no memory index reads a word, every
// choice is mask arithmetic, and every product goes through ct_widemul
// (ct.h), as p256_field.c's products do. A host object compiles this file a
// second time as p521_field_native.c, under widemul_native.h's renames, on
// the native multiply; p521_point.c and p521_ecdh.c are copied with it, and
// widemul.h's three P-521 dispatchers pick the copy.
//
// No routine here wipes its temporaries. One scalar multiplication calls
// these thousands of times, so a wipe per call would cost more than the
// stack words are worth. p256_field.c does the same, and the caller that
// owns the secret wipes its own state.
//
// p is a Mersenne prime, so a product reduces with no Montgomery domain:
// 2^521 is 1 modulo p, and the bits of a product at and above bit 521 add
// back onto its low 521 bits. Elements are plain values.
#ifndef CH_P521_FIELD_H
#define CH_P521_FIELD_H

#include <stdint.h>

#define P521_FE_WORDS 17 // the 32-bit words of a field element, 544 bits
#define P521_FE_LEN 66   // bytes in one field element, big-endian on the wire

// One field element: seventeen little-endian 32-bit words. Every routine
// takes elements below p and leaves an element below p, unless its own
// comment says otherwise, and the output may be one of the inputs. Bits
// 521 to 543 of an element below p are zero.
typedef struct {
    uint32_t word[P521_FE_WORDS];
} p521_fe;

// Masks. A predicate here returns 0 for false and UINT32_MAX for true,
// and every routine that chooses between two values takes such a mask,
// for the reason p256_field.h gives (ct.h,
// https://github.com/c4milo/chapulin/issues/106).

extern const p521_fe p521_fe_zero;
extern const p521_fe p521_fe_one;

// Marshalling. p521_fe_from_bytes reads 66 big-endian bytes, the wire and
// SEC 1 order, into words and reduces nothing: an element from a peer can
// be at or above p, and p521_fe_reduced_mask is how a caller asks.
// p521_fe_to_bytes writes the 66 big-endian bytes back.
void p521_fe_from_bytes(p521_fe *o, const uint8_t in[P521_FE_LEN]);
void p521_fe_to_bytes(uint8_t out[P521_FE_LEN], const p521_fe *a);

// All ones when a is below p, zero otherwise. a may be any value that
// p521_fe_from_bytes writes.
uint32_t p521_fe_reduced_mask(const p521_fe *a);
// All ones when a is zero, zero otherwise.
uint32_t p521_fe_zero_mask(const p521_fe *a);
// All ones when a and b are the same element, zero otherwise. Both must
// already be below p; this compares words, it does not reduce.
uint32_t p521_fe_equal_mask(const p521_fe *a, const p521_fe *b);

// Exchanges a and b when mask is all ones, leaves both when mask is zero.
void p521_fe_cswap(p521_fe *a, p521_fe *b, uint32_t mask);

// o = a + b mod p, o = a - b mod p.
void p521_fe_add(p521_fe *o, const p521_fe *a, const p521_fe *b);
void p521_fe_sub(p521_fe *o, const p521_fe *a, const p521_fe *b);

// o = a*b mod p, and o = a*a mod p. The square calls the same product with
// both operands the same, as p256_fe_sqr does.
void p521_fe_mul(p521_fe *o, const p521_fe *a, const p521_fe *b);
void p521_fe_sqr(p521_fe *o, const p521_fe *a);

// o = a^-1 mod p, and 0 for a = 0, because the power of zero is zero and
// no branch tests for it. The power is p - 2 (Fermat), reached by a fixed
// chain of squarings and products, so the instruction sequence is the
// same for every call.
void p521_fe_inv(p521_fe *o, const p521_fe *a);

#endif
