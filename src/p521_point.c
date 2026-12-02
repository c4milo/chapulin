// Constant-time P-521 point arithmetic (see p521_point.h for the
// contracts). Every coordinate is a plain p521_fe, every choice is a
// masked exchange, and the one loop runs a literal 521 times.
#include "p521_point.h"

#include <stddef.h>

#include "ct.h"
#include "p521_field.h"

// The curve coefficient b and the generator G of SEC 2 secp521r1, least
// significant word first. test/gen_p521_vectors.py recomputes each from
// SEC 2's values and stops if any word here differs.
//
// b = 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1
//     09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
static const p521_fe B = {
    {0x6b503f00, 0xef451fd4, 0x3d2c34f1, 0x3573df88, 0x3bb1bf07, 0x1652c0bd, 0xec7e937b, 0x56193951,
     0x8ef109e1, 0xb8b48991, 0x99b315f3, 0xa2da725b, 0xb68540ee, 0x929a21a0, 0x8e1c9a1f, 0x953eb961,
     0x00000051}
};

const p521_point p521_point_generator = {
    // G.x = 0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d
    //       3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
    {{0xc2e5bd66, 0xf97e7e31, 0x856a429b, 0x3348b3c1, 0xa2ffa8de, 0xfe1dc127, 0xefe75928,
      0xa14b5e77, 0x6b4d3dba, 0xf828af60, 0x053fb521, 0x9c648139, 0x2395b442, 0x9e3ecb66,
      0x0404e9cd, 0x858e06b7, 0x000000c6}},
    // G.y = 0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e
    //       662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
    {{0x9fd16650, 0x88be9476, 0xa272c240, 0x353c7086, 0x3fad0761, 0xc550b901, 0x5ef42640,
      0x97ee7299, 0x273e662c, 0x17afbd17, 0x579b4468, 0x98f54449, 0x2c7d1bd9, 0x5c8a5fb4,
      0x9a3bc004, 0x39296a78, 0x00000118}},
    // Z = 1: G is given affine.
    {{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
};

const p521_point p521_point_infinity = {
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    // Any nonzero Y stands for the same point; one is the value the
    // affine reader would hand back.
    {{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
};

// Renes-Costello-Batina Algorithm 4, the complete addition for a = -3,
// step for step in the paper's order and with the paper's register names,
// as p256_point.c writes it. Every step is a field operation over operands
// already below p, so nothing here can overflow.
void p521_point_add(p521_point *o, const p521_point *a, const p521_point *b) {
    p521_fe t0;
    p521_fe t1;
    p521_fe t2;
    p521_fe t3;
    p521_fe t4;
    p521_fe x3;
    p521_fe y3;
    p521_fe z3;

    p521_fe_mul(&t0, &a->x, &b->x);
    p521_fe_mul(&t1, &a->y, &b->y);
    p521_fe_mul(&t2, &a->z, &b->z);
    p521_fe_add(&t3, &a->x, &a->y);
    p521_fe_add(&t4, &b->x, &b->y);
    p521_fe_mul(&t3, &t3, &t4);
    p521_fe_add(&t4, &t0, &t1);
    p521_fe_sub(&t3, &t3, &t4);
    p521_fe_add(&t4, &a->y, &a->z);
    p521_fe_add(&x3, &b->y, &b->z);
    p521_fe_mul(&t4, &t4, &x3);
    p521_fe_add(&x3, &t1, &t2);
    p521_fe_sub(&t4, &t4, &x3);
    p521_fe_add(&x3, &a->x, &a->z);
    p521_fe_add(&y3, &b->x, &b->z);
    p521_fe_mul(&x3, &x3, &y3);
    p521_fe_add(&y3, &t0, &t2);
    p521_fe_sub(&y3, &x3, &y3);
    p521_fe_mul(&z3, &B, &t2);
    p521_fe_sub(&x3, &y3, &z3);
    p521_fe_add(&z3, &x3, &x3);
    p521_fe_add(&x3, &x3, &z3);
    p521_fe_sub(&z3, &t1, &x3);
    p521_fe_add(&x3, &t1, &x3);
    p521_fe_mul(&y3, &B, &y3);
    p521_fe_add(&t1, &t2, &t2);
    p521_fe_add(&t2, &t1, &t2);
    p521_fe_sub(&y3, &y3, &t2);
    p521_fe_sub(&y3, &y3, &t0);
    p521_fe_add(&t1, &y3, &y3);
    p521_fe_add(&y3, &t1, &y3);
    p521_fe_add(&t1, &t0, &t0);
    p521_fe_add(&t0, &t1, &t0);
    p521_fe_sub(&t0, &t0, &t2);
    p521_fe_mul(&t1, &t4, &y3);
    p521_fe_mul(&t2, &t0, &y3);
    p521_fe_mul(&y3, &x3, &z3);
    p521_fe_add(&y3, &y3, &t2);
    p521_fe_mul(&x3, &t3, &x3);
    p521_fe_sub(&x3, &x3, &t1);
    p521_fe_mul(&z3, &t4, &z3);
    p521_fe_mul(&t1, &t3, &t0);
    p521_fe_add(&z3, &z3, &t1);

    // o may alias a or b, so the three coordinates move only now, after
    // every read of a and b is done.
    o->x = x3;
    o->y = y3;
    o->z = z3;
}

void p521_point_cswap(p521_point *a, p521_point *b, uint32_t mask) {
    p521_fe_cswap(&a->x, &b->x, mask);
    p521_fe_cswap(&a->y, &b->y, mask);
    p521_fe_cswap(&a->z, &b->z, mask);
}

// One round of the Montgomery ladder, for bit i of k: exchange when the
// bit is set, add, double, exchange back. A function of its own so
// proof/p521_point_ladder_harness.c can prove one round over any k and any
// i in [0, 520]. The bit becomes a mask by a subtraction of one, never by
// negating the bit (ct.h, https://github.com/c4milo/chapulin/issues/106).
static void ladder_round(p521_point *r0, p521_point *r1, p521_point *sum, const p521_scalar *k,
                         int i) {
    uint32_t bit = (k->word[i >> 5] >> (i & 31)) & 1U;
    uint32_t mask = ~(bit - 1U); // clear bit -> zero, set bit -> all ones
    p521_point_cswap(r0, r1, mask);
    p521_point_add(sum, r0, r1);
    p521_point_add(r0, r0, r0);
    *r1 = *sum;
    p521_point_cswap(r0, r1, mask);
}

void p521_point_mul(p521_point *o, const p521_scalar *k, const p521_point *p) {
    p521_point r0 = p521_point_infinity;
    p521_point r1 = *p;
    p521_point sum;

    // Most significant bit first: 521 rounds, each the same work whatever
    // the bit holds.
    for (int i = P521_SCALAR_BITS - 1; i >= 0; i--) {
        ladder_round(&r0, &r1, &sum, k, i);
    }
    *o = r0;

    ct_wipe(&r0, sizeof r0);
    ct_wipe(&r1, sizeof r1);
    ct_wipe(&sum, sizeof sum);
}

void p521_point_base_mul(p521_point *o, const p521_scalar *k) {
    p521_point_mul(o, k, &p521_point_generator);
}

// All ones when the pair (x, y) satisfies y^2 = x^3 - 3x + b, zero
// otherwise. Three additions stand in for the constant 3. No branch reads
// a coordinate.
static uint32_t curve_equation_mask(const p521_fe *x, const p521_fe *y) {
    p521_fe lhs;
    p521_fe rhs;
    p521_fe three_x;
    p521_fe_sqr(&lhs, y);
    p521_fe_sqr(&rhs, x);
    p521_fe_mul(&rhs, &rhs, x);
    p521_fe_add(&three_x, x, x);
    p521_fe_add(&three_x, &three_x, x);
    p521_fe_sub(&rhs, &rhs, &three_x);
    p521_fe_add(&rhs, &rhs, &B);
    return p521_fe_equal_mask(&lhs, &rhs);
}

uint32_t p521_point_from_bytes(p521_point *o, const uint8_t in[P521_POINT_LEN]) {
    // SEC 1 section 2.3.3's tag for an uncompressed point. Both returns
    // below read the peer's bytes, which are public.
    if (in[0] != 0x04) { // RFC 9846 §4.3.8.2: the uncompressed form alone (rfc9846.txt:2261-2275)
        return 0;
    }
    p521_fe_from_bytes(&o->x, in + 1);
    p521_fe_from_bytes(&o->y, in + 1 + P521_FE_LEN);
    // RFC 9846 §4.3.8.2: each coordinate in [0, p - 1] (rfc9846.txt:2282-2284)
    if ((p521_fe_reduced_mask(&o->x) & p521_fe_reduced_mask(&o->y)) == 0) {
        return 0;
    }
    o->z = p521_fe_one;
    // RFC 9846 §4.3.8.2: the point is on the curve (rfc9846.txt:2284-2285)
    return curve_equation_mask(&o->x, &o->y);
}

uint32_t p521_point_affine(uint8_t x[P521_FE_LEN], uint8_t y[P521_FE_LEN], const p521_point *a) {
    p521_fe z_inverse;
    p521_fe coord;

    // p521_fe_inv sends 0 to 0, so an infinite point leaves zero bytes
    // here and the mask below is what tells the caller to discard them.
    p521_fe_inv(&z_inverse, &a->z);
    p521_fe_mul(&coord, &a->x, &z_inverse);
    p521_fe_to_bytes(x, &coord);
    if (y != NULL) {
        p521_fe_mul(&coord, &a->y, &z_inverse);
        p521_fe_to_bytes(y, &coord);
    }

    uint32_t finite = ~p521_fe_zero_mask(&a->z);
    ct_wipe(&z_inverse, sizeof z_inverse);
    ct_wipe(&coord, sizeof coord);
    return finite;
}
