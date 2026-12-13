// The form of sha3.c's Keccak-f[1600] that an arm64 host object runs where gcc compiled it
// (docs/decisions.md 323). sha3.c alone includes this file, after rotate_left and RC, which the
// text here reads. Every object compiles the form, so the sha3_round harness and
// bin/sha3_equiv_test hold it on every machine.
//
// The form holds lane L of the state rotated right by SHA3_DEFERRED_SHIFT[L] bits, its shift. An
// A64 EOR, AND or BIC can rotate its second operand by a constant in the same instruction. So the
// rotations of rho, the rotation of theta's d and the shifts themselves become operands of the
// logic instructions. The plain form writes 24 rotations a round that no logic instruction takes.
//
// The shifts are a fixed point of the round: a round that reads every lane at its shift writes
// every lane at its shift. So one text of the round runs 24 times. A line of chi computes
// b ^ (~c & d). It rotates the result of the AND-NOT, or it rotates b, whichever leaves the lane at
// its shift, so each line takes one rotation and no instruction more. Lane 0's shift is 0, so the
// round constant enters it unrotated. keccak_f1600_deferred rotates each lane to its shift before
// the first round and back after the last.
//
// The lines below are the plain form's round with each value at its shift: theta's five column
// parities and five values of d, then each lane with its column's d, then chi on rho and pi. The
// numbers are the differences between the shifts, modulo 64. proof/sha3_round_harness.c proves the
// round equal to FIPS 202's round on lanes at their shifts, for every state and every round
// constant.
#ifndef CH_SHA3_DEFERRED_H
#define CH_SHA3_DEFERRED_H

#include <stdint.h>

// The shift of each lane, lane x + 5y at index x + 5y.
static const unsigned SHA3_DEFERRED_SHIFT[25] = {0, 25, 33, 0, 33, 28, 45, 18, 28, 18, 33, 8, 33,
                                                 8, 24, 18, 0, 18, 60, 0,  31, 19, 21, 31, 19};

// keccak_round on lanes at their shifts.
static inline __attribute__((always_inline)) void keccak_round_deferred(uint64_t a[25],
                                                                        uint64_t round_constant) {
    uint64_t c0 = a[0] ^ rotate_left(a[5], 28) ^ rotate_left(a[10], 33) ^ rotate_left(a[15], 18) ^
                  rotate_left(a[20], 31);
    uint64_t c1 = a[1] ^ rotate_left(a[6], 20) ^ rotate_left(a[11], 47) ^ rotate_left(a[16], 39) ^
                  rotate_left(a[21], 58);
    uint64_t c2 =
        a[2] ^ rotate_left(a[7], 49) ^ a[12] ^ rotate_left(a[17], 49) ^ rotate_left(a[22], 52);
    uint64_t c3 = a[3] ^ rotate_left(a[8], 28) ^ rotate_left(a[13], 8) ^ rotate_left(a[18], 60) ^
                  rotate_left(a[23], 31);
    uint64_t c4 = a[4] ^ rotate_left(a[9], 49) ^ rotate_left(a[14], 55) ^ rotate_left(a[19], 31) ^
                  rotate_left(a[24], 50);
    uint64_t d0 = c4 ^ rotate_left(c1, 57);
    uint64_t d1 = c0 ^ rotate_left(c2, 34);
    uint64_t d2 = c1 ^ rotate_left(c3, 40);
    uint64_t d3 = c2 ^ rotate_left(c4, 1);
    uint64_t d4 = c3 ^ rotate_left(c0, 1);
    a[0] ^= rotate_left(d0, 33);
    a[1] ^= rotate_left(d1, 39);
    a[2] ^= rotate_left(d2, 56);
    a[3] ^= rotate_left(d3, 33);
    a[4] ^= rotate_left(d4, 31);
    a[5] ^= rotate_left(d0, 5);
    a[6] ^= rotate_left(d1, 19);
    a[7] ^= rotate_left(d2, 7);
    a[8] ^= rotate_left(d3, 5);
    a[9] ^= rotate_left(d4, 46);
    a[10] ^= d0;
    a[11] ^= rotate_left(d1, 56);
    a[12] ^= rotate_left(d2, 56);
    a[13] ^= rotate_left(d3, 25);
    a[14] ^= rotate_left(d4, 40);
    a[15] ^= rotate_left(d0, 15);
    a[16] ^= d1;
    a[17] ^= rotate_left(d2, 7);
    a[18] ^= rotate_left(d3, 37);
    a[19] ^= d4;
    a[20] ^= rotate_left(d0, 2);
    a[21] ^= rotate_left(d1, 45);
    a[22] ^= rotate_left(d2, 4);
    a[23] ^= rotate_left(d3, 2);
    a[24] ^= rotate_left(d4, 45);
    uint64_t t0 = a[12] & ~rotate_left(a[6], 13);
    uint64_t b0 = a[0] ^ rotate_left(t0, 12);
    uint64_t t1 = a[18] & ~rotate_left(a[12], 59);
    uint64_t b1 = a[6] ^ rotate_left(t1, 56);
    uint64_t b2 = rotate_left(a[12], 43) ^ (a[24] & ~rotate_left(a[18], 48));
    uint64_t b3 = rotate_left(a[18], 17) ^ (a[0] & ~rotate_left(a[24], 33));
    uint64_t t4 = a[6] & ~rotate_left(a[0], 39);
    uint64_t b4 = a[24] ^ rotate_left(t4, 56);
    uint64_t t5 = a[10] & ~rotate_left(a[9], 2);
    uint64_t b5 = a[3] ^ rotate_left(t5, 8);
    uint64_t b6 = rotate_left(a[9], 57) ^ (a[16] & ~rotate_left(a[10], 55));
    uint64_t b7 = rotate_left(a[10], 18) ^ (a[22] & ~rotate_left(a[16], 27));
    uint64_t b8 = rotate_left(a[16], 17) ^ (a[3] & ~rotate_left(a[22], 54));
    uint64_t t9 = a[9] & ~rotate_left(a[3], 54);
    uint64_t b9 = a[22] ^ rotate_left(t9, 20);
    uint64_t b10 = rotate_left(a[1], 57) ^ (a[13] & ~rotate_left(a[7], 55));
    uint64_t b11 = rotate_left(a[7], 16) ^ (a[19] & ~rotate_left(a[13], 25));
    uint64_t t12 = a[20] & ~rotate_left(a[19], 23);
    uint64_t b12 = a[13] ^ rotate_left(t12, 16);
    uint64_t t13 = a[1] & ~rotate_left(a[20], 23);
    uint64_t b13 = a[19] ^ rotate_left(t13, 18);
    uint64_t b14 = rotate_left(a[20], 25) ^ (a[7] & ~rotate_left(a[1], 2));
    uint64_t b15 = rotate_left(a[4], 42) ^ (a[11] & ~rotate_left(a[5], 46));
    uint64_t t16 = a[17] & ~rotate_left(a[11], 49);
    uint64_t b16 = a[5] ^ rotate_left(t16, 33);
    uint64_t t17 = a[23] & ~rotate_left(a[17], 10);
    uint64_t b17 = a[11] ^ rotate_left(t17, 5);
    uint64_t b18 = rotate_left(a[17], 37) ^ (a[4] & ~rotate_left(a[23], 27));
    uint64_t b19 = rotate_left(a[23], 23) ^ (a[5] & ~rotate_left(a[4], 60));
    uint64_t t20 = a[14] & ~rotate_left(a[8], 20);
    uint64_t b20 = a[2] ^ rotate_left(t20, 32);
    uint64_t t21 = a[15] & ~rotate_left(a[14], 4);
    uint64_t b21 = a[8] ^ rotate_left(t21, 40);
    uint64_t b22 = rotate_left(a[14], 42) ^ (a[21] & ~rotate_left(a[15], 38));
    uint64_t b23 = rotate_left(a[15], 28) ^ (a[2] & ~rotate_left(a[21], 54));
    uint64_t b24 = rotate_left(a[21], 2) ^ (a[8] & ~rotate_left(a[2], 12));
    a[0] = b0 ^ round_constant;
    a[1] = b1;
    a[2] = b2;
    a[3] = b3;
    a[4] = b4;
    a[5] = b5;
    a[6] = b6;
    a[7] = b7;
    a[8] = b8;
    a[9] = b9;
    a[10] = b10;
    a[11] = b11;
    a[12] = b12;
    a[13] = b13;
    a[14] = b14;
    a[15] = b15;
    a[16] = b16;
    a[17] = b17;
    a[18] = b18;
    a[19] = b19;
    a[20] = b20;
    a[21] = b21;
    a[22] = b22;
    a[23] = b23;
    a[24] = b24;
}

// Keccak-f[1600] on s in this form: each lane to its shift, 24 rounds, and each lane back.
static void keccak_f1600_deferred(uint64_t s[25]) {
    uint64_t a[25];
    a[0] = s[0];
    a[1] = rotate_left(s[1], 39);
    a[2] = rotate_left(s[2], 31);
    a[3] = s[3];
    a[4] = rotate_left(s[4], 31);
    a[5] = rotate_left(s[5], 36);
    a[6] = rotate_left(s[6], 19);
    a[7] = rotate_left(s[7], 46);
    a[8] = rotate_left(s[8], 36);
    a[9] = rotate_left(s[9], 46);
    a[10] = rotate_left(s[10], 31);
    a[11] = rotate_left(s[11], 56);
    a[12] = rotate_left(s[12], 31);
    a[13] = rotate_left(s[13], 56);
    a[14] = rotate_left(s[14], 40);
    a[15] = rotate_left(s[15], 46);
    a[16] = s[16];
    a[17] = rotate_left(s[17], 46);
    a[18] = rotate_left(s[18], 4);
    a[19] = s[19];
    a[20] = rotate_left(s[20], 33);
    a[21] = rotate_left(s[21], 45);
    a[22] = rotate_left(s[22], 43);
    a[23] = rotate_left(s[23], 33);
    a[24] = rotate_left(s[24], 45);
    for (int round = 0; round < 24; round++) {
        keccak_round_deferred(a, RC[round]);
    }
    s[0] = a[0];
    s[1] = rotate_left(a[1], 25);
    s[2] = rotate_left(a[2], 33);
    s[3] = a[3];
    s[4] = rotate_left(a[4], 33);
    s[5] = rotate_left(a[5], 28);
    s[6] = rotate_left(a[6], 45);
    s[7] = rotate_left(a[7], 18);
    s[8] = rotate_left(a[8], 28);
    s[9] = rotate_left(a[9], 18);
    s[10] = rotate_left(a[10], 33);
    s[11] = rotate_left(a[11], 8);
    s[12] = rotate_left(a[12], 33);
    s[13] = rotate_left(a[13], 8);
    s[14] = rotate_left(a[14], 24);
    s[15] = rotate_left(a[15], 18);
    s[16] = a[16];
    s[17] = rotate_left(a[17], 18);
    s[18] = rotate_left(a[18], 60);
    s[19] = a[19];
    s[20] = rotate_left(a[20], 31);
    s[21] = rotate_left(a[21], 19);
    s[22] = rotate_left(a[22], 21);
    s[23] = rotate_left(a[23], 31);
    s[24] = rotate_left(a[24], 19);
}

#endif
