// One round of Keccak-f[1600] (FIPS 202 §3.3) on several states at once, lane i of every state
// in vector i, which keccak_avx512.c includes once for each of its two forms: the four-way form
// on the 256-bit registers and the eight-way form on the 512-bit registers. Before each include
// the file defines six names, and after it removes them:
//
//   - KECCAK_ROUND, the name of the function;
//   - LANES, the vector type;
//   - LANES_XOR(a, b), a ^ b;
//   - LANES_XOR5(a, b, c, d, e), the exclusive OR of five vectors, on two VPTERNLOGQ;
//   - LANES_ROTATE_LEFT(x, r), each 64-bit lane rotated left by r, on one VPROLQ;
//   - LANES_CHI(b0, b1, b2), b0 ^ (~b1 & b2), on one VPTERNLOGQ.
//
// The round is sha3.c's keccak_round, line for line. One text for both forms keeps the rotation
// counts and the order of the lanes in one place. This header has no include guard, because
// the file includes it twice.
static inline void KECCAK_ROUND(LANES a[25], LANES round_constant) {
    LANES c0 = LANES_XOR5(a[0], a[5], a[10], a[15], a[20]);
    LANES c1 = LANES_XOR5(a[1], a[6], a[11], a[16], a[21]);
    LANES c2 = LANES_XOR5(a[2], a[7], a[12], a[17], a[22]);
    LANES c3 = LANES_XOR5(a[3], a[8], a[13], a[18], a[23]);
    LANES c4 = LANES_XOR5(a[4], a[9], a[14], a[19], a[24]);
    LANES d0 = LANES_XOR(c4, LANES_ROTATE_LEFT(c1, 1));
    LANES d1 = LANES_XOR(c0, LANES_ROTATE_LEFT(c2, 1));
    LANES d2 = LANES_XOR(c1, LANES_ROTATE_LEFT(c3, 1));
    LANES d3 = LANES_XOR(c2, LANES_ROTATE_LEFT(c4, 1));
    LANES d4 = LANES_XOR(c3, LANES_ROTATE_LEFT(c0, 1));
#ifndef __clang__
    // The empty statement keeps d0 to d4 in registers, and emits nothing. Without it gcc 16.2
    // joins each d into the VPTERNLOGQ of each lane. Then c and its rotation stay in registers
    // until the last lane, and lanes go to the stack. gcc wrote 152 instructions for a round of
    // the eight-way form, 33 of them stack moves, and now writes 134, 20 of them stack moves
    // (docs/decisions.md 332).
    __asm__("" : "+v"(d0), "+v"(d1), "+v"(d2), "+v"(d3), "+v"(d4));
#endif

    a[0] = LANES_XOR(a[0], d0);
    a[5] = LANES_XOR(a[5], d0);
    a[10] = LANES_XOR(a[10], d0);
    a[15] = LANES_XOR(a[15], d0);
    a[20] = LANES_XOR(a[20], d0);
    a[1] = LANES_XOR(a[1], d1);
    a[6] = LANES_XOR(a[6], d1);
    a[11] = LANES_XOR(a[11], d1);
    a[16] = LANES_XOR(a[16], d1);
    a[21] = LANES_XOR(a[21], d1);
    a[2] = LANES_XOR(a[2], d2);
    a[7] = LANES_XOR(a[7], d2);
    a[12] = LANES_XOR(a[12], d2);
    a[17] = LANES_XOR(a[17], d2);
    a[22] = LANES_XOR(a[22], d2);
    a[3] = LANES_XOR(a[3], d3);
    a[8] = LANES_XOR(a[8], d3);
    a[13] = LANES_XOR(a[13], d3);
    a[18] = LANES_XOR(a[18], d3);
    a[23] = LANES_XOR(a[23], d3);
    a[4] = LANES_XOR(a[4], d4);
    a[9] = LANES_XOR(a[9], d4);
    a[14] = LANES_XOR(a[14], d4);
    a[19] = LANES_XOR(a[19], d4);
    a[24] = LANES_XOR(a[24], d4);

    LANES b0 = a[0];
    LANES b1 = LANES_ROTATE_LEFT(a[6], 44);
    LANES b2 = LANES_ROTATE_LEFT(a[12], 43);
    LANES b3 = LANES_ROTATE_LEFT(a[18], 21);
    LANES b4 = LANES_ROTATE_LEFT(a[24], 14);

    LANES b5 = LANES_ROTATE_LEFT(a[3], 28);
    LANES b6 = LANES_ROTATE_LEFT(a[9], 20);
    LANES b7 = LANES_ROTATE_LEFT(a[10], 3);
    LANES b8 = LANES_ROTATE_LEFT(a[16], 45);
    LANES b9 = LANES_ROTATE_LEFT(a[22], 61);

    LANES b10 = LANES_ROTATE_LEFT(a[1], 1);
    LANES b11 = LANES_ROTATE_LEFT(a[7], 6);
    LANES b12 = LANES_ROTATE_LEFT(a[13], 25);
    LANES b13 = LANES_ROTATE_LEFT(a[19], 8);
    LANES b14 = LANES_ROTATE_LEFT(a[20], 18);

    LANES b15 = LANES_ROTATE_LEFT(a[4], 27);
    LANES b16 = LANES_ROTATE_LEFT(a[5], 36);
    LANES b17 = LANES_ROTATE_LEFT(a[11], 10);
    LANES b18 = LANES_ROTATE_LEFT(a[17], 15);
    LANES b19 = LANES_ROTATE_LEFT(a[23], 56);

    LANES b20 = LANES_ROTATE_LEFT(a[2], 62);
    LANES b21 = LANES_ROTATE_LEFT(a[8], 55);
    LANES b22 = LANES_ROTATE_LEFT(a[14], 39);
    LANES b23 = LANES_ROTATE_LEFT(a[15], 41);
    LANES b24 = LANES_ROTATE_LEFT(a[21], 2);

    a[0] = LANES_CHI(b0, b1, b2);
    a[1] = LANES_CHI(b1, b2, b3);
    a[2] = LANES_CHI(b2, b3, b4);
    a[3] = LANES_CHI(b3, b4, b0);
    a[4] = LANES_CHI(b4, b0, b1);
    a[5] = LANES_CHI(b5, b6, b7);
    a[6] = LANES_CHI(b6, b7, b8);
    a[7] = LANES_CHI(b7, b8, b9);
    a[8] = LANES_CHI(b8, b9, b5);
    a[9] = LANES_CHI(b9, b5, b6);
    a[10] = LANES_CHI(b10, b11, b12);
    a[11] = LANES_CHI(b11, b12, b13);
    a[12] = LANES_CHI(b12, b13, b14);
    a[13] = LANES_CHI(b13, b14, b10);
    a[14] = LANES_CHI(b14, b10, b11);
    a[15] = LANES_CHI(b15, b16, b17);
    a[16] = LANES_CHI(b16, b17, b18);
    a[17] = LANES_CHI(b17, b18, b19);
    a[18] = LANES_CHI(b18, b19, b15);
    a[19] = LANES_CHI(b19, b15, b16);
    a[20] = LANES_CHI(b20, b21, b22);
    a[21] = LANES_CHI(b21, b22, b23);
    a[22] = LANES_CHI(b22, b23, b24);
    a[23] = LANES_CHI(b23, b24, b20);
    a[24] = LANES_CHI(b24, b20, b21);

    a[0] = LANES_XOR(a[0], round_constant);
}
