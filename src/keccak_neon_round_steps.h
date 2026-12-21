// One round of Keccak-f[1600], as a block of statements, for keccak_neon_round.h and
// keccak_neon.c. A file includes it in the body of a round's loop, where the variable round
// holds the round's index. Before each include the file defines:
//
//   KN_LANE            the type of a lane: uint64x2_t for two states in a NEON vector, or
//                      uint64_t for one state in a general register.
//   KN_A(n)            the name of lane n of the state, for n from 0 to 24.
//   kn_xor3(x, y, z)   x ^ y ^ z, each lane: EOR3 on the SHA-3 instructions.
//   kn_rax1(x, y)      x ^ rotate_left(y, 1), each lane: RAX1.
//   kn_xar(x, y, r)    rotate_left(x ^ y, r), each lane, for r from 1 to 63: XAR by 64 - r.
//   kn_bcax(x, y, z)   x ^ (y & ~z), each lane: BCAX.
//   kn_bic_xor(x, y, z) the same value, for the even lanes of chi: BCAX, or BIC and EOR where
//                      the file names it so.
//   kn_xor(x, y)       x ^ y, each lane.
//   kn_iota(x, round)  x ^ RC[round], each lane.
//
// The round is sha3.c's keccak_round with each step on one of these operations, in sha3_hw.c's
// order (docs/decisions.md 99):
//
//   theta: two kn_xor3 make a column's parity, and kn_rax1 is d[x] = c[x - 1] ^
//     rotate_left(c[x + 1], 1).
//   rho and pi: kn_xar is theta's XOR of d into a lane and rho's rotation of it, at once. The
//     sources and the offsets are sha3.c's 25 lines.
//   chi: kn_bcax(b[x], b[x + 2], b[x + 1]) is b[x] ^ (~b[x + 1] & b[x + 2]). The 13 lanes of
//     even index take kn_bic_xor in its place, and the 12 of odd index kn_bcax. On a Neoverse N2
//     BCAX runs on the vector pipe V0 alone, and BIC and EOR run on V0 or V1, so the SHA-3 form
//     of three states runs the even lanes as BIC and EOR and gives V1 part of V0's work
//     (docs/decisions.md 358).
//   iota: an exclusive OR of the round constant into lane 0.
//
// The five values of d are computed in the order that reads each parity for the last time as
// early as it can, as in sha3_hw.c. The block's braces hold the values b, c and d, so one loop
// may include the file twice, once for each type of lane (docs/decisions.md 343). No include
// guard: the file is read once for each such use.

{
    KN_LANE c0 = kn_xor3(kn_xor3(KN_A(0), KN_A(5), KN_A(10)), KN_A(15), KN_A(20));
    KN_LANE c2 = kn_xor3(kn_xor3(KN_A(2), KN_A(7), KN_A(12)), KN_A(17), KN_A(22));
    KN_LANE d1 = kn_rax1(c0, c2);
    KN_LANE c1 = kn_xor3(kn_xor3(KN_A(1), KN_A(6), KN_A(11)), KN_A(16), KN_A(21));
    KN_LANE b1 = kn_xar(KN_A(6), d1, 44);
    KN_LANE b8 = kn_xar(KN_A(16), d1, 45);
    KN_LANE b10 = kn_xar(KN_A(1), d1, 1);
    KN_LANE b17 = kn_xar(KN_A(11), d1, 10);
    KN_LANE b24 = kn_xar(KN_A(21), d1, 2);
    KN_LANE c3 = kn_xor3(kn_xor3(KN_A(3), KN_A(8), KN_A(13)), KN_A(18), KN_A(23));
    KN_LANE d4 = kn_rax1(c3, c0);
    KN_LANE c4 = kn_xor3(kn_xor3(KN_A(4), KN_A(9), KN_A(14)), KN_A(19), KN_A(24));
    KN_LANE b4 = kn_xar(KN_A(24), d4, 14);
    KN_LANE b6 = kn_xar(KN_A(9), d4, 20);
    KN_LANE b13 = kn_xar(KN_A(19), d4, 8);
    KN_LANE b15 = kn_xar(KN_A(4), d4, 27);
    KN_LANE b22 = kn_xar(KN_A(14), d4, 39);
    KN_LANE d3 = kn_rax1(c2, c4);
    KN_LANE b3 = kn_xar(KN_A(18), d3, 21);
    KN_LANE b5 = kn_xar(KN_A(3), d3, 28);
    KN_LANE b12 = kn_xar(KN_A(13), d3, 25);
    KN_LANE b19 = kn_xar(KN_A(23), d3, 56);
    KN_LANE b21 = kn_xar(KN_A(8), d3, 55);
    KN_LANE d0 = kn_rax1(c4, c1);
    KN_LANE b0 = kn_xor(KN_A(0), d0);
    KN_LANE b7 = kn_xar(KN_A(10), d0, 3);
    KN_LANE b14 = kn_xar(KN_A(20), d0, 18);
    KN_LANE b16 = kn_xar(KN_A(5), d0, 36);
    KN_LANE b23 = kn_xar(KN_A(15), d0, 41);
    KN_LANE d2 = kn_rax1(c1, c3);
    KN_LANE b2 = kn_xar(KN_A(12), d2, 43);
    KN_LANE b9 = kn_xar(KN_A(22), d2, 61);
    KN_LANE b11 = kn_xar(KN_A(7), d2, 6);
    KN_LANE b18 = kn_xar(KN_A(17), d2, 15);
    KN_LANE b20 = kn_xar(KN_A(2), d2, 62);

    KN_A(0) = kn_bic_xor(b0, b2, b1);
    KN_A(1) = kn_bcax(b1, b3, b2);
    KN_A(2) = kn_bic_xor(b2, b4, b3);
    KN_A(3) = kn_bcax(b3, b0, b4);
    KN_A(4) = kn_bic_xor(b4, b1, b0);
    KN_A(5) = kn_bcax(b5, b7, b6);
    KN_A(6) = kn_bic_xor(b6, b8, b7);
    KN_A(7) = kn_bcax(b7, b9, b8);
    KN_A(8) = kn_bic_xor(b8, b5, b9);
    KN_A(9) = kn_bcax(b9, b6, b5);
    KN_A(10) = kn_bic_xor(b10, b12, b11);
    KN_A(11) = kn_bcax(b11, b13, b12);
    KN_A(12) = kn_bic_xor(b12, b14, b13);
    KN_A(13) = kn_bcax(b13, b10, b14);
    KN_A(14) = kn_bic_xor(b14, b11, b10);
    KN_A(15) = kn_bcax(b15, b17, b16);
    KN_A(16) = kn_bic_xor(b16, b18, b17);
    KN_A(17) = kn_bcax(b17, b19, b18);
    KN_A(18) = kn_bic_xor(b18, b15, b19);
    KN_A(19) = kn_bcax(b19, b16, b15);
    KN_A(20) = kn_bic_xor(b20, b22, b21);
    KN_A(21) = kn_bcax(b21, b23, b22);
    KN_A(22) = kn_bic_xor(b22, b24, b23);
    KN_A(23) = kn_bcax(b23, b20, b24);
    KN_A(24) = kn_bic_xor(b24, b21, b20);

    KN_A(0) = kn_iota(KN_A(0), round);
}
