// The body of keccak_neon.c's two permutations of two states. keccak_neon.c includes this file
// twice: once with the four operations below on plain NEON, and once on FEAT_SHA3's
// instructions. So both forms run the same text, and only the four operations differ. Before
// each include keccak_neon.c defines:
//
//   KN_PERMUTE         the name of the function this file defines.
//   kn_xor3(x, y, z)   x ^ y ^ z, each lane: EOR3.
//   kn_rax1(x, y)      x ^ rotate_left(y, 1), each lane: RAX1.
//   kn_xar(x, y, r)    rotate_left(x ^ y, r), each lane, for r from 1 to 63: XAR by 64 - r.
//   kn_bcax(x, y, z)   x ^ (y & ~z), each lane: BCAX.
//
// Both forms run every lane of chi on kn_bcax, so this file names kn_bic_xor so too.
//
// Lane i of both states is the vector a<i>, and a round is keccak_neon_round_steps.h on those
// vectors. The state stays in 25 registers through the 24 rounds. No include guard: the file is
// read twice on purpose.

#define KN_LANE uint64x2_t
#define KN_A(n) a##n
#define kn_xor veorq_u64
#define kn_iota(x, r) veorq_u64((x), vld1q_dup_u64(&RC[(r)]))
#define kn_bic_xor kn_bcax

void KN_PERMUTE(keccak_x2 *s) {
    uint64x2_t a0 = vld1q_u64(s->lane[0]);
    uint64x2_t a1 = vld1q_u64(s->lane[1]);
    uint64x2_t a2 = vld1q_u64(s->lane[2]);
    uint64x2_t a3 = vld1q_u64(s->lane[3]);
    uint64x2_t a4 = vld1q_u64(s->lane[4]);
    uint64x2_t a5 = vld1q_u64(s->lane[5]);
    uint64x2_t a6 = vld1q_u64(s->lane[6]);
    uint64x2_t a7 = vld1q_u64(s->lane[7]);
    uint64x2_t a8 = vld1q_u64(s->lane[8]);
    uint64x2_t a9 = vld1q_u64(s->lane[9]);
    uint64x2_t a10 = vld1q_u64(s->lane[10]);
    uint64x2_t a11 = vld1q_u64(s->lane[11]);
    uint64x2_t a12 = vld1q_u64(s->lane[12]);
    uint64x2_t a13 = vld1q_u64(s->lane[13]);
    uint64x2_t a14 = vld1q_u64(s->lane[14]);
    uint64x2_t a15 = vld1q_u64(s->lane[15]);
    uint64x2_t a16 = vld1q_u64(s->lane[16]);
    uint64x2_t a17 = vld1q_u64(s->lane[17]);
    uint64x2_t a18 = vld1q_u64(s->lane[18]);
    uint64x2_t a19 = vld1q_u64(s->lane[19]);
    uint64x2_t a20 = vld1q_u64(s->lane[20]);
    uint64x2_t a21 = vld1q_u64(s->lane[21]);
    uint64x2_t a22 = vld1q_u64(s->lane[22]);
    uint64x2_t a23 = vld1q_u64(s->lane[23]);
    uint64x2_t a24 = vld1q_u64(s->lane[24]);

    for (int round = 0; round < 24; round++) {
#include "keccak_neon_round_steps.h"
    }

    vst1q_u64(s->lane[0], a0);
    vst1q_u64(s->lane[1], a1);
    vst1q_u64(s->lane[2], a2);
    vst1q_u64(s->lane[3], a3);
    vst1q_u64(s->lane[4], a4);
    vst1q_u64(s->lane[5], a5);
    vst1q_u64(s->lane[6], a6);
    vst1q_u64(s->lane[7], a7);
    vst1q_u64(s->lane[8], a8);
    vst1q_u64(s->lane[9], a9);
    vst1q_u64(s->lane[10], a10);
    vst1q_u64(s->lane[11], a11);
    vst1q_u64(s->lane[12], a12);
    vst1q_u64(s->lane[13], a13);
    vst1q_u64(s->lane[14], a14);
    vst1q_u64(s->lane[15], a15);
    vst1q_u64(s->lane[16], a16);
    vst1q_u64(s->lane[17], a17);
    vst1q_u64(s->lane[18], a18);
    vst1q_u64(s->lane[19], a19);
    vst1q_u64(s->lane[20], a20);
    vst1q_u64(s->lane[21], a21);
    vst1q_u64(s->lane[22], a22);
    vst1q_u64(s->lane[23], a23);
    vst1q_u64(s->lane[24], a24);
}

#undef KN_LANE
#undef KN_A
#undef kn_xor
#undef kn_iota
#undef kn_bic_xor
