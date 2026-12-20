// The body of keccak_neon.c's two permutations of four states, keccak_neon_permute_x4 and
// keccak_neon_permute_x4_eor3 (docs/decisions.md 352). keccak_neon.c includes this file twice,
// inside the pragma that turns FEAT_SHA3 on, and only the four operations on the pair differ.
// Before each include keccak_neon.c defines what keccak_neon_x3.h reads, with KN_PERMUTE_X4 in
// place of KN_PERMUTE_X3.
//
// The pair takes 24 rounds and each state in general registers 24, so the loop runs 24 passes,
// and each pass runs keccak_neon_round_steps.h three times: once on the pair in the vectors a0
// to a24, then twice on one state in the general registers w0 to w24. The first 12 passes run
// rounds 0 to 23 of state 2 and the last 12 those of state 3, and the pair's round counts on
// across the two halves. A round of the pair holds the vector pipes about as long as two rounds
// of one state hold the integer pipes, so the second state takes little more time than the
// third state of keccak_neon_x3.h. One state at a time sits in w0 to w24, so the compiler keeps
// no more lanes in stack slots than it does for three states (keccak_neon.h). The function is
// never inlined. The file undefines every name it reads. No include guard: the file is read
// twice on purpose.

__attribute__((noinline)) void KN_PERMUTE_X4(keccak_neon_x4 *s) {
    uint64x2_t a0 = vld1q_u64(s->pair.lane[0]);
    uint64x2_t a1 = vld1q_u64(s->pair.lane[1]);
    uint64x2_t a2 = vld1q_u64(s->pair.lane[2]);
    uint64x2_t a3 = vld1q_u64(s->pair.lane[3]);
    uint64x2_t a4 = vld1q_u64(s->pair.lane[4]);
    uint64x2_t a5 = vld1q_u64(s->pair.lane[5]);
    uint64x2_t a6 = vld1q_u64(s->pair.lane[6]);
    uint64x2_t a7 = vld1q_u64(s->pair.lane[7]);
    uint64x2_t a8 = vld1q_u64(s->pair.lane[8]);
    uint64x2_t a9 = vld1q_u64(s->pair.lane[9]);
    uint64x2_t a10 = vld1q_u64(s->pair.lane[10]);
    uint64x2_t a11 = vld1q_u64(s->pair.lane[11]);
    uint64x2_t a12 = vld1q_u64(s->pair.lane[12]);
    uint64x2_t a13 = vld1q_u64(s->pair.lane[13]);
    uint64x2_t a14 = vld1q_u64(s->pair.lane[14]);
    uint64x2_t a15 = vld1q_u64(s->pair.lane[15]);
    uint64x2_t a16 = vld1q_u64(s->pair.lane[16]);
    uint64x2_t a17 = vld1q_u64(s->pair.lane[17]);
    uint64x2_t a18 = vld1q_u64(s->pair.lane[18]);
    uint64x2_t a19 = vld1q_u64(s->pair.lane[19]);
    uint64x2_t a20 = vld1q_u64(s->pair.lane[20]);
    uint64x2_t a21 = vld1q_u64(s->pair.lane[21]);
    uint64x2_t a22 = vld1q_u64(s->pair.lane[22]);
    uint64x2_t a23 = vld1q_u64(s->pair.lane[23]);
    uint64x2_t a24 = vld1q_u64(s->pair.lane[24]);

    for (int half = 0; half < 2; half++) {
        uint64_t *lanes = s->lane[half];
        uint64_t w0 = lanes[0];
        uint64_t w1 = lanes[1];
        uint64_t w2 = lanes[2];
        uint64_t w3 = lanes[3];
        uint64_t w4 = lanes[4];
        uint64_t w5 = lanes[5];
        uint64_t w6 = lanes[6];
        uint64_t w7 = lanes[7];
        uint64_t w8 = lanes[8];
        uint64_t w9 = lanes[9];
        uint64_t w10 = lanes[10];
        uint64_t w11 = lanes[11];
        uint64_t w12 = lanes[12];
        uint64_t w13 = lanes[13];
        uint64_t w14 = lanes[14];
        uint64_t w15 = lanes[15];
        uint64_t w16 = lanes[16];
        uint64_t w17 = lanes[17];
        uint64_t w18 = lanes[18];
        uint64_t w19 = lanes[19];
        uint64_t w20 = lanes[20];
        uint64_t w21 = lanes[21];
        uint64_t w22 = lanes[22];
        uint64_t w23 = lanes[23];
        uint64_t w24 = lanes[24];
        for (int pass = 0; pass < 12; pass++) {
            {
                int round = 12 * half + pass;
#define KN_LANE uint64x2_t
#define KN_A(n) a##n
#define kn_xor veorq_u64
#define kn_iota(x, r) veorq_u64((x), vld1q_dup_u64(&RC[(r)]))
#include "keccak_neon_round_steps.h"
#undef KN_LANE
#undef KN_A
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax
#undef kn_xor
#undef kn_iota
            }
            {
                int round = 2 * pass;
#define KN_LANE uint64_t
#define KN_A(n) w##n
#define kn_xor3 kn_xor3_scalar
#define kn_rax1 kn_rax1_scalar
#define kn_xar kn_xar_scalar
#define kn_bcax kn_bcax_scalar
#define kn_xor kn_xor_scalar
#define kn_iota kn_iota_scalar
#include "keccak_neon_round_steps.h"
#undef KN_LANE
#undef KN_A
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax
#undef kn_xor
#undef kn_iota
            }
            {
                int round = 2 * pass + 1;
#define KN_LANE uint64_t
#define KN_A(n) w##n
#define kn_xor3 kn_xor3_scalar
#define kn_rax1 kn_rax1_scalar
#define kn_xar kn_xar_scalar
#define kn_bcax kn_bcax_scalar
#define kn_xor kn_xor_scalar
#define kn_iota kn_iota_scalar
#include "keccak_neon_round_steps.h"
#undef KN_LANE
#undef KN_A
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax
#undef kn_xor
#undef kn_iota
            }
        }
        lanes[0] = w0;
        lanes[1] = w1;
        lanes[2] = w2;
        lanes[3] = w3;
        lanes[4] = w4;
        lanes[5] = w5;
        lanes[6] = w6;
        lanes[7] = w7;
        lanes[8] = w8;
        lanes[9] = w9;
        lanes[10] = w10;
        lanes[11] = w11;
        lanes[12] = w12;
        lanes[13] = w13;
        lanes[14] = w14;
        lanes[15] = w15;
        lanes[16] = w16;
        lanes[17] = w17;
        lanes[18] = w18;
        lanes[19] = w19;
        lanes[20] = w20;
        lanes[21] = w21;
        lanes[22] = w22;
        lanes[23] = w23;
        lanes[24] = w24;
    }

    vst1q_u64(s->pair.lane[0], a0);
    vst1q_u64(s->pair.lane[1], a1);
    vst1q_u64(s->pair.lane[2], a2);
    vst1q_u64(s->pair.lane[3], a3);
    vst1q_u64(s->pair.lane[4], a4);
    vst1q_u64(s->pair.lane[5], a5);
    vst1q_u64(s->pair.lane[6], a6);
    vst1q_u64(s->pair.lane[7], a7);
    vst1q_u64(s->pair.lane[8], a8);
    vst1q_u64(s->pair.lane[9], a9);
    vst1q_u64(s->pair.lane[10], a10);
    vst1q_u64(s->pair.lane[11], a11);
    vst1q_u64(s->pair.lane[12], a12);
    vst1q_u64(s->pair.lane[13], a13);
    vst1q_u64(s->pair.lane[14], a14);
    vst1q_u64(s->pair.lane[15], a15);
    vst1q_u64(s->pair.lane[16], a16);
    vst1q_u64(s->pair.lane[17], a17);
    vst1q_u64(s->pair.lane[18], a18);
    vst1q_u64(s->pair.lane[19], a19);
    vst1q_u64(s->pair.lane[20], a20);
    vst1q_u64(s->pair.lane[21], a21);
    vst1q_u64(s->pair.lane[22], a22);
    vst1q_u64(s->pair.lane[23], a23);
    vst1q_u64(s->pair.lane[24], a24);
}
