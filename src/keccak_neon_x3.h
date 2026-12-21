// The body of keccak_neon.c's permutations of three states, keccak_neon_permute_x3,
// keccak_neon_permute_x3_eor3 and, where the object holds it, keccak_neon_permute_x3_sve2
// (docs/decisions.md 343, 347 and 359). keccak_neon.c includes this file once for each, the first
// inside the pragma that turns FEAT_SHA3 on and the others after it, and only the five operations
// on the pair differ. Before each include keccak_neon.c defines:
//
//   KN_PERMUTE_X3      the name of the function this file defines.
//   kn_xor3, kn_rax1, kn_xar and kn_bcax, the pair's operations, as keccak_neon_round.h
//                      names them.
//   kn_bic_xor         the pair's operation for the even lanes of chi, as
//                      keccak_neon_round_steps.h names it.
//   the scalar operations kn_xor3_scalar, kn_rax1_scalar, kn_xar_scalar, kn_bcax_scalar,
//                      kn_xor_scalar and kn_iota_scalar, for the third state.
//
// Each round runs keccak_neon_round_steps.h twice in one pass of the loop, first on the pair in
// the vectors a0 to a24, then on the third state in the general registers w0 to w24. The two
// runs share no value, so a core runs the second on its integer pipes while the first holds its
// vector pipes, and the third state takes little more time than the pair alone. The lanes and
// the values of a round do not fit the registers, so the compiler keeps some in stack slots of
// its choice, below the caller's frame (keccak_neon.h). The function is never inlined, so a
// test can read which form a caller ran from its calls. The file undefines every name it
// reads, so the next include defines them again. No include guard: the file is read twice on
// purpose.

__attribute__((noinline)) void KN_PERMUTE_X3(keccak_x3 *s) {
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
    uint64_t w0 = s->lane[0];
    uint64_t w1 = s->lane[1];
    uint64_t w2 = s->lane[2];
    uint64_t w3 = s->lane[3];
    uint64_t w4 = s->lane[4];
    uint64_t w5 = s->lane[5];
    uint64_t w6 = s->lane[6];
    uint64_t w7 = s->lane[7];
    uint64_t w8 = s->lane[8];
    uint64_t w9 = s->lane[9];
    uint64_t w10 = s->lane[10];
    uint64_t w11 = s->lane[11];
    uint64_t w12 = s->lane[12];
    uint64_t w13 = s->lane[13];
    uint64_t w14 = s->lane[14];
    uint64_t w15 = s->lane[15];
    uint64_t w16 = s->lane[16];
    uint64_t w17 = s->lane[17];
    uint64_t w18 = s->lane[18];
    uint64_t w19 = s->lane[19];
    uint64_t w20 = s->lane[20];
    uint64_t w21 = s->lane[21];
    uint64_t w22 = s->lane[22];
    uint64_t w23 = s->lane[23];
    uint64_t w24 = s->lane[24];

    for (int round = 0; round < 24; round++) {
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
#undef kn_bic_xor
#undef kn_xor
#undef kn_iota
#define KN_LANE uint64_t
#define KN_A(n) w##n
#define kn_xor3 kn_xor3_scalar
#define kn_rax1 kn_rax1_scalar
#define kn_xar kn_xar_scalar
#define kn_bcax kn_bcax_scalar
#define kn_bic_xor kn_bcax_scalar
#define kn_xor kn_xor_scalar
#define kn_iota kn_iota_scalar
#include "keccak_neon_round_steps.h"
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
    s->lane[0] = w0;
    s->lane[1] = w1;
    s->lane[2] = w2;
    s->lane[3] = w3;
    s->lane[4] = w4;
    s->lane[5] = w5;
    s->lane[6] = w6;
    s->lane[7] = w7;
    s->lane[8] = w8;
    s->lane[9] = w9;
    s->lane[10] = w10;
    s->lane[11] = w11;
    s->lane[12] = w12;
    s->lane[13] = w13;
    s->lane[14] = w14;
    s->lane[15] = w15;
    s->lane[16] = w16;
    s->lane[17] = w17;
    s->lane[18] = w18;
    s->lane[19] = w19;
    s->lane[20] = w20;
    s->lane[21] = w21;
    s->lane[22] = w22;
    s->lane[23] = w23;
    s->lane[24] = w24;
}

#undef KN_LANE
#undef KN_A
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax
#undef kn_bic_xor
#undef kn_xor
#undef kn_iota
