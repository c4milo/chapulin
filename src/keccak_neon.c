#include "keccak_neon.h"

// The whole file compiles only in a host object on arm64 (keccak_neon.h). On any other target
// it holds nothing: <stdint.h> is there through the header, so it is a translation unit still.
#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

#include <arm_neon.h>

#include "ct.h"
#include "keccak_round_constants.h"

// The plain NEON form. Each operation is one to three instructions that every arm64 CPU has: a
// rotation is a shift left (SHL) and a shift right and insert (SRI), x & ~y is BIC. Each works
// on both lanes at once and has no branch and no memory access that depends on a lane's value.
// kn_xar is a macro because SHL and SRI take their shift as an immediate.
static inline uint64x2_t kn_xor3_plain(uint64x2_t x, uint64x2_t y, uint64x2_t z) {
    return veorq_u64(veorq_u64(x, y), z);
}

static inline uint64x2_t kn_rax1_plain(uint64x2_t x, uint64x2_t y) {
    return veorq_u64(x, vsriq_n_u64(vshlq_n_u64(y, 1), y, 63));
}

static inline uint64x2_t kn_bcax_plain(uint64x2_t x, uint64x2_t y, uint64x2_t z) {
    return veorq_u64(x, vbicq_u64(y, z));
}

#define KN_ROTATE_PLAIN(t, r) vsriq_n_u64(vshlq_n_u64((t), (r)), (t), 64 - (r))

#define KN_PERMUTE keccak_neon_permute
#define kn_xor3 kn_xor3_plain
#define kn_rax1 kn_rax1_plain
#define kn_xar(x, y, r) KN_ROTATE_PLAIN(veorq_u64((x), (y)), r)
#define kn_bcax kn_bcax_plain
#include "keccak_neon_round.h"
#undef KN_PERMUTE
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax

// The forms on FEAT_SHA3's instructions, as sha3_hw.c's round runs them on one state. The
// pragma puts the target attribute that turns them on onto each function defined until the pop
// below, and on no function outside it, so the rest of the object runs on any arm64 CPU. clang
// and gcc both compile keccak_neon_permute_x3, whose input is public, and clang alone
// keccak_neon_permute_sha3, which keccak_neon_shake256 runs on secret input (keccak_neon.h,
// docs/decisions.md 99 and 343).
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("sha3"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("+sha3")
#endif

#define kn_xor3 veor3q_u64
#define kn_rax1 vrax1q_u64
#define kn_xar(x, y, r) vxarq_u64((x), (y), 64 - (r))
#define kn_bcax vbcaxq_u64

#ifdef CH_KECCAK_INSTRUCTIONS
#define KN_PERMUTE keccak_neon_permute_sha3
#include "keccak_neon_round.h"
#undef KN_PERMUTE
#endif

// keccak_neon_round_steps.h's operations on one state in general registers, for the third state
// of keccak_neon_permute_x3. Each is one or two instructions of the base instruction set: an
// exclusive OR, EOR with a rotated operand, ROR, or BIC.
static inline uint64_t kn_rotate_scalar(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64U - r));
}

static inline uint64_t kn_xor3_scalar(uint64_t x, uint64_t y, uint64_t z) {
    return x ^ y ^ z;
}

static inline uint64_t kn_rax1_scalar(uint64_t x, uint64_t y) {
    return x ^ kn_rotate_scalar(y, 1);
}

static inline uint64_t kn_xar_scalar(uint64_t x, uint64_t y, unsigned r) {
    return kn_rotate_scalar(x ^ y, r);
}

static inline uint64_t kn_bcax_scalar(uint64_t x, uint64_t y, uint64_t z) {
    return x ^ (y & ~z);
}

static inline uint64_t kn_xor_scalar(uint64_t x, uint64_t y) {
    return x ^ y;
}

static inline uint64_t kn_iota_scalar(uint64_t x, int round) {
    return x ^ RC[round];
}

#define kn_xor veorq_u64
#define kn_iota(x, r) veorq_u64((x), vld1q_dup_u64(&RC[(r)]))

// The three states: each round runs keccak_neon_round_steps.h twice in one pass of the loop,
// first on the pair in the vectors a0 to a24 with the SHA-3 instructions, then on the third state
// in the general registers w0 to w24 with the scalar operations. The two runs share no value, so a
// core runs the second on its integer pipes while the first holds its vector pipes, and the
// third state takes little more time than the pair alone (docs/decisions.md 343). The lanes and
// the values of a round do not fit the registers, so the compiler keeps some in stack slots of
// its choice: the input is public (keccak_neon.h).
void keccak_neon_permute_x3(keccak_x3 *s) {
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
#include "keccak_neon_round_steps.h"
#undef KN_LANE
#undef KN_A
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax
#undef kn_xor
#undef kn_iota
#define KN_LANE uint64_t
#define KN_A(n) w##n
#define kn_xor3 kn_xor3_scalar
#define kn_rax1 kn_rax1_scalar
#define kn_xar kn_xar_scalar
#define kn_bcax kn_bcax_scalar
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
#undef kn_xor
#undef kn_iota

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

// Eight bytes as one lane, least significant byte first (FIPS 202 §3.1.2), named one by one,
// as sha3.c's lane_from_bytes reads them.
static uint64_t lane_from_bytes(const uint8_t b[8]) {
    return (uint64_t)b[0] | ((uint64_t)b[1] << 8) | ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) | ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
}

// Each state's one block, as sha3.c's absorb and pad_finish leave a SHAKE128 context that
// absorbed 34 bytes: the 32 seed bytes in lanes 0 to 3, the two indices in the low two bytes of
// lane 4, SHAKE's domain bits with the first pad bit, 0x1f (sha3.c's SHAKE_DOMAIN), in the
// byte after them, and the last pad bit, 0x80, in byte SHAKE128_RATE - 1, the top byte of lane
// 20 (FIPS 202 §B.2). Every other lane is zero. keccak_avx2.c writes the same block.
void keccak_neon_shake128_absorb(keccak_x2 *s, const uint8_t seed[32], const uint8_t x0[2],
                                 const uint8_t x1[2]) {
    for (size_t i = 0; i < 25; i++) {
        s->lane[i][0] = 0;
        s->lane[i][1] = 0;
    }
    for (size_t k = 0; k < 2; k++) {
        for (size_t i = 0; i < 4; i++) {
            s->lane[i][k] = lane_from_bytes(seed + 8 * i);
        }
        s->lane[4][k] = (uint64_t)x0[k] | ((uint64_t)x1[k] << 8) | ((uint64_t)0x1f << 16);
        s->lane[20][k] = (uint64_t)0x80 << 56;
    }
}

// A lane as its eight bytes, named one by one so that a compiler writes them with one store
// (docs/performance.md).
static void lane_to_bytes(uint8_t b[8], uint64_t lane) {
    b[0] = (uint8_t)lane;
    b[1] = (uint8_t)(lane >> 8);
    b[2] = (uint8_t)(lane >> 16);
    b[3] = (uint8_t)(lane >> 24);
    b[4] = (uint8_t)(lane >> 32);
    b[5] = (uint8_t)(lane >> 40);
    b[6] = (uint8_t)(lane >> 48);
    b[7] = (uint8_t)(lane >> 56);
}

// Lanes 0 to count - 1 of state k as their eight bytes each.
static void lanes_to_bytes(uint8_t *out, const keccak_x2 *s, unsigned k, size_t count) {
    for (size_t i = 0; i < count; i++) {
        lane_to_bytes(out + 8 * i, s->lane[i][k]);
    }
}

void keccak_neon_block(uint8_t out[SHAKE128_RATE], const keccak_x2 *s, unsigned k) {
    lanes_to_bytes(out, s, k, SHAKE128_RATE / 8);
}

// The third state's block is state 0's but for lane 4, which holds the indices.
void keccak_neon_shake128_absorb_x3(keccak_x3 *s, const uint8_t seed[32], const uint8_t x0[3],
                                    const uint8_t x1[3]) {
    keccak_neon_shake128_absorb(&s->pair, seed, x0, x1);
    for (size_t i = 0; i < 25; i++) {
        s->lane[i] = s->pair.lane[i][0];
    }
    s->lane[4] = (uint64_t)x0[2] | ((uint64_t)x1[2] << 8) | ((uint64_t)0x1f << 16);
}

void keccak_neon_block_x3(uint8_t out[SHAKE128_RATE], const keccak_x3 *s, unsigned k) {
    if (k < 2) {
        keccak_neon_block(out, &s->pair, k);
        return;
    }
    for (size_t i = 0; i < SHAKE128_RATE / 8; i++) {
        lane_to_bytes(out + 8 * i, s->lane[i]);
    }
}

#ifdef CH_KECCAK_INSTRUCTIONS

// Each state's one block, as sha3.c's absorb and pad_finish leave a SHAKE256 context that
// absorbed the n bytes in[k]: byte b of the input in byte b % 8 of lane b / 8, SHAKE's domain
// bits with the first pad bit, 0x1f, in byte n, and the last pad bit, 0x80, in byte
// SHAKE256_RATE - 1, the top byte of lane 16 (FIPS 202 §B.2). Then each permutation gives the
// next block of each stream. keccak_avx2.c writes the same blocks. Each index is a byte count,
// which is public.
__attribute__((noinline)) void keccak_neon_shake256_squeeze(keccak_x2 *s, uint8_t *const out[2],
                                                            size_t blocks,
                                                            const uint8_t *const in[2], size_t n) {
    for (size_t i = 0; i < 25; i++) {
        s->lane[i][0] = 0;
        s->lane[i][1] = 0;
    }
    for (size_t k = 0; k < 2; k++) {
        for (size_t b = 0; b < n; b++) {
            s->lane[b / 8][k] ^= (uint64_t)in[k][b] << (8 * (b % 8));
        }
        s->lane[n / 8][k] ^= (uint64_t)0x1f << (8 * (n % 8));
        s->lane[SHAKE256_RATE / 8 - 1][k] ^= (uint64_t)0x80 << 56;
    }
    for (size_t block = 0; block < blocks; block++) {
        keccak_neon_permute_sha3(s);
        for (unsigned k = 0; k < 2; k++) {
            lanes_to_bytes(out[k] + block * SHAKE256_RATE, s, k, SHAKE256_RATE / 8);
        }
    }
}

// The frame of this function is the array. ct_wipe is compiled apart from it and takes the
// array's address, so the compiler keeps the array in memory and cannot delete the call, as in
// sha3.c.
static void wipe_frame(void) {
    uint8_t below[KECCAK_NEON_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

// The entry calls wipe_frame through this pointer, which is a volatile object
// (docs/decisions.md 91). So the compiler cannot compile the call into the entry, where the
// array would join the entry's frame and lie above the frames it is there to wipe.
static void (*const volatile wipe_frame_call)(void) = wipe_frame;

// Zero in every bit of v0 to v31. The statement names all 32 registers as written, so the
// compiler stores the lower 64 bits of v8 to v15 at the start of the function and loads them
// back at its end, as the procedure call standard has a function do with the registers it
// writes. A load of a 64-bit register writes zero to the upper 64 bits of its vector register.
// So the function returns with zero in v0 to v7, in v16 to v31 and in the upper half of v8 to
// v15, and with the caller's values in the lower half of v8 to v15, which the permutation also
// restored before it returned. The function is never inlined, so no caller keeps a value in a
// vector register across the statement.
static __attribute__((noinline)) void zero_registers(void) {
    __asm__ volatile(
        "movi v0.16b, #0x0\n\tmovi v1.16b, #0x0\n\tmovi v2.16b, #0x0\n\tmovi v3.16b, #0x0\n\t"
        "movi v4.16b, #0x0\n\tmovi v5.16b, #0x0\n\tmovi v6.16b, #0x0\n\tmovi v7.16b, #0x0\n\t"
        "movi v8.16b, #0x0\n\tmovi v9.16b, #0x0\n\tmovi v10.16b, #0x0\n\tmovi v11.16b, #0x0\n\t"
        "movi v12.16b, #0x0\n\tmovi v13.16b, #0x0\n\tmovi v14.16b, #0x0\n\tmovi v15.16b, #0x0\n\t"
        "movi v16.16b, #0x0\n\tmovi v17.16b, #0x0\n\tmovi v18.16b, #0x0\n\tmovi v19.16b, #0x0\n\t"
        "movi v20.16b, #0x0\n\tmovi v21.16b, #0x0\n\tmovi v22.16b, #0x0\n\tmovi v23.16b, #0x0\n\t"
        "movi v24.16b, #0x0\n\tmovi v25.16b, #0x0\n\tmovi v26.16b, #0x0\n\tmovi v27.16b, #0x0\n\t"
        "movi v28.16b, #0x0\n\tmovi v29.16b, #0x0\n\tmovi v30.16b, #0x0\n\tmovi v31.16b, #0x0"
        :
        :
        : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13",
          "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
          "v27", "v28", "v29", "v30", "v31");
}

// The 50 lanes of the two states and the values a round computes do not fit arm64's 32 vector
// registers, so the permutation keeps some in stack slots of its compiler's choice
// (keccak_neon.h), below this frame. The body's frame and the absorb's moves of input bytes lie
// there too. So after the body the entry wipes, in this order, the states, which lie in its own
// frame, the stack below its frame, and the vector registers.
void keccak_neon_shake256(uint8_t *const out[2], size_t blocks, const uint8_t *const in[2],
                          size_t n) {
    keccak_x2 state;
    keccak_neon_shake256_squeeze(&state, out, blocks, in, n);
    ct_wipe(&state, sizeof state);
    wipe_frame_call();
    zero_registers();
}

#endif // CH_KECCAK_INSTRUCTIONS

#endif // CH_CPU_RUNTIME && __aarch64__
