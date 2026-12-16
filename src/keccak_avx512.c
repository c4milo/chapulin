// keccak_avx512_permute: keccak_avx2.c's four-way Keccak-f[1600] on the forms of AVX-512F's
// instructions that AVX-512VL gives the 256-bit registers. keccak_avx2.h's entries run it for a
// session whose ch_cfg.cpu holds CH_CPU_AVX512, and keccak_avx2_permute for any other session
// (docs/decisions.md 311). keccak_avx512_permute_x8: the same round on eight states in the
// 512-bit registers, which mldsa_avx2.c runs for the entries of ML-DSA-87's matrix A under the
// same bit (docs/decisions.md 318), and keccak_avx512_shake256_x8 for the signer's secret
// streams of y, s1 and s2 (docs/decisions.md 337). On any other target this file holds nothing:
// <stdint.h> is there through the header, so it is a translation unit still.
//
// The round is sha3.c's keccak_round, line for line, with three changes of instruction from
// the AVX2 lanes. keccak_avx2.c computes the same values one row at a time, because AVX2 has 16
// registers (docs/decisions.md 320). keccak_avx512_round.h holds the round once, and this file
// includes it once for each form:
//
//   - VPTERNLOGQ computes any function of three operands, bit by bit, as its immediate states.
//     Under 0x96 it computes a ^ b ^ c, so two of them compute theta's exclusive OR of five
//     lanes, and under 0xd2 it computes b0 ^ (~b1 & b2), chi's step, in one.
//   - VPROLQ rotates each 64-bit lane by an immediate, in place of a shift left, a shift right
//     and an OR, and in place of VPSHUFB for the rotations by 8 and 56.
//   - AVX-512F gives 32 vector registers, where AVX2 gives 16, so the 25 lanes and the values
//     of a round fit in them.
//
// The instructions read no lane's value as an index and branch on none. So the time of a call
// does not depend on the lanes, as for keccak_avx2.c. The rounds write ymm16 to ymm31, which
// VZEROALL does not clear, so keccak_avx2_shake256 ends with avx512_wipe_registers where it
// ran the four-way form, and keccak_avx512_shake256_x8 ends with it too. sha3.c stays the
// reference: bin/mlkem_avx2_equiv_test and bin/mldsa_avx2_equiv_test hold the streams to it on
// a CPU with what CH_CPU_AVX512 names, and the nightly runs them under Intel SDE.
#include "keccak_avx2.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>
#include <string.h>

#include "avx512_wipe.h"
#include "ct.h"
#include "keccak_round_constants.h"

// Every function from here to the pop below carries the target attribute that turns AVX-512F
// and AVX-512VL on, and no function outside it does, as in keccak_avx2.c: clang applies it
// through one attribute push, and gcc's target pragma sets it for each function defined after
// it, until the pop.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx512f,avx512vl"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx512f,avx512vl")
#endif

// Lane i of the four states in one 256-bit register, state k's lane in 64-bit lane k, as in
// keccak_avx2.c.
// The four-way form's operations, on the 256-bit registers.
static inline __m256i x4_xor5(__m256i a, __m256i b, __m256i c, __m256i d, __m256i e) {
    return _mm256_ternarylogic_epi64(_mm256_ternarylogic_epi64(a, b, c, 0x96), d, e, 0x96);
}

static inline __m256i x4_chi(__m256i b0, __m256i b1, __m256i b2) {
    return _mm256_ternarylogic_epi64(b0, b1, b2, 0xd2);
}

#define KECCAK_ROUND round_x4
#define LANES __m256i
#define LANES_XOR(a, b) _mm256_xor_si256((a), (b))
#define LANES_XOR5(a, b, c, d, e) x4_xor5((a), (b), (c), (d), (e))
#define LANES_ROTATE_LEFT(x, r) _mm256_rol_epi64((x), (r))
#define LANES_CHI(b0, b1, b2) x4_chi((b0), (b1), (b2))
#include "keccak_avx512_round.h"
#undef KECCAK_ROUND
#undef LANES
#undef LANES_XOR
#undef LANES_XOR5
#undef LANES_ROTATE_LEFT
#undef LANES_CHI

// The eight-way form's operations, the same instructions on the 512-bit registers.
static inline __m512i x8_xor5(__m512i a, __m512i b, __m512i c, __m512i d, __m512i e) {
    return _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(a, b, c, 0x96), d, e, 0x96);
}

static inline __m512i x8_chi(__m512i b0, __m512i b1, __m512i b2) {
    return _mm512_ternarylogic_epi64(b0, b1, b2, 0xd2);
}

#define KECCAK_ROUND round_x8
#define LANES __m512i
#define LANES_XOR(a, b) _mm512_xor_si512((a), (b))
#define LANES_XOR5(a, b, c, d, e) x8_xor5((a), (b), (c), (d), (e))
#define LANES_ROTATE_LEFT(x, r) _mm512_rol_epi64((x), (r))
#define LANES_CHI(b0, b1, b2) x8_chi((b0), (b1), (b2))
#include "keccak_avx512_round.h"
#undef KECCAK_ROUND
#undef LANES
#undef LANES_XOR
#undef LANES_XOR5
#undef LANES_ROTATE_LEFT
#undef LANES_CHI

// Each loop over the 25 lanes names its count in a pragma, so that gcc writes 25 loads or 25
// stores. Without it gcc 16.2 copied the lanes with two calls of memcpy, through an array on its
// stack, and the permutation took more time (docs/decisions.md 332). clang 23 wrote the same
// loads and stores without the pragma.
void keccak_avx512_permute(keccak_x4 *s) {
    __m256i a[25];
#pragma GCC unroll 25
    for (size_t i = 0; i < 25; i++) {
        a[i] = _mm256_load_si256((const __m256i *)(const void *)s->lane[i]);
    }
    for (size_t round = 0; round < 24; round++) {
        // The cast keeps the constant's 64 bits, which is how gcc and clang define the
        // conversion of a value above LLONG_MAX.
        round_x4(a, _mm256_set1_epi64x((long long)RC[round]));
    }
#pragma GCC unroll 25
    for (size_t i = 0; i < 25; i++) {
        _mm256_store_si256((__m256i *)(void *)s->lane[i], a[i]);
    }
}

void keccak_avx512_permute_x8(keccak_x8 *s) {
    __m512i a[25];
#pragma GCC unroll 25
    for (size_t i = 0; i < 25; i++) {
        a[i] = _mm512_load_si512((const void *)s->lane[i]);
    }
    for (size_t round = 0; round < 24; round++) {
        round_x8(a, _mm512_set1_epi64((long long)RC[round]));
    }
#pragma GCC unroll 25
    for (size_t i = 0; i < 25; i++) {
        _mm512_store_si512((void *)s->lane[i], a[i]);
    }
}

// The 64-bit word of bytes 0 to 7 of b, the least significant byte first (FIPS 202 §3.1.2),
// named one by one so that a compiler reads them with one load (docs/performance.md). With two
// callers, gcc 16.2 kept this function out of line and called it for each lane that
// keccak_avx512_shake128_start_x8 writes: 1,976 more instructions in a verification at 0xf3f.
// So it carries always_inline (docs/decisions.md 337).
static inline __attribute__((always_inline)) uint64_t x8_lane_from_bytes(const uint8_t b[8]) {
    return (uint64_t)b[0] | ((uint64_t)b[1] << 8) | ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) | ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
}

void keccak_avx512_shake128_start_x8(keccak_x8 *s, const uint8_t seed[32], const uint8_t x0[8],
                                     const uint8_t x1[8]) {
    for (size_t i = 0; i < 25; i++) {
        for (size_t k = 0; k < 8; k++) {
            s->lane[i][k] = 0;
        }
    }
    for (size_t k = 0; k < 8; k++) {
        for (size_t i = 0; i < 4; i++) {
            s->lane[i][k] = x8_lane_from_bytes(seed + 8 * i);
        }
        s->lane[4][k] = (uint64_t)x0[k] | ((uint64_t)x1[k] << 8) | ((uint64_t)0x1f << 16);
        s->lane[20][k] = (uint64_t)0x80 << 56;
    }
    keccak_avx512_permute_x8(s);
}

// The pragma unrolls the loop, as clang 23 does without it. gcc 16.2 kept a loop of 21 turns,
// and the sampler calls this function for each block of each entry (docs/decisions.md 332).
void keccak_avx512_block_x8(uint8_t out[SHAKE128_RATE], const keccak_x8 *s, unsigned k) {
#pragma GCC unroll 21
    for (size_t i = 0; i < SHAKE128_RATE / 8; i++) {
        uint64_t lane = s->lane[i][k];
        // The eight bytes named one by one in a local array that a copy writes out, so that gcc
        // writes them with one store, as keccak_avx2.c's lanes_to_bytes does. A loop over them
        // took gcc eight stores, and so did the bytes named at out under gcc 16.
        uint8_t bytes[8] = {(uint8_t)lane,         (uint8_t)(lane >> 8),  (uint8_t)(lane >> 16),
                            (uint8_t)(lane >> 24), (uint8_t)(lane >> 32), (uint8_t)(lane >> 40),
                            (uint8_t)(lane >> 48), (uint8_t)(lane >> 56)};
        memcpy(out + 8 * i, bytes, sizeof bytes);
    }
}

// Lanes 0 to SHAKE256_RATE / 8 - 1 of state k as their eight bytes each, as
// keccak_avx512_block_x8 writes the lanes of a SHAKE128 block.
static void x8_shake256_block(uint8_t out[SHAKE256_RATE], const keccak_x8 *s, unsigned k) {
#pragma GCC unroll 17
    for (size_t i = 0; i < SHAKE256_RATE / 8; i++) {
        uint64_t lane = s->lane[i][k];
        uint8_t bytes[8] = {(uint8_t)lane,         (uint8_t)(lane >> 8),  (uint8_t)(lane >> 16),
                            (uint8_t)(lane >> 24), (uint8_t)(lane >> 32), (uint8_t)(lane >> 40),
                            (uint8_t)(lane >> 48), (uint8_t)(lane >> 56)};
        memcpy(out + 8 * i, bytes, sizeof bytes);
    }
}

// keccak_avx2_shake256_squeeze's absorb and squeeze on the eight states: each whole lane of
// input is one load and one store, the lane after them takes the domain bits, then the bytes
// after the last whole lane, and the last pad bit goes in the top byte of lane 16 (FIPS 202
// §B.2). Each index is a byte count, which is public.
__attribute__((noinline)) void
keccak_avx512_shake256_squeeze_x8(keccak_x8 *s, uint8_t *const out[8], size_t blocks,
                                  const uint8_t *const in[8], size_t n) {
    for (size_t i = 0; i < 25; i++) {
        for (size_t k = 0; k < 8; k++) {
            s->lane[i][k] = 0;
        }
    }
    for (size_t i = 0; i < n / 8; i++) {
        for (size_t k = 0; k < 8; k++) {
            s->lane[i][k] = x8_lane_from_bytes(in[k] + 8 * i);
        }
    }
    for (size_t k = 0; k < 8; k++) {
        s->lane[n / 8][k] = (uint64_t)0x1f << (8 * (n % 8));
        s->lane[SHAKE256_RATE / 8 - 1][k] ^= (uint64_t)0x80 << 56;
    }
    for (size_t b = n - n % 8; b < n; b++) {
        for (size_t k = 0; k < 8; k++) {
            s->lane[b / 8][k] |= (uint64_t)in[k][b] << (8 * (b % 8));
        }
    }
    for (size_t block = 0; block < blocks; block++) {
        keccak_avx512_permute_x8(s);
        for (unsigned k = 0; k < 8; k++) {
            x8_shake256_block(out[k] + block * SHAKE256_RATE, s, k);
        }
    }
}

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

// The frame of this function is the array, as keccak_avx2.c's wipe_frame: ct_wipe is compiled
// apart and takes the array's address, so the compiler keeps the array and the call.
static void x8_wipe_frame(void) {
    uint8_t below[KECCAK_AVX512_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

// The entry calls x8_wipe_frame through this volatile pointer (docs/decisions.md 91), so the
// array cannot join the entry's frame.
static void (*const volatile x8_wipe_frame_call)(void) = x8_wipe_frame;

// The 25 lanes of each state stay in the 32 vector registers under clang, and gcc keeps some in
// stack slots of its choice below this frame (docs/decisions.md 332). So after the body the
// entry wipes, in this order, the states in its own frame, the stack below its frame, and every
// vector register and k1 to k7 (docs/decisions.md 121 and 337).
void keccak_avx512_shake256_x8(uint8_t *const out[8], size_t blocks, const uint8_t *const in[8],
                               size_t n) {
    keccak_x8 state;
    keccak_avx512_shake256_squeeze_x8(&state, out, blocks, in, n);
    ct_wipe(&state, sizeof state);
    x8_wipe_frame_call();
    avx512_wipe_registers();
}

#endif // CH_CPU_RUNTIME && __x86_64__
