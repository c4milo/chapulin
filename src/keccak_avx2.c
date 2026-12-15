#include "keccak_avx2.h"

// The whole file compiles only in a host object on x86-64 (keccak_avx2.h).
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>
#include <string.h>

#include "avx512_wipe.h"
#include "ct.h"
#include "keccak_round_constants.h"

// Every function from here to the pop below carries the target attribute
// that turns AVX2 on, and no function outside it does, as in
// chacha20_avx2.c: clang applies it through one attribute push, and gcc's
// target pragma sets it for each function defined after it, until the pop.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx2"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx2")
#endif

// Lane i of the four states in one AVX2 register, state k's lane in 64-bit
// lane k. Each operation below works on the four lanes at once and has no
// branch and no memory access that depends on a lane's value.
typedef __m256i lanes;

static inline lanes lanes_xor(lanes a, lanes b) {
    return _mm256_xor_si256(a, b);
}

static inline lanes lanes_xor5(lanes a, lanes b, lanes c, lanes d, lanes e) {
    return lanes_xor(lanes_xor(lanes_xor(lanes_xor(a, b), c), d), e);
}

// sha3.c's rotate_left on each lane: a shift left by r, a shift right by
// 64 - r and an OR, since AVX2 has no 64-bit rotation. r is 1 to 63 at
// every call, and a constant once the call is inlined.
static inline lanes lanes_rotate_left(lanes x, int r) {
    return _mm256_or_si256(_mm256_slli_epi64(x, r), _mm256_srli_epi64(x, 64 - r));
}

// A rotation by 8 or by 56 moves whole bytes inside each lane, so one byte
// shuffle (VPSHUFB) does it: byte i of each 16 bytes of the result is byte
// order[i] of the same 16 bytes of x. A lane's least significant byte comes
// first in memory, so a rotation left by 8 moves byte 7 to byte 0 and bytes
// 0 to 6 up one place, and a rotation left by 56 moves them down one.
static inline lanes lanes_rotate_left_8(lanes x) {
    const lanes order = _mm256_setr_epi8(7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0,
                                         1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14);
    return _mm256_shuffle_epi8(x, order);
}

static inline lanes lanes_rotate_left_56(lanes x) {
    const lanes order = _mm256_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2,
                                         3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8);
    return _mm256_shuffle_epi8(x, order);
}

// chi's step for one lane (FIPS 202 §3.2.4): b0 ^ (~b1 & b2). VPANDN
// computes ~b1 & b2 in one instruction.
static inline lanes lanes_chi(lanes b0, lanes b1, lanes b2) {
    return lanes_xor(b0, _mm256_andnot_si256(b1, b2));
}

// One row of the round's output: chi over the five lanes that rho and pi move
// into row y (FIPS 202 §3.2.4). b0 to b4 are those lanes, each already
// through theta and rho, and out points to lane 5y of the output.
static inline void row_x4(lanes out[5], lanes b0, lanes b1, lanes b2, lanes b3, lanes b4) {
    out[0] = lanes_chi(b0, b1, b2);
    out[1] = lanes_chi(b1, b2, b3);
    out[2] = lanes_chi(b2, b3, b4);
    out[3] = lanes_chi(b3, b4, b0);
    out[4] = lanes_chi(b4, b0, b1);
}

// sha3.c's keccak_round on four states, from the state in `in` to the state
// in `out`: the same theta, the same rotations and the same moves of rho and
// pi, the same chi and iota, and the same names b0 to b24. The round writes
// one row of out at a time, from the five lanes of in that pi moves into it,
// so it keeps five values of d and five lanes in registers, and not the 25
// lanes of sha3.c's form before chi. AVX2 has 16 registers
// (docs/decisions.md 320). in and out are two arrays, because each row reads
// lanes of every row of in.
static inline void round_x4(lanes out[25], const lanes in[25], lanes round_constant) {
    lanes c0 = lanes_xor5(in[0], in[5], in[10], in[15], in[20]);
    lanes c1 = lanes_xor5(in[1], in[6], in[11], in[16], in[21]);
    lanes c2 = lanes_xor5(in[2], in[7], in[12], in[17], in[22]);
    lanes c3 = lanes_xor5(in[3], in[8], in[13], in[18], in[23]);
    lanes c4 = lanes_xor5(in[4], in[9], in[14], in[19], in[24]);
    lanes d0 = lanes_xor(c4, lanes_rotate_left(c1, 1));
    lanes d1 = lanes_xor(c0, lanes_rotate_left(c2, 1));
    lanes d2 = lanes_xor(c1, lanes_rotate_left(c3, 1));
    lanes d3 = lanes_xor(c2, lanes_rotate_left(c4, 1));
    lanes d4 = lanes_xor(c3, lanes_rotate_left(c0, 1));

    lanes b0 = lanes_xor(in[0], d0);
    lanes b1 = lanes_rotate_left(lanes_xor(in[6], d1), 44);
    lanes b2 = lanes_rotate_left(lanes_xor(in[12], d2), 43);
    lanes b3 = lanes_rotate_left(lanes_xor(in[18], d3), 21);
    lanes b4 = lanes_rotate_left(lanes_xor(in[24], d4), 14);
    row_x4(out, b0, b1, b2, b3, b4);
    out[0] = lanes_xor(out[0], round_constant);

    lanes b5 = lanes_rotate_left(lanes_xor(in[3], d3), 28);
    lanes b6 = lanes_rotate_left(lanes_xor(in[9], d4), 20);
    lanes b7 = lanes_rotate_left(lanes_xor(in[10], d0), 3);
    lanes b8 = lanes_rotate_left(lanes_xor(in[16], d1), 45);
    lanes b9 = lanes_rotate_left(lanes_xor(in[22], d2), 61);
    row_x4(out + 5, b5, b6, b7, b8, b9);

    lanes b10 = lanes_rotate_left(lanes_xor(in[1], d1), 1);
    lanes b11 = lanes_rotate_left(lanes_xor(in[7], d2), 6);
    lanes b12 = lanes_rotate_left(lanes_xor(in[13], d3), 25);
    lanes b13 = lanes_rotate_left_8(lanes_xor(in[19], d4));
    lanes b14 = lanes_rotate_left(lanes_xor(in[20], d0), 18);
    row_x4(out + 10, b10, b11, b12, b13, b14);

    lanes b15 = lanes_rotate_left(lanes_xor(in[4], d4), 27);
    lanes b16 = lanes_rotate_left(lanes_xor(in[5], d0), 36);
    lanes b17 = lanes_rotate_left(lanes_xor(in[11], d1), 10);
    lanes b18 = lanes_rotate_left(lanes_xor(in[17], d2), 15);
    lanes b19 = lanes_rotate_left_56(lanes_xor(in[23], d3));
    row_x4(out + 15, b15, b16, b17, b18, b19);

    lanes b20 = lanes_rotate_left(lanes_xor(in[2], d2), 62);
    lanes b21 = lanes_rotate_left(lanes_xor(in[8], d3), 55);
    lanes b22 = lanes_rotate_left(lanes_xor(in[14], d4), 39);
    lanes b23 = lanes_rotate_left(lanes_xor(in[15], d0), 41);
    lanes b24 = lanes_rotate_left(lanes_xor(in[21], d1), 2);
    row_x4(out + 20, b20, b21, b22, b23, b24);
}

// The attribute makes the compiler align this function's frame to 32
// bytes, for the reason chacha20_avx2.c's pass gives. The rounds keep a
// state of 25 vectors in a 32-byte aligned array on the stack. Under clang
// 23 without the attribute, a call took 441 ns on an EPYC 7763 with the
// frame at a multiple of 32, 675 ns with it 16 bytes past one, and up to
// 1,228 ns with a slot across a page boundary. gcc 13 aligns the frame
// without it (docs/decisions.md 124, INV-49).
//
// The rounds go from s to the array and back, two rounds a step, so after
// the 24 rounds the state is in s again and no copy is needed. The lanes of
// s are 32-byte aligned, and __m256i may alias them.
__attribute__((force_align_arg_pointer)) void keccak_avx2_permute(keccak_x4 *s) {
    lanes a[25];
    lanes *state = (lanes *)(void *)s->lane;
    for (size_t round = 0; round < 24; round += 2) {
        // The cast keeps the constant's 64 bits, which is how gcc and clang
        // define the conversion of a value above LLONG_MAX.
        round_x4(a, state, _mm256_set1_epi64x((long long)RC[round]));
        round_x4(state, a, _mm256_set1_epi64x((long long)RC[round + 1]));
    }
}

// VZEROALL: zero in every bit of ymm0 to ymm15, the sixteen registers an
// AVX2 instruction can name. keccak_avx2_shake256 calls it last after the
// AVX2 form, after the rounds and the moves of lanes to bytes, as
// chacha20_avx2.c's kernel ends (docs/decisions.md 129 and 309).
static void zero_registers(void) {
    _mm256_zeroall();
}

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

// Eight bytes as one lane, least significant byte first (FIPS 202 §3.1.2),
// named one by one, as sha3.c's lane_from_bytes reads them.
static inline uint64_t lane_from_bytes(const uint8_t b[8]) {
    return (uint64_t)b[0] | ((uint64_t)b[1] << 8) | ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) | ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
}

// Each state's one block, as sha3.c's absorb and pad_finish leave a SHAKE128
// context that absorbed 34 bytes: the 32 seed bytes in lanes 0 to 3, the two
// indices in the low two bytes of lane 4, SHAKE's domain bits with the first
// pad bit, 0x1f (sha3.c's SHAKE_DOMAIN), in the byte after them, and the
// last pad bit, 0x80, in byte SHAKE128_RATE - 1, the top byte of lane 20
// (FIPS 202 §B.2). Every other lane is zero.
void keccak_avx2_shake128_start(keccak_x4 *s, const uint8_t seed[32], const uint8_t x0[4],
                                const uint8_t x1[4], uint32_t cpu) {
    for (size_t i = 0; i < 25; i++) {
        for (size_t k = 0; k < 4; k++) {
            s->lane[i][k] = 0;
        }
    }
    for (size_t k = 0; k < 4; k++) {
        for (size_t i = 0; i < 4; i++) {
            s->lane[i][k] = lane_from_bytes(seed + 8 * i);
        }
        s->lane[4][k] = (uint64_t)x0[k] | ((uint64_t)x1[k] << 8) | ((uint64_t)0x1f << 16);
        s->lane[20][k] = (uint64_t)0x80 << 56;
    }
    keccak_avx2_permute_cpu(s, cpu);
}

// Lanes 0 to count - 1 of state k as their eight bytes each, named one by
// one in a local array that a copy writes out, so that a compiler writes
// them with one store (docs/performance.md). Named one by one at out, they
// took gcc 16 eight byte stores for each lane (docs/decisions.md 326). The
// pragma unrolls the loop at both counts, 17 and 21, as clang 23 does
// without it. gcc 16.2 kept a loop (docs/decisions.md 332).
static void lanes_to_bytes(uint8_t *out, const keccak_x4 *s, unsigned k, size_t count) {
#pragma GCC unroll 21
    for (size_t i = 0; i < count; i++) {
        uint64_t lane = s->lane[i][k];
        uint8_t bytes[8] = {(uint8_t)lane,         (uint8_t)(lane >> 8),  (uint8_t)(lane >> 16),
                            (uint8_t)(lane >> 24), (uint8_t)(lane >> 32), (uint8_t)(lane >> 40),
                            (uint8_t)(lane >> 48), (uint8_t)(lane >> 56)};
        memcpy(out + 8 * i, bytes, sizeof bytes);
    }
}

void keccak_avx2_block(uint8_t out[SHAKE128_RATE], const keccak_x4 *s, unsigned k) {
    lanes_to_bytes(out, s, k, SHAKE128_RATE / 8);
}

// Each state's one block, as sha3.c's absorb and pad_finish leave a SHAKE256
// context that absorbed the n bytes in[k]: byte b of the input in byte b % 8
// of lane b / 8, SHAKE's domain bits with the first pad bit, 0x1f, in byte
// n, and the last pad bit, 0x80, in byte SHAKE256_RATE - 1, the top byte of
// lane 16 (FIPS 202 §B.2). Then each permutation gives the next block of
// each stream. Each index is a byte count, which is public. n is less than
// SHAKE256_RATE, and the state is zero. So each whole lane of input is one
// load and one store. The lane after them takes the domain bits, and then
// the bytes after the last whole lane. A loop that wrote each byte into its
// lane by an exclusive OR took both compilers a store for each byte
// (docs/decisions.md 332).
__attribute__((noinline)) void keccak_avx2_shake256_squeeze(keccak_x4 *s, uint8_t *const out[4],
                                                            size_t blocks,
                                                            const uint8_t *const in[4], size_t n,
                                                            uint32_t cpu) {
    for (size_t i = 0; i < 25; i++) {
        for (size_t k = 0; k < 4; k++) {
            s->lane[i][k] = 0;
        }
    }
    for (size_t i = 0; i < n / 8; i++) {
        for (size_t k = 0; k < 4; k++) {
            s->lane[i][k] = lane_from_bytes(in[k] + 8 * i);
        }
    }
    for (size_t k = 0; k < 4; k++) {
        s->lane[n / 8][k] = (uint64_t)0x1f << (8 * (n % 8));
        s->lane[SHAKE256_RATE / 8 - 1][k] ^= (uint64_t)0x80 << 56;
    }
    for (size_t b = n - n % 8; b < n; b++) {
        for (size_t k = 0; k < 4; k++) {
            s->lane[b / 8][k] |= (uint64_t)in[k][b] << (8 * (b % 8));
        }
    }
    for (size_t block = 0; block < blocks; block++) {
        keccak_avx2_permute_cpu(s, cpu);
        for (unsigned k = 0; k < 4; k++) {
            lanes_to_bytes(out[k] + block * SHAKE256_RATE, s, k, SHAKE256_RATE / 8);
        }
    }
}

// The frame of this function is the array. ct_wipe is compiled apart from
// it and takes the array's address, so the compiler keeps the array in
// memory and cannot delete the call, as in sha3.c.
static void wipe_frame(void) {
    uint8_t below[KECCAK_AVX2_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

// The entry calls wipe_frame through this pointer, which is a volatile
// object (docs/decisions.md 91). So the compiler cannot compile the call
// into the entry, where the array would join the entry's frame and lie
// above the frames it is there to wipe.
static void (*const volatile wipe_frame_call)(void) = wipe_frame;

// The 25 lanes of a state and the values a round computes do not fit
// AVX2's 16 registers, so keccak_avx2_permute keeps some in stack slots of
// its compiler's choice (keccak_avx2.h), below this frame. The body's frame
// and the absorb's moves of input bytes lie there too. So after the body
// the entry wipes, in this order, the states, which lie in its own frame,
// the stack below its frame, and the vector registers. The AVX-512VL form
// writes ymm16 to ymm31 as well, which VZEROALL leaves, so after it the
// entry runs avx512_wipe_registers, which zeros every vector register and
// k1 to k7 (docs/decisions.md 121 and 311). The value is public.
void keccak_avx2_shake256(uint8_t *const out[4], size_t blocks, const uint8_t *const in[4],
                          size_t n, uint32_t cpu) {
    keccak_x4 state;
    keccak_avx2_shake256_squeeze(&state, out, blocks, in, n, cpu);
    ct_wipe(&state, sizeof state);
    wipe_frame_call();
    if (keccak_avx2_runs_avx512(cpu)) {
        avx512_wipe_registers();
        return;
    }
    zero_registers();
}

#endif // CH_CPU_RUNTIME && __x86_64__
