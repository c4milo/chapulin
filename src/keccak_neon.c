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

#ifdef CH_KECCAK_INSTRUCTIONS
// The form on FEAT_SHA3's instructions, as sha3_hw.c's round runs them on one state. The
// pragma puts the target attribute that turns them on onto each function defined until the pop
// below, and on no function outside it, so the rest of the object runs on any arm64 CPU.
#pragma clang attribute push(__attribute__((target("sha3"))), apply_to = function)

#define KN_PERMUTE keccak_neon_permute_sha3
#define kn_xor3 veor3q_u64
#define kn_rax1 vrax1q_u64
#define kn_xar(x, y, r) vxarq_u64((x), (y), 64 - (r))
#define kn_bcax vbcaxq_u64
#include "keccak_neon_round.h"
#undef KN_PERMUTE
#undef kn_xor3
#undef kn_rax1
#undef kn_xar
#undef kn_bcax

#pragma clang attribute pop
#endif // CH_KECCAK_INSTRUCTIONS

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

// Lanes 0 to count - 1 of state k as their eight bytes each, named one by one so that a compiler
// writes them with one store (docs/performance.md).
static void lanes_to_bytes(uint8_t *out, const keccak_x2 *s, unsigned k, size_t count) {
    for (size_t i = 0; i < count; i++) {
        uint64_t lane = s->lane[i][k];
        uint8_t *b = out + 8 * i;
        b[0] = (uint8_t)lane;
        b[1] = (uint8_t)(lane >> 8);
        b[2] = (uint8_t)(lane >> 16);
        b[3] = (uint8_t)(lane >> 24);
        b[4] = (uint8_t)(lane >> 32);
        b[5] = (uint8_t)(lane >> 40);
        b[6] = (uint8_t)(lane >> 48);
        b[7] = (uint8_t)(lane >> 56);
    }
}

void keccak_neon_block(uint8_t out[SHAKE128_RATE], const keccak_x2 *s, unsigned k) {
    lanes_to_bytes(out, s, k, SHAKE128_RATE / 8);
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
