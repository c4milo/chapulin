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

// x ^ (y & ~z) as BIC and then EOR, for the even lanes of chi in the SHA-3 form of three states.
// The empty asm holds the BIC's result in a NEON register and emits no instruction, so a
// compiler whose target has FEAT_SHA3 cannot join the two into BCAX. On a Neoverse N2 the four
// SHA-3 instructions run on the vector pipe V0 alone, and BIC and EOR run on V0 or V1, so the
// even lanes give V1 part of a round's work (docs/decisions.md 358).
static inline uint64x2_t kn_bic_xor_held(uint64x2_t x, uint64x2_t y, uint64x2_t z) {
    uint64x2_t kept = vbicq_u64(y, z);
    __asm__("" : "+w"(kept));
    return veorq_u64(x, kept);
}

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

// The forms on FEAT_SHA3's instructions, as sha3_hw.c's round runs them on one state. The
// pragma puts the target attribute that turns them on onto each function defined until the pop
// below, and on no function outside it, so the rest of the object runs on any arm64 CPU. clang
// and gcc both compile the two permutations of three states, which keccak_neon_shake256 also
// runs on secret input, and clang alone keccak_neon_permute_sha3, which no library call runs
// (keccak_neon.h, docs/decisions.md 99, 343 and 347).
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

#define kn_bic_xor kn_bic_xor_held
#define KN_PERMUTE_X3 keccak_neon_permute_x3
#include "keccak_neon_x3.h"
#undef KN_PERMUTE_X3

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

// EOR3 alone, x ^ y ^ z in one instruction, written as assembly in a function that the pragma
// above does not reach. Where the target turns FEAT_SHA3 on, clang and gcc both join a BIC and
// an EOR into BCAX, and may join an EOR and a rotation into XAR or RAX1, whose timing
// CH_CPU_CONSTANT_TIME_EOR3 does not state. Here the target has no FEAT_SHA3, so the compiler
// writes none of them, and the directive lets the assembler take EOR3 (docs/decisions.md 347).
static inline uint64x2_t kn_xor3_eor3(uint64x2_t x, uint64x2_t y, uint64x2_t z) {
    uint64x2_t sum;
    __asm__(".arch_extension sha3\n\teor3 %0.16b, %1.16b, %2.16b, %3.16b"
            : "=w"(sum)
            : "w"(x), "w"(y), "w"(z));
    return sum;
}

// The same three states with the pair on EOR3 and plain NEON: EOR3 makes theta's parities, as
// on the SHA-3 instructions, and the rotations and chi run as the plain form runs them. It is
// the form for a secret under CH_CPU_CONSTANT_TIME_EOR3 alone, which states the timing of EOR3
// and of no other SHA-3 instruction (docs/decisions.md 244 and 347).
#define kn_xor3 kn_xor3_eor3
#define kn_rax1 kn_rax1_plain
#define kn_xar(x, y, r) KN_ROTATE_PLAIN(veorq_u64((x), (y)), r)
#define kn_bcax kn_bcax_plain
#define kn_bic_xor kn_bcax_plain
#define KN_PERMUTE_X3 keccak_neon_permute_x3_eor3
#include "keccak_neon_x3.h"
#undef KN_PERMUTE_X3

#ifdef CH_KECCAK_SVE2
// SVE2's XAR and BCAX as assembly on NEON values, for the pair of keccak_neon_permute_x3_sve2. A
// NEON register is the low 128 bits of the SVE register with the same number, and the operand
// modifier names that SVE register: %z under clang and %Z under gcc 14 and later. Each operand is
// a NEON value, so the compiler keeps no SVE register in memory. Where the vector length is
// longer than 128 bits, each instruction also writes the lanes above bit 127. A write of a NEON
// register sets those lanes to zero, and XAR and BCAX of zero lanes write zero, so they hold zero
// at every vector length. Both instructions write over their first operand, so the compiler
// copies a lane that a later step reads (docs/decisions.md 359).
#ifdef __clang__
#define KN_SVE_REGISTER "z"
#else
#define KN_SVE_REGISTER "Z"
#endif

// rotate_left(x ^ y, r) as one XAR, which rotates right by 64 - r. XAR takes its rotation as an
// immediate, so the file defines one function for each of rho's 24 counts, and kn_xar names the
// one for its count.
#define KN_XAR_SVE2(r)                                                                             \
    static inline uint64x2_t kn_xar_sve2_##r(uint64x2_t x, uint64x2_t y) {                         \
        __asm__(".arch_extension sve2\n\txar %" KN_SVE_REGISTER "0.d, %" KN_SVE_REGISTER           \
                "0.d, %" KN_SVE_REGISTER "1.d, #%2"                                                \
                : "+w"(x)                                                                          \
                : "w"(y), "i"(64 - (r)));                                                          \
        return x;                                                                                  \
    }
KN_XAR_SVE2(1)
KN_XAR_SVE2(2)
KN_XAR_SVE2(3)
KN_XAR_SVE2(6)
KN_XAR_SVE2(8)
KN_XAR_SVE2(10)
KN_XAR_SVE2(14)
KN_XAR_SVE2(15)
KN_XAR_SVE2(18)
KN_XAR_SVE2(20)
KN_XAR_SVE2(21)
KN_XAR_SVE2(25)
KN_XAR_SVE2(27)
KN_XAR_SVE2(28)
KN_XAR_SVE2(36)
KN_XAR_SVE2(39)
KN_XAR_SVE2(41)
KN_XAR_SVE2(43)
KN_XAR_SVE2(44)
KN_XAR_SVE2(45)
KN_XAR_SVE2(55)
KN_XAR_SVE2(56)
KN_XAR_SVE2(61)
KN_XAR_SVE2(62)
#undef KN_XAR_SVE2

// x ^ (y & ~z) as one BCAX. Each compiler's text is a whole string, so Semgrep parses the
// function (tools/semgrep-parse.py).
static inline uint64x2_t kn_bcax_sve2(uint64x2_t x, uint64x2_t y, uint64x2_t z) {
#ifdef __clang__
    __asm__(".arch_extension sve2\n\tbcax %z0.d, %z0.d, %z1.d, %z2.d" : "+w"(x) : "w"(y), "w"(z));
#else
    __asm__(".arch_extension sve2\n\tbcax %Z0.d, %Z0.d, %Z1.d, %Z2.d" : "+w"(x) : "w"(y), "w"(z));
#endif
    return x;
}

// The same three states with the pair on SVE2's XAR and BCAX, and on EOR3, RAX1 and chi's even
// lanes as in keccak_neon_permute_x3_eor3: EOR3 as assembly, the rest on plain NEON. It runs
// under the EOR3 bit with CH_CPU_SVE2, which states SVE2's presence alone (docs/decisions.md 242
// and 359), outside the pragma that turns FEAT_SHA3 on, so the compiler writes no NEON BCAX, XAR
// or RAX1 of its own.
#define kn_xor3 kn_xor3_eor3
#define kn_rax1 kn_rax1_plain
#define kn_xar(x, y, r) kn_xar_sve2_##r((x), (y))
#define kn_bcax kn_bcax_sve2
#define kn_bic_xor kn_bcax_plain
#define KN_PERMUTE_X3 keccak_neon_permute_x3_sve2
#include "keccak_neon_x3.h"
#undef KN_PERMUTE_X3
#endif // CH_KECCAK_SVE2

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

// Lane i of state k of the three, for k from 0 to 2: the pair holds states 0 and 1, and the
// general registers' copy state 2. k is an index of the call, which is public.
static uint64_t *x3_lane(keccak_x3 *s, unsigned k, size_t i) {
    return k < 2 ? &s->pair.lane[i][k] : &s->lane[i];
}

// Each state's one block, as sha3.c's absorb and pad_finish leave a SHAKE256 context that
// absorbed the n bytes in[k]: byte b of the input in byte b % 8 of lane b / 8, SHAKE's domain
// bits with the first pad bit, 0x1f, in byte n, and the last pad bit, 0x80, in byte
// SHAKE256_RATE - 1, the top byte of lane 16 (FIPS 202 §B.2). Then each permutation, in the form
// keccak_neon_permute_x3_cpu picks for cpu, gives the next block of each stream. keccak_avx2.c
// writes the same blocks. Each index is a byte count, which is public.
__attribute__((noinline)) void
keccak_neon_shake256_squeeze(keccak_x3 *s, uint32_t cpu, uint8_t *const out[KECCAK_NEON_STREAMS],
                             size_t blocks, const uint8_t *const in[KECCAK_NEON_STREAMS],
                             size_t n) {
    for (unsigned k = 0; k < KECCAK_NEON_STREAMS; k++) {
        for (size_t i = 0; i < 25; i++) {
            *x3_lane(s, k, i) = 0;
        }
        for (size_t b = 0; b < n; b++) {
            *x3_lane(s, k, b / 8) ^= (uint64_t)in[k][b] << (8 * (b % 8));
        }
        *x3_lane(s, k, n / 8) ^= (uint64_t)0x1f << (8 * (n % 8));
        *x3_lane(s, k, SHAKE256_RATE / 8 - 1) ^= (uint64_t)0x80 << 56;
    }
    for (size_t block = 0; block < blocks; block++) {
        keccak_neon_permute_x3_cpu(s, cpu);
        for (unsigned k = 0; k < KECCAK_NEON_STREAMS; k++) {
            for (size_t i = 0; i < SHAKE256_RATE / 8; i++) {
                lane_to_bytes(out[k] + block * SHAKE256_RATE + 8 * i, *x3_lane(s, k, i));
            }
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

// The 75 lanes of the three states and the values a round computes do not fit arm64's 32
// vector registers and 31 general registers, so the permutation keeps some in stack slots of
// its compiler's choice (keccak_neon.h), below this frame. The body's frame and the absorb's
// moves of input bytes lie there too. So after the body the entry wipes, in this order, the
// states, which lie in its own frame, the stack below its frame, and the vector registers.
void keccak_neon_shake256(uint32_t cpu, uint8_t *const out[KECCAK_NEON_STREAMS], size_t blocks,
                          const uint8_t *const in[KECCAK_NEON_STREAMS], size_t n) {
    keccak_x3 state;
    keccak_neon_shake256_squeeze(&state, cpu, out, blocks, in, n);
    ct_wipe(&state, sizeof state);
    wipe_frame_call();
    zero_registers();
}

#endif // CH_CPU_RUNTIME && __aarch64__
