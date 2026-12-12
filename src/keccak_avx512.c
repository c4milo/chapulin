// keccak_avx512_permute: keccak_avx2.c's four-way Keccak-f[1600] on the forms of AVX-512F's
// instructions that AVX-512VL gives the 256-bit registers. keccak_avx2.h's entries run it for a
// session whose ch_cfg.cpu holds CH_CPU_AVX512, and keccak_avx2_permute for any other session
// (docs/decisions.md 311). On any other target this file holds nothing: <stdint.h> is there
// through the header, so it is a translation unit still.
//
// The round is keccak_avx2.c's, line for line, with three changes of instruction:
//
//   - VPTERNLOGQ computes any function of three operands, bit by bit, as its immediate states.
//     Under 0x96 it computes a ^ b ^ c, so two of them compute theta's exclusive OR of five
//     lanes, and under 0xd2 it computes b0 ^ (~b1 & b2), chi's step, in one.
//   - VPROLQ rotates each 64-bit lane by an immediate, in place of a shift left, a shift right
//     and an OR, and in place of VPSHUFB for the rotations by 8 and 56.
//   - AVX-512VL gives 32 vector registers, where AVX2 gives 16, so the 25 lanes and the values
//     of a round fit in them, and the compilers keep no lane in a stack slot.
//
// The instructions read no lane's value as an index and branch on none. So the time of a call
// does not depend on the lanes, as for keccak_avx2.c. The rounds write ymm16 to ymm31, which
// VZEROALL does not clear, so keccak_avx2_shake256 ends with avx512_wipe_registers where it
// ran this kernel. sha3.c stays the reference: bin/mlkem_avx2_equiv_test and
// bin/mldsa_avx2_equiv_test hold the four streams to it on a CPU with what CH_CPU_AVX512
// names, and the nightly runs them under Intel SDE.
#include "keccak_avx2.h"

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

#include <immintrin.h>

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
typedef __m256i lanes;

static inline lanes lanes_xor(lanes a, lanes b) {
    return _mm256_xor_si256(a, b);
}

// a ^ b ^ c ^ d ^ e: VPTERNLOGQ under 0x96 writes, in each bit, the exclusive OR of the three
// operands' bits.
static inline lanes lanes_xor5(lanes a, lanes b, lanes c, lanes d, lanes e) {
    return _mm256_ternarylogic_epi64(_mm256_ternarylogic_epi64(a, b, c, 0x96), d, e, 0x96);
}

// sha3.c's rotate_left on each lane: VPROLQ by r, which is 1 to 63 at every use. The
// instruction takes r as an immediate, so this is a macro.
#define LANES_ROTATE_LEFT(x, r) _mm256_rol_epi64((x), (r))

// chi's step for one lane (FIPS 202 §3.2.4): b0 ^ (~b1 & b2). Bit 4a + 2b + c of the immediate
// is the result for bits a, b and c of b0, b1 and b2, and 0xd2 sets bits 1, 4, 6 and 7: the
// patterns 001, 100, 110 and 111, where the result is 1.
static inline lanes lanes_chi(lanes b0, lanes b1, lanes b2) {
    return _mm256_ternarylogic_epi64(b0, b1, b2, 0xd2);
}

// keccak_avx2.c's round_x4, line for line: the same theta, the same rotations and the same moves
// of rho and pi, the same chi and iota. sha3.c states why each step is written out.
static inline void round_x4(lanes a[25], lanes round_constant) {
    lanes c0 = lanes_xor5(a[0], a[5], a[10], a[15], a[20]);
    lanes c1 = lanes_xor5(a[1], a[6], a[11], a[16], a[21]);
    lanes c2 = lanes_xor5(a[2], a[7], a[12], a[17], a[22]);
    lanes c3 = lanes_xor5(a[3], a[8], a[13], a[18], a[23]);
    lanes c4 = lanes_xor5(a[4], a[9], a[14], a[19], a[24]);
    lanes d0 = lanes_xor(c4, LANES_ROTATE_LEFT(c1, 1));
    lanes d1 = lanes_xor(c0, LANES_ROTATE_LEFT(c2, 1));
    lanes d2 = lanes_xor(c1, LANES_ROTATE_LEFT(c3, 1));
    lanes d3 = lanes_xor(c2, LANES_ROTATE_LEFT(c4, 1));
    lanes d4 = lanes_xor(c3, LANES_ROTATE_LEFT(c0, 1));

    a[0] = lanes_xor(a[0], d0);
    a[5] = lanes_xor(a[5], d0);
    a[10] = lanes_xor(a[10], d0);
    a[15] = lanes_xor(a[15], d0);
    a[20] = lanes_xor(a[20], d0);
    a[1] = lanes_xor(a[1], d1);
    a[6] = lanes_xor(a[6], d1);
    a[11] = lanes_xor(a[11], d1);
    a[16] = lanes_xor(a[16], d1);
    a[21] = lanes_xor(a[21], d1);
    a[2] = lanes_xor(a[2], d2);
    a[7] = lanes_xor(a[7], d2);
    a[12] = lanes_xor(a[12], d2);
    a[17] = lanes_xor(a[17], d2);
    a[22] = lanes_xor(a[22], d2);
    a[3] = lanes_xor(a[3], d3);
    a[8] = lanes_xor(a[8], d3);
    a[13] = lanes_xor(a[13], d3);
    a[18] = lanes_xor(a[18], d3);
    a[23] = lanes_xor(a[23], d3);
    a[4] = lanes_xor(a[4], d4);
    a[9] = lanes_xor(a[9], d4);
    a[14] = lanes_xor(a[14], d4);
    a[19] = lanes_xor(a[19], d4);
    a[24] = lanes_xor(a[24], d4);

    lanes b0 = a[0];
    lanes b1 = LANES_ROTATE_LEFT(a[6], 44);
    lanes b2 = LANES_ROTATE_LEFT(a[12], 43);
    lanes b3 = LANES_ROTATE_LEFT(a[18], 21);
    lanes b4 = LANES_ROTATE_LEFT(a[24], 14);

    lanes b5 = LANES_ROTATE_LEFT(a[3], 28);
    lanes b6 = LANES_ROTATE_LEFT(a[9], 20);
    lanes b7 = LANES_ROTATE_LEFT(a[10], 3);
    lanes b8 = LANES_ROTATE_LEFT(a[16], 45);
    lanes b9 = LANES_ROTATE_LEFT(a[22], 61);

    lanes b10 = LANES_ROTATE_LEFT(a[1], 1);
    lanes b11 = LANES_ROTATE_LEFT(a[7], 6);
    lanes b12 = LANES_ROTATE_LEFT(a[13], 25);
    lanes b13 = LANES_ROTATE_LEFT(a[19], 8);
    lanes b14 = LANES_ROTATE_LEFT(a[20], 18);

    lanes b15 = LANES_ROTATE_LEFT(a[4], 27);
    lanes b16 = LANES_ROTATE_LEFT(a[5], 36);
    lanes b17 = LANES_ROTATE_LEFT(a[11], 10);
    lanes b18 = LANES_ROTATE_LEFT(a[17], 15);
    lanes b19 = LANES_ROTATE_LEFT(a[23], 56);

    lanes b20 = LANES_ROTATE_LEFT(a[2], 62);
    lanes b21 = LANES_ROTATE_LEFT(a[8], 55);
    lanes b22 = LANES_ROTATE_LEFT(a[14], 39);
    lanes b23 = LANES_ROTATE_LEFT(a[15], 41);
    lanes b24 = LANES_ROTATE_LEFT(a[21], 2);

    a[0] = lanes_chi(b0, b1, b2);
    a[1] = lanes_chi(b1, b2, b3);
    a[2] = lanes_chi(b2, b3, b4);
    a[3] = lanes_chi(b3, b4, b0);
    a[4] = lanes_chi(b4, b0, b1);
    a[5] = lanes_chi(b5, b6, b7);
    a[6] = lanes_chi(b6, b7, b8);
    a[7] = lanes_chi(b7, b8, b9);
    a[8] = lanes_chi(b8, b9, b5);
    a[9] = lanes_chi(b9, b5, b6);
    a[10] = lanes_chi(b10, b11, b12);
    a[11] = lanes_chi(b11, b12, b13);
    a[12] = lanes_chi(b12, b13, b14);
    a[13] = lanes_chi(b13, b14, b10);
    a[14] = lanes_chi(b14, b10, b11);
    a[15] = lanes_chi(b15, b16, b17);
    a[16] = lanes_chi(b16, b17, b18);
    a[17] = lanes_chi(b17, b18, b19);
    a[18] = lanes_chi(b18, b19, b15);
    a[19] = lanes_chi(b19, b15, b16);
    a[20] = lanes_chi(b20, b21, b22);
    a[21] = lanes_chi(b21, b22, b23);
    a[22] = lanes_chi(b22, b23, b24);
    a[23] = lanes_chi(b23, b24, b20);
    a[24] = lanes_chi(b24, b20, b21);

    a[0] = lanes_xor(a[0], round_constant);
}

void keccak_avx512_permute(keccak_x4 *s) {
    lanes a[25];
    for (size_t i = 0; i < 25; i++) {
        a[i] = _mm256_load_si256((const __m256i *)(const void *)s->lane[i]);
    }
    for (size_t round = 0; round < 24; round++) {
        // The cast keeps the constant's 64 bits, which is how gcc and clang define the
        // conversion of a value above LLONG_MAX.
        round_x4(a, _mm256_set1_epi64x((long long)RC[round]));
    }
    for (size_t i = 0; i < 25; i++) {
        _mm256_store_si256((__m256i *)(void *)s->lane[i], a[i]);
    }
}

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

#endif // CH_CPU_RUNTIME && __x86_64__
