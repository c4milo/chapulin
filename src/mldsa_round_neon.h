// The round's lanes for arm64 (MLD_VECTOR_ROUND, docs/decisions.md 322):
// the six calls of mldsa_vector.h's round section on NEON's four 32-bit
// lanes, step for step as the AVX2 lanes compute them, but for the high
// bits, which take SQDMULH here (docs/decisions.md 356). mldsa_vector.c
// alone includes this file, in its NEON arm, after its `lanes` type and its
// reduce32, which the freeze reads. The signer calls these where
// mld_vector_runs holds for a secret, so under CH_CPU_CONSTANT_TIME_MULTIPLY:
// reduce32's MLS and the high bits' SQDMULH and MLS multiply a coefficient.
// Each call reads and writes four coefficients at a time, and each verdict
// and count is an OR or a sum of lanes, so no branch and no address depends
// on a coefficient. The file also holds the verifier's UseHint,
// mld_vector_use_hint, on the same steps (docs/decisions.md 355).
#ifndef CH_MLDSA_ROUND_NEON_H
#define CH_MLDSA_ROUND_NEON_H

#include <stddef.h>
#include <stdint.h>

#if defined(CH_CPU_RUNTIME) && defined(__ARM_NEON)

#include <arm_neon.h>

#include "mldsa_vector.h"

// mlds_freeze(a) in each lane: the reduction, then q added to a negative
// lane, under the mask of its sign.
static inline lanes round_freeze(lanes a) {
    lanes r = reduce32(a);
    return vaddq_s32(r, vandq_s32(vshrq_n_s32(r, 31), vdupq_n_s32(MLD_Q)));
}

// mlds_center(a) in each lane: q subtracted from a frozen lane above
// (q - 1) / 2, under the mask of the sign of the difference.
static inline lanes round_center(lanes a) {
    lanes r = round_freeze(a);
    lanes above = vshrq_n_s32(vsubq_s32(vdupq_n_s32((MLD_Q - 1) / 2), r), 31);
    return vsubq_s32(r, vandq_s32(above, vdupq_n_s32(MLD_Q)));
}

// The multiplier of round_high_bits: about 2^49 / (2 * gamma2). SQDMULH by
// it writes r * 2^18 / (2 * gamma2) truncated, and every multiplier from
// 1074791293 to 1074791425 gives mlds_decompose's r1 and r0 for each r in
// [0, q). This one is the middle of that range.
#define ROUND_HIGH_MULTIPLIER 1074791359

// mlds_decompose(r, r0) in each lane, for r in [0, q) (FIPS 204 Algorithm
// 36): returns r1 and writes r0. SQDMULH and a shift right by 18 that
// rounds give r / (2 * gamma2) rounded, which is r1 up to 31 * gamma2.
// Above it the quotient is 16, the case r - r0 = q - 1, where r1 is 0 and
// r0 is one less: the mask of the compare clears r1 and adds -1 to r0.
// bin/mldsa_vector_equiv_test runs every r in [0, q) through each caller.
static inline lanes round_high_bits(lanes r, lanes *r0) {
    lanes r1 = vrshrq_n_s32(vqdmulhq_s32(r, vdupq_n_s32(ROUND_HIGH_MULTIPLIER)), 18);
    lanes wrap = vreinterpretq_s32_u32(vcgtq_s32(r, vdupq_n_s32(31 * MLD_GAMMA2)));
    *r0 = vaddq_s32(vmlsq_s32(r, r1, vdupq_n_s32(2 * MLD_GAMMA2)), wrap);
    return vbicq_s32(r1, wrap);
}

// mlds_at_least(a, bound) in each lane: 1 when |a| >= bound, and 0
// otherwise. ABS wraps INT32_MIN to itself, the scalar's magnitude.
static inline uint32x4_t round_at_least(lanes a, int32_t bound) {
    lanes difference = vsubq_s32(vdupq_n_s32(bound - 1), vabsq_s32(a));
    return vshrq_n_u32(vreinterpretq_u32_s32(difference), 31);
}

// The OR and the sum of the four lanes of v. EXT, ORR and ADD fold the
// lanes in two steps. clang wrote the sum's two steps as one ADDV, so an
// empty asm statement between them takes the vector in a register and
// emits no instruction. The lanes then run the instructions that
// mldsa_vector.c's other entries run.
static inline uint32_t round_or(uint32x4_t v) {
    v = vorrq_u32(v, vextq_u32(v, v, 2));
    v = vorrq_u32(v, vextq_u32(v, v, 1));
    return vgetq_lane_u32(v, 0);
}

static inline uint32_t round_sum(uint32x4_t v) {
    v = vaddq_u32(v, vextq_u32(v, v, 2));
    __asm__("" : "+w"(v));
    v = vaddq_u32(v, vextq_u32(v, v, 1));
    return vgetq_lane_u32(v, 0);
}

void mld_vector_center(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i += 4) {
        vst1q_s32(p->coeffs + i, round_center(vld1q_s32(p->coeffs + i)));
    }
}

void mld_vector_freeze(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i += 4) {
        vst1q_s32(p->coeffs + i, round_freeze(vld1q_s32(p->coeffs + i)));
    }
}

// The inverse NTT of mldsa_neon_ntt.h, whose strided pass centers or
// freezes each coefficient as it stores it (docs/decisions.md 352).
void mld_vector_invntt_center(mld_poly *p) {
    inverse_transform(p->coeffs, FINISH_CENTER);
}

void mld_vector_invntt_freeze(mld_poly *p) {
    inverse_transform(p->coeffs, FINISH_FREEZE);
}

uint32_t mld_vector_low_check(mld_poly *w, const mld_poly *cs2) {
    uint32x4_t reject = vdupq_n_u32(0);
    lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 4) {
        lanes r = round_freeze(vsubq_s32(vld1q_s32(w->coeffs + i), vld1q_s32(cs2->coeffs + i)));
        vst1q_s32(w->coeffs + i, r);
        (void)round_high_bits(r, &r0);
        reject = vorrq_u32(reject, round_at_least(r0, MLD_GAMMA2 - MLD_BETA));
    }
    return round_or(reject);
}

// All ones in each lane where the high bits of w and of
// mlds_freeze(w + ct0) differ, for the four coefficients at i, and zero
// elsewhere. *reject takes the test of ct0 against gamma2.
static inline uint32x4_t round_differ(const mld_poly *w, const mld_poly *ct0, unsigned i,
                                      uint32x4_t *reject) {
    lanes r0;
    lanes x = vld1q_s32(w->coeffs + i);
    lanes c = vld1q_s32(ct0->coeffs + i);
    *reject = vorrq_u32(*reject, round_at_least(c, MLD_GAMMA2));
    lanes before = round_high_bits(x, &r0);
    lanes after = round_high_bits(round_freeze(vaddq_s32(x, c)), &r0);
    return vmvnq_u32(vceqq_s32(before, after));
}

// The bit of each lane in a byte of hints, eight coefficients a byte: lane k
// of the first four coefficients takes bit k, and lane k of the next four
// bit k + 4. mld_vector_hints writes the bytes, and mld_vector_use_hint
// reads them.
static const uint32_t round_bit_of_lane[8] = {1, 2, 4, 8, 16, 32, 64, 128};

// Eight coefficients, one byte of hints, a step. Lane k of the first four
// takes bit k and lane k of the next four bit k + 4, so the OR of the
// lanes is the byte mlds_hint_row writes. A lane of `differ` is all ones,
// -1, where the hint is 1, so a subtraction adds the hint to the count.
uint32_t mld_vector_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count) {
    const uint32x4_t first_bits = vld1q_u32(round_bit_of_lane);
    const uint32x4_t next_bits = vld1q_u32(round_bit_of_lane + 4);
    uint32x4_t reject = vdupq_n_u32(0);
    uint32x4_t counted = vdupq_n_u32(0);
    for (unsigned i = 0; i < MLD_N; i += 8) {
        uint32x4_t first = round_differ(w, ct0, i, &reject);
        uint32x4_t next = round_differ(w, ct0, i + 4, &reject);
        uint32x4_t bits = vorrq_u32(vandq_u32(first, first_bits), vandq_u32(next, next_bits));
        hints[i / 8] |= (uint8_t)round_or(bits);
        counted = vsubq_u32(vsubq_u32(counted, first), next);
    }
    *count += round_sum(counted);
    return round_or(reject);
}

// Sixteen values, each 0 to 15, in the lanes of a, b, c and d, to 8 bytes
// of mlds_pack's 4-bit form. XTN takes the values to bytes in their order.
// Each 16-bit lane then holds value 2k in its low byte and 2k + 1 in its
// high byte, and the lane plus itself shifted right by 4 holds byte k in
// its low byte, which XTN keeps.
static inline void round_pack_nibbles(uint8_t out[8], lanes a, lanes b, lanes c, lanes d) {
    int16x8_t low = vcombine_s16(vmovn_s32(a), vmovn_s32(b));
    int16x8_t high = vcombine_s16(vmovn_s32(c), vmovn_s32(d));
    uint8x16_t values =
        vcombine_u8(vmovn_u16(vreinterpretq_u16_s16(low)), vmovn_u16(vreinterpretq_u16_s16(high)));
    uint16x8_t pairs = vreinterpretq_u16_u8(values);
    vst1_u8(out, vmovn_u16(vsraq_n_u16(pairs, pairs, 4)));
}

// Sixteen coefficients, 8 bytes, a step: the high bits of each, 0 to 15.
void mld_vector_w1(uint8_t w1[MLD_W1_BYTES], const mld_poly *w) {
    lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 16) {
        lanes a = round_high_bits(vld1q_s32(w->coeffs + i), &r0);
        lanes b = round_high_bits(vld1q_s32(w->coeffs + i + 4), &r0);
        lanes c = round_high_bits(vld1q_s32(w->coeffs + i + 8), &r0);
        lanes d = round_high_bits(vld1q_s32(w->coeffs + i + 12), &r0);
        round_pack_nibbles(w1 + i / 2, a, b, c, d);
    }
}

// mld_use_hint_coefficient on the four coefficients at x, whose hints are
// the bits of `byte` that `bits` names, one bit a lane. The freeze, the
// high bits r1 and the low bits r0 are its steps. Where the hint is 1, r1
// moves one step up when r0 > 0 and one step down otherwise, modulo 16. A
// lane of up or down is all ones, -1, so a subtraction of up adds 1 and an
// addition of down subtracts 1.
static inline lanes round_use_hint(lanes x, uint32_t byte, uint32x4_t bits) {
    lanes r0;
    lanes r1 = round_high_bits(round_freeze(x), &r0);
    uint32x4_t hint = vtstq_u32(vdupq_n_u32(byte), bits);
    uint32x4_t up = vandq_u32(hint, vcgtq_s32(r0, vdupq_n_s32(0)));
    uint32x4_t down = vbicq_u32(hint, up);
    r1 = vaddq_s32(vsubq_s32(r1, vreinterpretq_s32_u32(up)), vreinterpretq_s32_u32(down));
    return vandq_s32(r1, vdupq_n_s32(15));
}

// Sixteen coefficients, 8 bytes, a step. `marks` holds the list as bits,
// position n in bit n % 8 of byte n / 8, as mld_vector_hints writes them,
// so the order of the list changes nothing here. mldsa.c refuses a list
// out of order before it calls this, where mld_poly_use_hint would read
// it otherwise. Each position is below 256, the bound of its byte.
void mld_vector_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                         size_t hint_count) {
    const uint32x4_t first_bits = vld1q_u32(round_bit_of_lane);
    const uint32x4_t next_bits = vld1q_u32(round_bit_of_lane + 4);
    uint8_t marks[MLD_N / 8] = {0};
    for (size_t k = 0; k < hint_count; k++) {
        marks[hints[k] / 8] |= (uint8_t)(1U << (hints[k] % 8));
    }
    for (unsigned i = 0; i < MLD_N; i += 16) {
        uint32_t first = marks[i / 8];
        uint32_t next = marks[i / 8 + 1];
        lanes a = round_use_hint(vld1q_s32(w->coeffs + i), first, first_bits);
        lanes b = round_use_hint(vld1q_s32(w->coeffs + i + 4), first, next_bits);
        lanes c = round_use_hint(vld1q_s32(w->coeffs + i + 8), next, first_bits);
        lanes d = round_use_hint(vld1q_s32(w->coeffs + i + 12), next, next_bits);
        round_pack_nibbles(out + i / 2, a, b, c, d);
    }
}

// Eight coefficients, 20 bytes, a step. `first` holds bytes 0 to 15 of the
// step and `second` bytes 4 to 19, so no load reads past in[MLD_Z_BYTES -
// 1]. TBL writes the three bytes of coefficient k into lane k, the first
// byte low, from constant indices, and index 255 writes zero. USHL by -4
// shifts an odd lane right by 4.
void mld_vector_unpack_mask(mld_poly *p, const uint8_t in[MLD_Z_BYTES]) {
    static const uint8_t order_of[32] = {0,   1,   2,  255, 2,   3,   4,  255, 5,   6,  7,
                                         255, 7,   8,  9,   255, 6,   7,  8,   255, 8,  9,
                                         10,  255, 11, 12,  13,  255, 13, 14,  15,  255};
    static const int32_t shift_of[4] = {0, -4, 0, -4};
    const uint8x16_t order = vld1q_u8(order_of);
    const uint8x16_t order_second = vld1q_u8(order_of + 16);
    const int32x4_t shifts = vld1q_s32(shift_of);
    const uint32x4_t low_20 = vdupq_n_u32(0xfffff);
    for (unsigned g = 0; g < MLD_N / 8; g++) {
        const uint8_t *at = in + (size_t)20 * g;
        uint32x4_t v0 = vreinterpretq_u32_u8(vqtbl1q_u8(vld1q_u8(at), order));
        uint32x4_t v1 = vreinterpretq_u32_u8(vqtbl1q_u8(vld1q_u8(at + 4), order_second));
        v0 = vandq_u32(vshlq_u32(v0, shifts), low_20);
        v1 = vandq_u32(vshlq_u32(v1, shifts), low_20);
        vst1q_s32(p->coeffs + (size_t)8 * g,
                  vsubq_s32(vdupq_n_s32(MLD_GAMMA1), vreinterpretq_s32_u32(v0)));
        vst1q_s32(p->coeffs + (size_t)8 * g + 4,
                  vsubq_s32(vdupq_n_s32(MLD_GAMMA1), vreinterpretq_s32_u32(v1)));
    }
}

#endif

#endif
