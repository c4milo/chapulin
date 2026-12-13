// mld_vector_eta_coefficients's lanes for arm64 (docs/decisions.md 321): the ten passes of
// mldsa_sign_pack.c's eta_compact, its conversion to 8-bit entries and its read-out of the 256
// coefficients, on NEON, 8 16-bit entries or 16 8-bit entries a step. mldsa_vector.c alone
// includes this file, in its NEON arm, so every session of an arm64 host object runs it.
//
// The array is mldsa_sign_pack.c's padded form (mldsa_vector.h), as in mldsa_eta_avx2.h. Each
// pass writes the entry mldsa_sign_pack.c's pass writes at each position, so the 256
// coefficients are the loops' for every array of that form.
//
// The lanes test bits, AND, OR, shift and narrow, and multiply nothing. Each mask is a test of
// a lane against a constant bit, and each choice is an AND with a mask, as in the C. So no
// branch and no address depends on an entry, and every loop bound is a constant.
#ifndef CH_MLDSA_ETA_NEON_H
#define CH_MLDSA_ETA_NEON_H

#include <stddef.h>
#include <stdint.h>

#include "mldsa_poly.h"
#include "mldsa_sign_pack.h"
#include "mldsa_vector.h"

#if defined(CH_CPU_RUNTIME) && defined(__ARM_NEON)

#include <arm_neon.h>

// clang writes each CMTST below as AND and CMEQ with zero, and then needs a
// third instruction for each mask: seven instructions a step, where CMTST
// gives five. ETA_HOLD passes a mask through an empty asm statement, which
// takes it in a vector register and emits no instruction, so clang keeps
// the CMTST. gcc keeps it without the statement.
#ifdef __clang__
#define ETA_HOLD(mask) __asm__("" : "+w"(mask))
#else
#define ETA_HOLD(mask) ((void)0)
#endif

// The entry at each position after a pass: the entry `above`, 2^bit positions up, where its
// move holds the bit, and the entry `here` where its move does not hold it, as eta_choose and
// eta_choose_narrow compute it. CMTST gives all ones in a lane whose entry holds the bit of
// `bit_mask`. So `moves` is that mask of the entry above, and `leaves` that mask of the entry
// here.
static inline uint16x8_t eta_choose_wide(uint16x8_t here, uint16x8_t above, uint16x8_t bit_mask) {
    uint16x8_t moves = vtstq_u16(above, bit_mask);
    uint16x8_t leaves = vtstq_u16(here, bit_mask);
    ETA_HOLD(moves);
    ETA_HOLD(leaves);
    return vorrq_u16(vandq_u16(above, moves), vbicq_u16(here, leaves));
}

static inline uint8x16_t eta_choose_narrow(uint8x16_t here, uint8x16_t above, uint8x16_t bit_mask) {
    uint8x16_t moves = vtstq_u8(above, bit_mask);
    uint8x16_t leaves = vtstq_u8(here, bit_mask);
    ETA_HOLD(moves);
    ETA_HOLD(leaves);
    return vorrq_u8(vandq_u8(above, moves), vbicq_u8(here, leaves));
}

// The pass on 16-bit entries for move bit `bit`, over positions 0 to MLD_VECTOR_ETA_SPAN - 1,
// eight a step. Each step reads its entries and the entries `step` positions up before it
// writes, and the steps go up, so each read sees the entry before this pass. The highest read
// is position MLD_VECTOR_ETA_SPAN - 8 + 16 + 7, inside the array. Positions
// MLD_VECTOR_ETA_HALVES and up hold 0, and a pass writes 0 there.
_Static_assert(MLD_VECTOR_ETA_SPAN % 16 == 0 && MLD_VECTOR_ETA_SPAN + 16 <= MLD_VECTOR_ETA_ROOM,
               "every read of a pass on 16-bit entries stays in the array");
static void eta_pass_wide_lanes(uint16_t *entries, unsigned bit) {
    const size_t step = (size_t)1 << bit;
    const uint16x8_t bit_mask = vdupq_n_u16((uint16_t)(1U << (MLD_VECTOR_ETA_MOVE_AT + bit)));
    for (size_t p = 0; p < MLD_VECTOR_ETA_SPAN; p += 8) {
        uint16x8_t here = vld1q_u16(entries + p);
        uint16x8_t above = vld1q_u16(entries + p + step);
        vst1q_u16(entries + p, eta_choose_wide(here, above, bit_mask));
    }
}

// The 8-bit entries from position 0 to MLD_VECTOR_ETA_SPAN - 1, in the bytes of the 16-bit
// entries, 16 a step, each read before the step writes its 16 bytes. Byte `at` lies in a 16-bit
// entry that an earlier step read. XTN gives the low 8 bits of each entry, whose low 3 bits are
// the code, and SHRN the low 8 bits of the entry shifted right by MLD_VECTOR_ETA_WIDE_PASSES,
// whose bits from 3 up are the move's bits from 5 up. Then bytes MLD_VECTOR_ETA_SPAN to
// ETA_NEON_ZERO_END - 1 take 0, so a pass that reads past the span reads the 0 that the C's
// second loop uses. The pass for bit 7 reads up to byte MLD_VECTOR_ETA_SPAN - 16 + 128 + 15,
// and the passes for bits 8 and 9 read below it.
#define ETA_NEON_ZERO_END (MLD_VECTOR_ETA_SPAN + 128U)
_Static_assert(ETA_NEON_ZERO_END <= 2 * MLD_VECTOR_ETA_ROOM,
               "the bytes past the span lie in the 16-bit entries");
static uint8_t *eta_narrow_lanes(uint16_t *entries) {
    uint8_t *narrow = (uint8_t *)entries;
    const uint8x16_t code_mask = vdupq_n_u8(7);
    for (size_t at = 0; at < MLD_VECTOR_ETA_SPAN; at += 16) {
        uint16x8_t low = vld1q_u16(entries + at);
        uint16x8_t high = vld1q_u16(entries + at + 8);
        uint8x16_t codes = vcombine_u8(vmovn_u16(low), vmovn_u16(high));
        uint8x16_t moves = vcombine_u8(vshrn_n_u16(low, MLD_VECTOR_ETA_WIDE_PASSES),
                                       vshrn_n_u16(high, MLD_VECTOR_ETA_WIDE_PASSES));
        vst1q_u8(narrow + at, vbslq_u8(code_mask, codes, moves));
    }
    for (size_t at = MLD_VECTOR_ETA_SPAN; at < ETA_NEON_ZERO_END; at += 16) {
        vst1q_u8(narrow + at, vdupq_n_u8(0));
    }
    return narrow;
}

// The pass on 8-bit entries for move bit `bit`, from 5 to 9, over positions from to to - 1,
// 16 a step. The bit sits at bit - 2 of an 8-bit entry.
static void eta_pass_narrow_lanes(uint8_t *narrow, unsigned bit, size_t from, size_t to) {
    const size_t step = (size_t)1 << bit;
    const uint8x16_t bit_mask =
        vdupq_n_u8((uint8_t)(1U << (MLD_VECTOR_ETA_MOVE_AT + bit - MLD_VECTOR_ETA_WIDE_PASSES)));
    for (size_t p = from; p < to; p += 16) {
        uint8x16_t here = vld1q_u8(narrow + p);
        uint8x16_t above = vld1q_u8(narrow + p + step);
        vst1q_u8(narrow + p, eta_choose_narrow(here, above, bit_mask));
    }
}

// The coefficient of each of the first 256 8-bit entries, 16 a step: the code minus 3, and -2
// for an empty position, whose code is 0, as mlds_eta_from_stream computes it. CMEQ gives -1
// in a lane whose code is 0, and the subtraction adds 1 there. SXTL widens the 16 values,
// each in [-3, 2], to 32 bits.
static void eta_readout_lanes(mld_poly *p, const uint8_t *narrow) {
    for (size_t n = 0; n < MLD_N; n += 16) {
        uint8x16_t code = vandq_u8(vld1q_u8(narrow + n), vdupq_n_u8(7));
        int8x16_t value = vsubq_s8(vsubq_s8(vreinterpretq_s8_u8(code), vdupq_n_s8(MLDS_ETA + 1)),
                                   vreinterpretq_s8_u8(vceqzq_u8(code)));
        int16x8_t low = vmovl_s8(vget_low_s8(value));
        int16x8_t high = vmovl_s8(vget_high_s8(value));
        vst1q_s32(p->coeffs + n, vmovl_s16(vget_low_s16(low)));
        vst1q_s32(p->coeffs + n + 4, vmovl_s16(vget_high_s16(low)));
        vst1q_s32(p->coeffs + n + 8, vmovl_s16(vget_low_s16(high)));
        vst1q_s32(p->coeffs + n + 12, vmovl_s16(vget_high_s16(high)));
    }
}

// mldsa_sign_pack.c's eta_compact and read-out, step for step: the five passes on 16-bit
// entries, the conversion to 8-bit entries, the passes on 8-bit entries over the ranges
// eta_passes_narrow names, and the 256 coefficients.
static inline void eta_coefficients_neon(mld_poly *p, uint16_t *entries) {
    for (unsigned bit = 0; bit < MLD_VECTOR_ETA_WIDE_PASSES; bit++) {
        eta_pass_wide_lanes(entries, bit);
    }
    uint8_t *narrow = eta_narrow_lanes(entries);
    eta_pass_narrow_lanes(narrow, 5, 0, MLD_VECTOR_ETA_SPAN);
    eta_pass_narrow_lanes(narrow, 6, 0, MLD_VECTOR_ETA_SPAN);
    eta_pass_narrow_lanes(narrow, 7, 0, MLD_VECTOR_ETA_SPAN);
    eta_pass_narrow_lanes(narrow, 8, 0, MLD_N);
    eta_pass_narrow_lanes(narrow, 8, (size_t)2 * MLD_N, (size_t)3 * MLD_N);
    eta_pass_narrow_lanes(narrow, 9, 0, MLD_N);
    eta_readout_lanes(p, narrow);
}

#endif // CH_CPU_RUNTIME && __ARM_NEON

#endif
