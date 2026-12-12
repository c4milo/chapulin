// SampleInBall's steps and its read-out on 16-byte lanes, NEON on arm64 and
// SSE2 on x86-64, in every session of a host object (docs/decisions.md 315).
// mldsa_sign_pack.c alone includes it, after ball_state, so that file stays
// under 500 lines. The lanes compare, AND, XOR, add and OR bytes and
// multiply nothing, so no ch_cfg.cpu bit picks them, as ML-KEM's noise
// (docs/decisions.md 225). Each step and each coefficient runs every
// instruction for every stream: no branch and no address depends on a
// position or a sign.
//
// The compilers widened ball_step's bytes to 32-bit lanes, where the masks
// of mlds_mask_eq shift by 31, and kept the state in memory. Here the 64
// entries and the 64 waits stay in eight registers for all 264 steps.
#ifndef CH_MLDSA_BALL_LANES_H
#define CH_MLDSA_BALL_LANES_H

#if defined(__ARM_NEON)
#include <arm_neon.h>

typedef uint8x16_t ball_lanes;

static inline ball_lanes ball_load(const uint8_t *p) {
    return vld1q_u8(p);
}
static inline void ball_store(uint8_t *p, ball_lanes v) {
    vst1q_u8(p, v);
}
static inline ball_lanes ball_splat(uint8_t x) {
    return vdupq_n_u8(x);
}
// 0xff in each lane where a and b are equal, and 0 elsewhere.
static inline ball_lanes ball_eq(ball_lanes a, ball_lanes b) {
    return vceqq_u8(a, b);
}
static inline ball_lanes ball_and(ball_lanes a, ball_lanes b) {
    return vandq_u8(a, b);
}
static inline ball_lanes ball_or(ball_lanes a, ball_lanes b) {
    return vorrq_u8(a, b);
}
static inline ball_lanes ball_xor(ball_lanes a, ball_lanes b) {
    return veorq_u8(a, b);
}
static inline ball_lanes ball_add(ball_lanes a, ball_lanes b) {
    return vaddq_u8(a, b);
}
// The OR of the high and the low eight bytes, as one 64-bit word.
static inline uint64_t ball_halves(ball_lanes v) {
    return vget_lane_u64(vreinterpret_u64_u8(vorr_u8(vget_low_u8(v), vget_high_u8(v))), 0);
}

#else // __ARM_NEON: SSE2, which every x86-64 CPU runs
#include <emmintrin.h>

typedef __m128i ball_lanes;

static inline ball_lanes ball_load(const uint8_t *p) {
    return _mm_loadu_si128((const __m128i *)(const void *)p);
}
static inline void ball_store(uint8_t *p, ball_lanes v) {
    _mm_storeu_si128((__m128i *)(void *)p, v);
}
static inline ball_lanes ball_splat(uint8_t x) {
    return _mm_set1_epi8((char)x);
}
// 0xff in each lane where a and b are equal, and 0 elsewhere.
static inline ball_lanes ball_eq(ball_lanes a, ball_lanes b) {
    return _mm_cmpeq_epi8(a, b);
}
static inline ball_lanes ball_and(ball_lanes a, ball_lanes b) {
    return _mm_and_si128(a, b);
}
static inline ball_lanes ball_or(ball_lanes a, ball_lanes b) {
    return _mm_or_si128(a, b);
}
static inline ball_lanes ball_xor(ball_lanes a, ball_lanes b) {
    return _mm_xor_si128(a, b);
}
static inline ball_lanes ball_add(ball_lanes a, ball_lanes b) {
    return _mm_add_epi8(a, b);
}
// The OR of the high and the low eight bytes, as one 64-bit word.
static inline uint64_t ball_halves(ball_lanes v) {
    return (uint64_t)_mm_cvtsi128_si64(_mm_or_si128(v, _mm_srli_si128(v, 8)));
}

#endif // __ARM_NEON

// ball_step's loop over 16 entries. taken is 0xff in every lane or 0, so
// adding it subtracts taken & 1 from each wait, modulo 256.
static inline void ball_lanes_step(ball_lanes *entries, ball_lanes *waits, ball_lanes from,
                                   ball_lanes to, ball_lanes taken) {
    ball_lanes at = *entries;
    ball_lanes moves = ball_and(ball_eq(at, from), taken);
    ball_lanes placed = ball_and(ball_eq(*waits, ball_splat(0)), taken);
    at = ball_xor(at, ball_and(moves, ball_xor(at, to)));
    at = ball_xor(at, ball_and(placed, ball_xor(at, from)));
    *entries = at;
    *waits = ball_add(*waits, taken);
}

// ball_step for each byte of the stream from 8 on, from the state s holds,
// which it writes back. Returns i after the last step.
static uint32_t ball_lanes_steps(ball_state *s, const uint8_t stream[MLD_BALL_BYTES]) {
    ball_lanes e0 = ball_load(s->entries);
    ball_lanes e1 = ball_load(s->entries + 16);
    ball_lanes e2 = ball_load(s->entries + 32);
    ball_lanes e3 = ball_load(s->entries + 48);
    ball_lanes w0 = ball_load(s->waits);
    ball_lanes w1 = ball_load(s->waits + 16);
    ball_lanes w2 = ball_load(s->waits + 32);
    ball_lanes w3 = ball_load(s->waits + 48);
    uint32_t i = MLD_N - MLD_TAU;
    for (size_t at = 8; at < MLD_BALL_BYTES; at++) {
        uint32_t j = stream[at];
        uint32_t active = 0U - (((i - MLD_N) >> 31) & (((i - j) >> 31) ^ 1U));
        ball_lanes taken = ball_splat((uint8_t)active);
        ball_lanes from = ball_splat((uint8_t)j);
        ball_lanes to = ball_splat((uint8_t)i);
        ball_lanes_step(&e0, &w0, from, to, taken);
        ball_lanes_step(&e1, &w1, from, to, taken);
        ball_lanes_step(&e2, &w2, from, to, taken);
        ball_lanes_step(&e3, &w3, from, to, taken);
        i += active & 1U;
    }
    ball_store(s->entries, e0);
    ball_store(s->entries + 16, e1);
    ball_store(s->entries + 32, e2);
    ball_store(s->entries + 48, e3);
    ball_store(s->waits, w0);
    ball_store(s->waits + 16, w1);
    ball_store(s->waits + 32, w2);
    ball_store(s->waits + 48, w3);
    return i;
}

// ball_readout's loop over the coefficients: for each n, the OR of the
// signs whose entry is n, from all 64 entries.
static void ball_lanes_coefficients(mld_poly *c, const ball_state *s,
                                    const uint8_t signs[MLDS_BALL_ENTRIES]) {
    ball_lanes e0 = ball_load(s->entries);
    ball_lanes e1 = ball_load(s->entries + 16);
    ball_lanes e2 = ball_load(s->entries + 32);
    ball_lanes e3 = ball_load(s->entries + 48);
    ball_lanes s0 = ball_load(signs);
    ball_lanes s1 = ball_load(signs + 16);
    ball_lanes s2 = ball_load(signs + 32);
    ball_lanes s3 = ball_load(signs + 48);
    for (uint32_t n = 0; n < MLD_N; n++) {
        ball_lanes at = ball_splat((uint8_t)n);
        ball_lanes any = ball_and(ball_eq(e0, at), s0);
        any = ball_or(any, ball_and(ball_eq(e1, at), s1));
        any = ball_or(any, ball_and(ball_eq(e2, at), s2));
        any = ball_or(any, ball_and(ball_eq(e3, at), s3));
        uint64_t word = ball_halves(any);
        word |= word >> 32;
        word |= word >> 16;
        word |= word >> 8;
        uint8_t sign = (uint8_t)word;
        // A byte b of 0, 1 or 0xff is the coefficient (b ^ 0x80) - 0x80.
        c->coeffs[n] = (int32_t)(sign ^ 0x80U) - 0x80;
    }
}

#endif
