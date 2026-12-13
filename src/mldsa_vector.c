#include "mldsa_vector.h"

// The whole file compiles only in a host object (mldsa_vector.h): the NEON
// arm for arm64 and the AVX2 arm for x86-64. Each arm reads the twiddle
// factors from the one table in mldsa_zetas.h.
#if MLD_VECTOR

#include "mldsa_zetas.h"

#ifdef __ARM_NEON

#include <arm_neon.h>

// Four int32 coefficients in one NEON register. Each operation below
// works on the four lanes at once, with no branch and no memory access
// that depends on a lane's value.
typedef int32x4_t lanes;

// mld_montgomery_reduce(a * b) in each lane, for |a * b| at most 2^62.
// mldsa_poly.h computes (ab - tq) >> 32, where t is the low 32 bits of
// ab * q^-1. t is also the low 32 bits of (low 32 bits of ab) * q^-1, which
// two MULs give. ab - tq is a multiple of 2^32, so 2ab and 2tq agree in
// their low 33 bits. SQDMULH gives the high 32 bits of a doubled product,
// floor(2xy / 2^32), so high - low is exactly (ab - tq) / 2^31, an even
// value. SHSUB subtracts and halves in a wider intermediate, so each lane
// holds (ab - tq) / 2^32, the value of the scalar shift. That value is
// under 2^30 + q in absolute value, so it fits in 32 bits. SQDMULH
// saturates only when both operands are INT32_MIN. q is not, and each
// caller passes a reduced coefficient for b, under 6291200 in absolute
// value. mldsa_neon_ntt.h's transforms multiply by twiddle factors in the
// same way.
static inline lanes montgomery_multiply(lanes a, lanes b) {
    lanes t = vmulq_s32(vmulq_s32(a, b), vdupq_n_s32((int32_t)MLD_QINV));
    lanes high = vqdmulhq_s32(a, b);
    lanes low = vqdmulhq_s32(t, vdupq_n_s32(MLD_Q));
    return vhsubq_s32(high, low);
}

// mld_reduce32(a) in each lane: a - t*q, where t = (a + 2^22) >> 23 in 64
// bits. Write a = 2^23*h + r with 0 <= r < 2^23. Then t = h + 1 when
// r >= 2^22 and t = h otherwise, so t is a >> 23 plus bit 22 of a, and no
// sum can overflow. MLS subtracts t*q modulo 2^32, and a - t*q fits in 32
// bits, so the lane holds it exactly. The shifts, the AND and the add are
// not one SRSHR, because Arm's list of data-independent-time instructions
// names SRSHR in its scalar form alone. clang joins the shift by 23 and
// the add into SSRA, as poly1305_vector.c's carry is USRA.
static inline lanes reduce32(lanes a) {
    uint32x4_t bit22 = vandq_u32(vshrq_n_u32(vreinterpretq_u32_s32(a), 22), vdupq_n_u32(1));
    lanes t = vaddq_s32(vshrq_n_s32(a, 23), vreinterpretq_s32_u32(bit22));
    return vmlsq_s32(a, t, vdupq_n_s32(MLD_Q));
}

#include "mldsa_neon_ntt.h"

// mld_poly_ntt: the reduction and the layers of span 128 to 16 in the
// strided pass, then the layers of span 8 to 1 in the block pass.
void mld_vector_ntt(mld_poly *p) {
    int32_t *w = p->coeffs;
    forward_strided(w);
    for (size_t first = 0; first < MLD_N / 16; first += 4) {
        forward_blocks(w + 16 * first, first);
    }
}

// mld_poly_invntt_tomont: the reduction and the layers of span 1 to 8 in
// the block pass, then the layers of span 16 to 128 and the multiply by
// 41978 in the strided pass.
void mld_vector_invntt_tomont(mld_poly *p) {
    int32_t *w = p->coeffs;
    for (size_t first = 0; first < MLD_N / 16; first += 4) {
        inverse_blocks(w + 16 * first, first);
    }
    inverse_strided(w);
}

// Each group of four reads a, b and acc before it writes, so r or acc may
// be a or b.
void mld_vector_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i += 4) {
        lanes x = reduce32(vld1q_s32(a->coeffs + i));
        lanes y = reduce32(vld1q_s32(b->coeffs + i));
        vst1q_s32(r->coeffs + i, montgomery_multiply(x, y));
    }
}

void mld_vector_pointwise_acc(mld_poly *acc, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i += 4) {
        lanes x = reduce32(vld1q_s32(a->coeffs + i));
        lanes y = reduce32(vld1q_s32(b->coeffs + i));
        lanes sum = reduce32(vld1q_s32(acc->coeffs + i));
        vst1q_s32(acc->coeffs + i, vaddq_s32(sum, montgomery_multiply(x, y)));
    }
}

// The entries of eight bytes, 16 half-bytes, a step, in 8-bit lanes and
// then in 16-bit lanes. ZIP1 and ZIP2 put each byte's low half-byte before
// its high one. A half-byte z under 15 gets the code 5 - (z mod 5): z mod 5
// is z, less 5 for z of 5 or more and 5 more for z of 10 or more, and the
// lanes add those 5s back. Lane k of `rejected` is all ones for a z of 15.
// Four shifted sums give each lane the count of 15s up to its own, so the
// count before it, the entry's move, is that count less its own. Each
// 8-bit count is at most 16, and each move is under 962, so its shift by
// 3 fits 16 bits. A z of 15 gets the entry 0. `carry` holds the count of
// the steps before, in every lane. No branch and no address depends on a
// byte of the stream.
uint32_t mld_vector_eta_entries(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    const uint8x16_t zero = vdupq_n_u8(0);
    const uint8x16_t five = vdupq_n_u8(5);
    uint16x8_t carry = vdupq_n_u16(0);
    for (size_t at = 0; at < bytes; at += 8) {
        uint8x8_t in = vld1_u8(stream + at);
        uint8x8x2_t halves = vzip_u8(vand_u8(in, vdup_n_u8(15)), vshr_n_u8(in, 4));
        uint8x16_t z = vcombine_u8(halves.val[0], halves.val[1]);
        uint8x16_t rejected = vceqq_u8(z, vdupq_n_u8(15));
        uint8x16_t code = vsubq_u8(five, z);
        code = vaddq_u8(code, vandq_u8(vcgeq_u8(z, five), five));
        code = vaddq_u8(code, vandq_u8(vcgeq_u8(z, vdupq_n_u8(10)), five));
        code = vbicq_u8(code, rejected);
        uint8x16_t one = vshrq_n_u8(rejected, 7);
        uint8x16_t count = vaddq_u8(one, vextq_u8(zero, one, 15));
        count = vaddq_u8(count, vextq_u8(zero, count, 14));
        count = vaddq_u8(count, vextq_u8(zero, count, 12));
        count = vaddq_u8(count, vextq_u8(zero, count, 8));
        uint8x16_t before = vsubq_u8(count, one);
        uint8x16_t kept = vmvnq_u8(rejected);
        uint16x8_t move_low = vaddq_u16(vmovl_u8(vget_low_u8(before)), carry);
        uint16x8_t move_high = vaddq_u16(vmovl_u8(vget_high_u8(before)), carry);
        uint16x8_t keep_low =
            vreinterpretq_u16_s16(vmovl_s8(vreinterpret_s8_u8(vget_low_u8(kept))));
        uint16x8_t keep_high =
            vreinterpretq_u16_s16(vmovl_s8(vreinterpret_s8_u8(vget_high_u8(kept))));
        uint16x8_t low = vorrq_u16(vmovl_u8(vget_low_u8(code)), vshlq_n_u16(move_low, 3));
        uint16x8_t high = vorrq_u16(vmovl_u8(vget_high_u8(code)), vshlq_n_u16(move_high, 3));
        vst1q_u16(entries + 2 * at, vandq_u16(low, keep_low));
        vst1q_u16(entries + 2 * at + 8, vandq_u16(high, keep_high));
        carry = vaddq_u16(carry, vdupq_n_u16(vgetq_lane_u8(count, 15)));
    }
    return vgetq_lane_u16(carry, 0);
}

// After the NEON entries, so the passes' helpers are this arm's alone.
#include "mldsa_eta_neon.h"

void mld_vector_eta_coefficients(mld_poly *p, uint16_t entries[MLD_VECTOR_ETA_ROOM]) {
    eta_coefficients_neon(p, entries);
}

// The round's six calls on these lanes (docs/decisions.md 322).
#include "mldsa_round_neon.h"

#else // __ARM_NEON: the AVX2 arm for x86-64 (docs/decisions.md 174 and 314)

#include <immintrin.h>

// Every function from here to the pop below carries the target attribute
// that turns AVX2 on, and no function outside it does, as in
// keccak_avx2.c. So the rest of the object runs on any x86-64 CPU, and
// mld_vector_runs calls this arm only for a session whose ch_cfg.cpu holds
// CH_CPU_AVX2.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx2"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx2")
#endif

#include "mldsa_avx2_lanes.h"

// Each transform runs in three passes over the coefficients, and each pass
// holds at most four registers of coefficients. With eight, clang 23 wrote
// one of them to the stack, and the signer's coefficients are secret. So
// no entry below writes a coefficient to its frame.

// The forward layers of span 128 and 64 on the eight coefficients at each
// of w, w + 64, w + 128 and w + 192, read into r0 to r3: span 128 pairs r0
// with r2 and r1 with r3, under twiddle 1, and span 64 pairs r0 with r1
// under twiddle 2 and r2 with r3 under twiddle 3. Each coefficient is
// reduced as it is read, as mld_poly_ntt reduces every coefficient before
// its first layer.
static void forward_layers_128_64(int32_t *w) {
    lanes r0 = reduce32(load(w));
    lanes r1 = reduce32(load(w + 64));
    lanes r2 = reduce32(load(w + 128));
    lanes r3 = reduce32(load(w + 192));
    butterfly(&r0, &r2, twiddle_of(1));
    butterfly(&r1, &r3, twiddle_of(1));
    butterfly(&r0, &r1, twiddle_of(2));
    butterfly(&r2, &r3, twiddle_of(3));
    store(w, r0);
    store(w + 64, r1);
    store(w + 128, r2);
    store(w + 192, r3);
}

// The forward layers of span 32 and 16 in quarter s, the 64 coefficients
// from 64s, on the eight at each of w, w + 16, w + 32 and w + 48, read into
// r0 to r3: span 32 pairs r0 with r2 and r1 with r3, under twiddle 4 + s,
// and span 16 pairs r0 with r1 under twiddle 8 + 2s and r2 with r3 under
// twiddle 9 + 2s.
static void forward_layers_32_16(int32_t *w, unsigned s) {
    lanes r0 = load(w);
    lanes r1 = load(w + 16);
    lanes r2 = load(w + 32);
    lanes r3 = load(w + 48);
    butterfly(&r0, &r2, twiddle_of(4 + s));
    butterfly(&r1, &r3, twiddle_of(4 + s));
    butterfly(&r0, &r1, twiddle_of(8 + 2 * s));
    butterfly(&r2, &r3, twiddle_of(9 + 2 * s));
    store(w, r0);
    store(w + 16, r1);
    store(w + 32, r2);
    store(w + 48, r3);
}

// The forward layers of span 8, 4, 2 and 1 on the 16 coefficients of block
// k, at w = 16k: c0..c7 in a and c8..c15 in b. mld_poly_ntt reads twiddle
// 16 + k for the layer of span 8, then 32 + 2k for c0..c7's layer of span 4
// and 33 + 2k for c8..c15's. It reads 64 + 4k to 67 + 4k for the four
// groups of span 2, and 128 + 8k to 135 + 8k for the eight pairs of span 1,
// which are in lane order after exchange_words.
static void forward_layers_8_to_1(int32_t *w, unsigned k) {
    lanes a = load(w);
    lanes b = load(w + 8);
    butterfly(&a, &b, twiddle_of(16 + k));
    exchange_halves(&a, &b);
    butterfly(&a, &b, twiddle_pairs(32 + 2 * k, _mm256_setr_epi32(0, 0, 0, 0, 1, 1, 1, 1)));
    exchange_pairs(&a, &b);
    butterfly(&a, &b, twiddle_pairs(64 + 4 * k, _mm256_setr_epi32(0, 0, 1, 1, 2, 2, 3, 3)));
    exchange_words(&a, &b);
    butterfly(&a, &b,
              twiddle_each(load(&MLD_ZETAS[128 + 8 * k]), load(&MLD_ZETAS_QINV[128 + 8 * k])));
    exchange_words(&a, &b);
    exchange_pairs(&a, &b);
    exchange_halves(&a, &b);
    store(w, a);
    store(w + 8, b);
}

// mld_poly_ntt: the reduction and the layers of span 128 and 64, then the
// layers of span 32 and 16, then the last four layers. Each butterfly
// computes the value the loop computes, from the same twiddle factor.
void mld_vector_ntt(mld_poly *p) {
    int32_t *w = p->coeffs;
    for (unsigned at = 0; at < 64; at += 8) {
        forward_layers_128_64(w + at);
    }
    for (unsigned s = 0; s < 4; s++) {
        forward_layers_32_16(w + (size_t)64 * s, s);
        forward_layers_32_16(w + (size_t)64 * s + 8, s);
    }
    for (unsigned k = 0; k < MLD_N / 16; k++) {
        forward_layers_8_to_1(w + (size_t)16 * k, k);
    }
    // The signer's lanes hold s1, y or c here. VZEROALL writes zero to ymm0
    // to ymm15, as at the end of each entry below (docs/decisions.md 129).
    _mm256_zeroall();
}

// The inverse layers of span 1, 2, 4 and 8 on the 16 coefficients of block
// k, moved as in forward_layers_8_to_1. The loop's twiddle index runs down
// from 256. The layer of span 1 reads 255 - 8k down to 248 - 8k for the
// eight pairs, the layer of span 2 reads 127 - 4k down to 124 - 4k, the
// layer of span 4 reads 63 - 2k and 62 - 2k, and the layer of span 8 reads
// 31 - k. Each twiddle is negated, as the loop negates it. Each coefficient
// is reduced as it is read, as mld_poly_invntt_tomont reduces every
// coefficient before its first layer.
static void inverse_layers_1_to_8(int32_t *w, unsigned k) {
    const lanes reverse = _mm256_setr_epi32(7, 6, 5, 4, 3, 2, 1, 0);
    lanes a = reduce32(load(w));
    lanes b = reduce32(load(w + 8));
    exchange_halves(&a, &b);
    exchange_pairs(&a, &b);
    exchange_words(&a, &b);
    lanes zeta = _mm256_permutevar8x32_epi32(load(&MLD_ZETAS[248 - 8 * k]), reverse);
    lanes zeta_qinv = _mm256_permutevar8x32_epi32(load(&MLD_ZETAS_QINV[248 - 8 * k]), reverse);
    butterfly_inverse(&a, &b, negated(twiddle_each(zeta, zeta_qinv)));
    exchange_words(&a, &b);
    butterfly_inverse(
        &a, &b, negated(twiddle_pairs(120 - 4 * k, _mm256_setr_epi32(7, 7, 6, 6, 5, 5, 4, 4))));
    exchange_pairs(&a, &b);
    butterfly_inverse(
        &a, &b, negated(twiddle_pairs(56 - 2 * k, _mm256_setr_epi32(7, 7, 7, 7, 6, 6, 6, 6))));
    exchange_halves(&a, &b);
    butterfly_inverse(&a, &b, negated(twiddle_of(31 - k)));
    store(w, a);
    store(w + 8, b);
}

// The inverse layers of span 16 and 32 in quarter s, held as in
// forward_layers_32_16: span 16 pairs r0 with r1 under twiddle 15 - 2s and
// r2 with r3 under twiddle 14 - 2s, and span 32 pairs r0 with r2 and r1
// with r3 under twiddle 7 - s, each negated.
static void inverse_layers_16_32(int32_t *w, unsigned s) {
    lanes r0 = load(w);
    lanes r1 = load(w + 16);
    lanes r2 = load(w + 32);
    lanes r3 = load(w + 48);
    butterfly_inverse(&r0, &r1, negated(twiddle_of(15 - 2 * s)));
    butterfly_inverse(&r2, &r3, negated(twiddle_of(14 - 2 * s)));
    butterfly_inverse(&r0, &r2, negated(twiddle_of(7 - s)));
    butterfly_inverse(&r1, &r3, negated(twiddle_of(7 - s)));
    store(w, r0);
    store(w + 16, r1);
    store(w + 32, r2);
    store(w + 48, r3);
}

// mld_poly_invntt_tomont's last multiply, by 41978 = 2^64 / 256 mod q, in
// each lane. 41978 * q^-1 mod 2^32 is 4286571514, -8395782 as an int32.
static inline lanes scaled(lanes x) {
    const lanes factor = _mm256_set1_epi32(41978);
    const lanes factor_qinv = factor_hold(_mm256_set1_epi32(-8395782));
    return montgomery_known(x, factor, factor_qinv, factor, factor_qinv);
}

// The inverse layers of span 64 and 128, held as in forward_layers_128_64,
// and the multiply by 41978: span 64 pairs r0 with r1 under twiddle 3 and
// r2 with r3 under twiddle 2, and span 128 pairs r0 with r2 and r1 with r3
// under twiddle 1, each negated.
static void inverse_layers_64_128(int32_t *w) {
    lanes r0 = load(w);
    lanes r1 = load(w + 64);
    lanes r2 = load(w + 128);
    lanes r3 = load(w + 192);
    butterfly_inverse(&r0, &r1, negated(twiddle_of(3)));
    butterfly_inverse(&r2, &r3, negated(twiddle_of(2)));
    butterfly_inverse(&r0, &r2, negated(twiddle_of(1)));
    butterfly_inverse(&r1, &r3, negated(twiddle_of(1)));
    store(w, scaled(r0));
    store(w + 64, scaled(r1));
    store(w + 128, scaled(r2));
    store(w + 192, scaled(r3));
}

// mld_poly_invntt_tomont: the reduction and the first four layers, then
// the layers of span 16 and 32, then the layers of span 64 and 128 and the
// multiply by 41978.
void mld_vector_invntt_tomont(mld_poly *p) {
    int32_t *w = p->coeffs;
    for (unsigned k = 0; k < MLD_N / 16; k++) {
        inverse_layers_1_to_8(w + (size_t)16 * k, k);
    }
    for (unsigned s = 0; s < 4; s++) {
        inverse_layers_16_32(w + (size_t)64 * s, s);
        inverse_layers_16_32(w + (size_t)64 * s + 8, s);
    }
    for (unsigned at = 0; at < 64; at += 8) {
        inverse_layers_64_128(w + at);
    }
    _mm256_zeroall();
}

// Each group of eight reads a, b and acc before it writes, so r or acc may
// be a or b.
void mld_vector_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i += 8) {
        lanes x = reduce32(load(a->coeffs + i));
        lanes y = reduce32(load(b->coeffs + i));
        store(r->coeffs + i, montgomery_multiply(x, y));
    }
    _mm256_zeroall();
}

void mld_vector_pointwise_acc(mld_poly *acc, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i += 8) {
        lanes x = reduce32(load(a->coeffs + i));
        lanes y = reduce32(load(b->coeffs + i));
        lanes sum = reduce32(load(acc->coeffs + i));
        store(acc->coeffs + i, _mm256_add_epi32(sum, montgomery_multiply(x, y)));
    }
    _mm256_zeroall();
}

// The round's lanes (MLD_VECTOR_ROUND). Each reads and writes a group of
// eight coefficients at a time, and each verdict and count is an OR or a
// sum of lanes, so no branch and no address depends on a coefficient.
void mld_vector_center(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i += 8) {
        store(p->coeffs + i, center(load(p->coeffs + i)));
    }
    _mm256_zeroall();
}

void mld_vector_freeze(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i += 8) {
        store(p->coeffs + i, freeze(load(p->coeffs + i)));
    }
    _mm256_zeroall();
}

uint32_t mld_vector_low_check(mld_poly *w, const mld_poly *cs2) {
    lanes reject = _mm256_setzero_si256();
    lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 8) {
        lanes r = freeze(_mm256_sub_epi32(load(w->coeffs + i), load(cs2->coeffs + i)));
        store(w->coeffs + i, r);
        (void)high_bits(r, &r0);
        reject = _mm256_or_si256(reject, at_least(r0, MLD_GAMMA2 - MLD_BETA));
    }
    uint32_t out = lanes_settled(lanes_or(reject));
    _mm256_zeroall();
    return out;
}

// VMOVMSKPS takes the sign of each lane of `same`, lane k to bit k, and the
// exclusive OR with 0xff gives the hint bits of the group's eight
// coefficients, in the order mlds_hint_row writes them. A lane of `same`
// plus 1 is the lane's hint, 0 or 1, which the count adds.
uint32_t mld_vector_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count) {
    const lanes one = _mm256_set1_epi32(1);
    lanes reject = _mm256_setzero_si256();
    lanes counted = _mm256_setzero_si256();
    lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 8) {
        lanes x = load(w->coeffs + i);
        lanes c = load(ct0->coeffs + i);
        reject = _mm256_or_si256(reject, at_least(c, MLD_GAMMA2));
        lanes before = high_bits(x, &r0);
        lanes after = high_bits(freeze(_mm256_add_epi32(x, c)), &r0);
        lanes same = _mm256_cmpeq_epi32(before, after);
        unsigned bits = (unsigned)_mm256_movemask_ps(_mm256_castsi256_ps(same)) ^ 0xffU;
        hints[i / 8] |= (uint8_t)bits;
        counted = _mm256_add_epi32(counted, _mm256_add_epi32(same, one));
    }
    *count += lanes_settled(lanes_sum(counted));
    uint32_t out = lanes_settled(lanes_or(reject));
    _mm256_zeroall();
    return out;
}

// Each step takes 32 coefficients to 16 bytes. VPACKUSDW and VPACKUSWB take
// the high bits, each 0 to 15, to bytes, in an order of 4-byte groups that
// VPERMD puts back. VPMADDUBSW then gives byte 2k plus 16 times byte 2k + 1
// in 16-bit lane k, and VPACKUSWB and VPERMQ take those to 16 bytes.
void mld_vector_w1(uint8_t w1[MLD_W1_BYTES], const mld_poly *w) {
    const lanes order = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
    lanes r0;
    for (unsigned i = 0; i < MLD_N; i += 32) {
        lanes f0 = high_bits(load(w->coeffs + i), &r0);
        lanes f1 = high_bits(load(w->coeffs + i + 8), &r0);
        lanes f2 = high_bits(load(w->coeffs + i + 16), &r0);
        lanes f3 = high_bits(load(w->coeffs + i + 24), &r0);
        f0 = _mm256_packus_epi16(_mm256_packus_epi32(f0, f1), _mm256_packus_epi32(f2, f3));
        f0 = _mm256_permutevar8x32_epi32(f0, order);
        f0 = _mm256_maddubs_epi16(f0, _mm256_set1_epi16(0x1001));
        f0 = _mm256_permute4x64_epi64(_mm256_packus_epi16(f0, f0), 0x08);
        _mm_storeu_si128((__m128i *)(void *)(w1 + i / 2), _mm256_castsi256_si128(f0));
    }
    _mm256_zeroall();
}

// Eight coefficients, 20 bytes, a step. The low half of `bytes` holds bytes
// 0 to 15 of the step, and the high half bytes 4 to 19, so no load reads
// past in[MLD_Z_BYTES - 1]. VPSHUFB writes the three bytes of coefficient k
// into lane k, the first byte low, and VPSRLVD shifts an odd lane by 4.
void mld_vector_unpack_mask(mld_poly *p, const uint8_t in[MLD_Z_BYTES]) {
    const lanes order = _mm256_setr_epi8(0, 1, 2, -1, 2, 3, 4, -1, 5, 6, 7, -1, 7, 8, 9, -1, 6, 7,
                                         8, -1, 8, 9, 10, -1, 11, 12, 13, -1, 13, 14, 15, -1);
    const lanes shifts = _mm256_setr_epi32(0, 4, 0, 4, 0, 4, 0, 4);
    for (unsigned g = 0; g < MLD_N / 8; g++) {
        const uint8_t *at = in + (size_t)20 * g;
        __m128i first = _mm_loadu_si128((const __m128i *)(const void *)at);
        __m128i second = _mm_loadu_si128((const __m128i *)(const void *)(at + 4));
        lanes bytes = _mm256_shuffle_epi8(
            _mm256_inserti128_si256(_mm256_castsi128_si256(first), second, 1), order);
        lanes v = _mm256_and_si256(_mm256_srlv_epi32(bytes, shifts), _mm256_set1_epi32(0xfffff));
        store(p->coeffs + (size_t)8 * g, _mm256_sub_epi32(_mm256_set1_epi32(MLD_GAMMA1), v));
    }
    _mm256_zeroall();
}

#include "mldsa_eta_avx2.h"

void mld_vector_eta_coefficients(mld_poly *p, uint16_t entries[MLD_VECTOR_ETA_ROOM]) {
    eta_coefficients_lanes(p, entries);
    _mm256_zeroall();
}

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

// After the pop, so the entries are SSE2's (mldsa_eta_sse2.h).
#include "mldsa_eta_sse2.h"

uint32_t mld_vector_eta_entries(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    return eta_entries_sse2(entries, stream, bytes);
}

// After the pop as well: the sixteen lanes' entries carry the target attribute of AVX-512F
// alone (docs/decisions.md 318).
#include "mldsa_avx512_lanes.h"

#endif // __ARM_NEON

#endif // MLD_VECTOR
