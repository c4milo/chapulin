// A host object's ML-DSA-87 NTT arithmetic: mldsa_poly.c's forward and
// inverse transforms and its two products in the NTT domain on 32-bit
// lanes, four to a NEON register on arm64 (docs/decisions.md 172) and
// eight to an AVX2 register on x86-64 (docs/decisions.md 174). mldsa.c
// calls them in place of mld_poly_ntt, mld_poly_invntt_tomont,
// mld_poly_pointwise and mld_poly_row, and the signer calls them
// through mldsa_sign_poly.h's dispatchers, each for a session whose
// ch_cfg.cpu mld_vector_runs takes. mldsa_poly.c's and mldsa_sign_poly.c's
// loops stay the references and a device object's path:
// bin/mldsa_vector_equiv_test compares the lanes with both.
//
// Each lane computes the value the loops compute for its coefficient: the
// same reductions, to the same int32 result, for every input the loop
// takes. That is every int32 input, but for the inverse NTT's bound and the
// row sums' (mldsa_poly.h). mldsa_vector.c shows why each lane formula is
// exact.
//
// It has no branch on a coefficient and no address computed from one. The
// loop indices, which are public, alone choose which coefficients and
// which twiddle factors a step reads. Its multiplies are 32 bits by 32,
// wider than ct.h's pieces, so the signer runs it only under the multiply
// bit, the caller's statement about every widening multiply the session
// runs. On x86-64 each entry ends with VZEROALL, which writes zero to ymm0
// to ymm15, because the signer's lanes hold secrets there.
#ifndef CH_MLDSA_VECTOR_H
#define CH_MLDSA_VECTOR_H

#include <stddef.h>
#include <stdint.h>

#include "cpu_cfg.h"
#include "mldsa_avx512.h"
#include "mldsa_poly.h"

// MLD_VECTOR is 1 where the object holds the lanes: a host object
// (-DCH_CPU_RUNTIME, cpu_cfg.h) for arm64 or x86-64. It is 0 in every
// other object, so a caller tests it and mld_vector_runs, and never an
// architecture macro.
#if defined(CH_CPU_RUNTIME) && (defined(__ARM_NEON) || defined(__x86_64__))
#define MLD_VECTOR 1
#else
#define MLD_VECTOR 0
#endif

// Whether a call runs the lanes for a session whose ch_cfg.cpu is cpu.
// secret is 1 for the signer, whose operands are s1, s2, t0, y and c, and
// 0 for the verifier, whose operands are public.
//
//   - The signer needs CH_CPU_CONSTANT_TIME_MULTIPLY: the lanes' 32x32
//     products are wider than ct.h's pieces.
//   - On x86-64 both need CH_CPU_AVX2, because AVX2 is not on every x86-64
//     CPU. Every arm64 CPU has NEON, so there the verifier needs no bit.
//
// cpu is the caller's description and not a secret. A call that holds no
// cpu passes 0, which names no lanes on x86-64.
static inline int mld_vector_runs(uint32_t cpu, int secret) {
#if MLD_VECTOR
    uint32_t need = secret ? CH_CPU_CONSTANT_TIME_MULTIPLY : 0;
#ifdef __x86_64__
    need |= CH_CPU_AVX2;
#endif
    return (cpu & need) == need;
#else
    (void)cpu;
    (void)secret;
    return 0;
#endif
}

#if MLD_VECTOR

// mld_poly_ntt's transform of p, the reduction at its start included.
void mld_vector_ntt(mld_poly *p);

// mld_poly_invntt_tomont's transform of p, with its bound on each input
// and the multiply by MLD_INVNTT_FACTOR at its end.
void mld_vector_invntt_tomont(mld_poly *p);

// mld_poly_pointwise's product of a and b into r. r may be a or b.
void mld_vector_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b);

// mld_poly_row's sums, under its bounds and its flags, on 64-bit lanes: two to a NEON register
// and four to an AVX2 register, each product on SMULL and SMLAL or on VPMULDQ, and each sum's
// one reduction on 64-bit lanes (mldsa_row_neon.h, mldsa_row_avx2.h, docs/decisions.md 349).
void mld_vector_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags);

// mlds_poly_product_plus's first loop: mlds_mul_plus on each coefficient, into r. r may be any
// of the three.
void mld_vector_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend);

// The five calls the callers make where mld_vector_runs holds. On x86-64 each runs
// mldsa_avx512.c's sixteen lanes where cpu also holds CH_CPU_AVX512, and mldsa_vector.c's eight
// lanes otherwise (docs/decisions.md 318). On arm64 each runs mldsa_vector.c. The bit states
// presence alone, as CH_CPU_AVX2 does: the signer's 32x32 products stay under the multiply
// bit, which mld_vector_runs requires. One branch per call, on cpu, which is not secret.
static inline int mld_lanes_avx512(uint32_t cpu) {
#ifdef __x86_64__
    return (cpu & CH_CPU_AVX512) != 0;
#else
    (void)cpu;
    return 0;
#endif
}

static inline void mld_lanes_ntt(uint32_t cpu, mld_poly *p) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        mld_avx512_ntt(p);
        return;
    }
#endif
    (void)cpu;
    mld_vector_ntt(p);
}

static inline void mld_lanes_invntt_tomont(uint32_t cpu, mld_poly *p) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        mld_avx512_invntt_tomont(p);
        return;
    }
#endif
    (void)cpu;
    mld_vector_invntt_tomont(p);
}

static inline void mld_lanes_pointwise(uint32_t cpu, mld_poly *r, const mld_poly *a,
                                       const mld_poly *b) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        mld_avx512_pointwise(r, a, b);
        return;
    }
#endif
    (void)cpu;
    mld_vector_pointwise(r, a, b);
}

static inline void mld_lanes_row(uint32_t cpu, mld_poly *r, mld_row_sums *sum, const mld_poly *a,
                                 const mld_poly *b, unsigned count, unsigned flags) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        mld_avx512_row(r, sum, a, b, count, flags);
        return;
    }
#endif
    (void)cpu;
    mld_vector_row(r, sum, a, b, count, flags);
}

static inline void mld_lanes_product_plus(uint32_t cpu, mld_poly *r, const mld_poly *a,
                                          const mld_poly *b, const mld_poly *addend) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        mld_avx512_product_plus(r, a, b, addend);
        return;
    }
#endif
    (void)cpu;
    mld_vector_product_plus(r, a, b, addend);
}

#endif // MLD_VECTOR

// MLD_VECTOR_ROUND is 1 where the object holds the round's lanes below: a
// host object, on AVX2 on x86-64 (docs/decisions.md 317) and on NEON on
// arm64 (docs/decisions.md 322). Each call computes, in each lane, the
// value the signer's scalar loop computes for its coefficient
// (mldsa_sign_poly.h, mldsa_sign_pack.h), so its output equals the loop's.
// The freeze multiplies as reduce32 does, and the other steps add,
// subtract, shift, compare and mask. The signer calls them where its
// products run on the lanes, so for a session whose ch_cfg.cpu
// mld_vector_runs takes with secret 1. Each AVX2 call ends with VZEROALL,
// because its lanes hold w, c s2, c t0 or y.
#if MLD_VECTOR
#define MLD_VECTOR_ROUND 1
#else
#define MLD_VECTOR_ROUND 0
#endif

#if MLD_VECTOR_ROUND

// mlds_center on each coefficient of p.
void mld_vector_center(mld_poly *p);

// mlds_freeze on each coefficient of p.
void mld_vector_freeze(mld_poly *p);

// mld_vector_invntt_tomont, then mld_vector_center or mld_vector_freeze, in
// one call whose last pass writes each coefficient centered or frozen. An
// arm64 host object defines them, and mld_lanes_invntt_center and
// mld_lanes_invntt_freeze below call them there (docs/decisions.md 352).
void mld_vector_invntt_center(mld_poly *p);
void mld_vector_invntt_freeze(mld_poly *p);

// The first loop of mlds_hint_row: w = mlds_freeze(w - cs2) for each
// coefficient, for w in [0, q) and cs2 in [-(q - 1) / 2, (q - 1) / 2].
// Returns 1 when the low bits of a new coefficient reach gamma2 - beta in
// absolute value, and 0 otherwise.
uint32_t mld_vector_low_check(mld_poly *w, const mld_poly *cs2);

// The second loop of mlds_hint_row, for w in [0, q) and ct0 in
// [-(q - 1) / 2, (q - 1) / 2]: sets bit n % 8 of hints[n / 8] where the
// high bits of w[n] and of mlds_freeze(w[n] + ct0[n]) differ, and adds the
// count of those bits to *count. Returns 1 when a coefficient of ct0
// reaches gamma2 in absolute value, and 0 otherwise.
uint32_t mld_vector_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count);

// w1Encode of w (FIPS 204 Algorithm 28), for w in [0, q): the high bits
// of each coefficient, mlds_decompose's r1, at 4 bits a coefficient, as
// mlds_pack writes them.
void mld_vector_w1(uint8_t w1[MLD_W1_BYTES], const mld_poly *w);

// mlds_unpack(p, in, 20, MLD_GAMMA1): gamma1 minus each 20-bit value of in.
void mld_vector_unpack_mask(mld_poly *p, const uint8_t in[MLD_Z_BYTES]);

// mld_poly_use_hint's w1Encode of w, for a list of hint_count positions in increasing order. An
// arm64 host object defines it, and mld_lanes_use_hint below calls it there (docs/decisions.md
// 355).
void mld_vector_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                         size_t hint_count);

// The three calls above that the signer makes through cpu. On x86-64 each runs mldsa_avx512.h's
// sixteen lanes where cpu also holds CH_CPU_AVX512, as mld_lanes_ntt does, and the call above
// otherwise (docs/decisions.md 329). One branch per call, on cpu, which is not secret.
static inline void mld_round_center(uint32_t cpu, mld_poly *p) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        mld_avx512_center(p);
        return;
    }
#endif
    (void)cpu;
    mld_vector_center(p);
}

static inline uint32_t mld_round_low_check(uint32_t cpu, mld_poly *w, const mld_poly *cs2) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        return mld_avx512_low_check(w, cs2);
    }
#endif
    (void)cpu;
    return mld_vector_low_check(w, cs2);
}

static inline uint32_t mld_round_hints(uint32_t cpu, const mld_poly *w, const mld_poly *ct0,
                                       uint8_t hints[MLD_N / 8], uint32_t *count) {
#ifdef __x86_64__
    if (mld_lanes_avx512(cpu)) {
        return mld_avx512_hints(w, ct0, hints, count);
    }
#endif
    (void)cpu;
    return mld_vector_hints(w, ct0, hints, count);
}

// mld_lanes_invntt_tomont, then mld_round_center: on x86-64 the two calls,
// and on arm64 the one call whose last pass centers each coefficient as it
// stores it (docs/decisions.md 352). The branch is on the target alone.
static inline void mld_lanes_invntt_center(uint32_t cpu, mld_poly *p) {
#ifdef __x86_64__
    mld_lanes_invntt_tomont(cpu, p);
    mld_round_center(cpu, p);
#else
    (void)cpu;
    mld_vector_invntt_center(p);
#endif
}

// mld_lanes_invntt_tomont, then mld_vector_freeze, the same way.
static inline void mld_lanes_invntt_freeze(uint32_t cpu, mld_poly *p) {
#ifdef __x86_64__
    mld_lanes_invntt_tomont(cpu, p);
    mld_vector_freeze(p);
#else
    (void)cpu;
    mld_vector_invntt_freeze(p);
#endif
}

#endif // MLD_VECTOR_ROUND

// mld_poly_use_hint for a verification under cpu, where mld_vector_runs takes cpu for public
// operands: on x86-64 mldsa_avx512.h's sixteen lanes where cpu holds CH_CPU_AVX512
// (docs/decisions.md 329), and on arm64 mld_vector_use_hint, which runs in every session there
// (docs/decisions.md 355). mldsa_poly.c's loop runs otherwise. The list's positions increase, as
// mld_poly_use_hint requires: mldsa.c checks them before the call.
static inline void mld_lanes_use_hint(uint32_t cpu, uint8_t out[MLD_W1_BYTES], const mld_poly *w,
                                      const uint8_t *hints, size_t hint_count) {
#if MLD_VECTOR && defined(__x86_64__)
    if (mld_vector_runs(cpu, 0) && mld_lanes_avx512(cpu)) {
        mld_avx512_use_hint(out, w, hints, hint_count);
        return;
    }
#elif MLD_VECTOR_ROUND
    if (mld_vector_runs(cpu, 0)) {
        mld_vector_use_hint(out, w, hints, hint_count);
        return;
    }
#endif
    (void)cpu;
    mld_poly_use_hint(out, w, hints, hint_count);
}

// MLD_VECTOR_ETA is 1 where the object holds mld_vector_eta_entries: a
// host object, on NEON for arm64 and on SSE2 for x86-64 (docs/decisions.md
// 313 and 317). Its lanes compare, add, subtract and shift, and multiply
// nothing, and every CPU of the architecture has them, so no ch_cfg.cpu bit
// picks them, as mlkem_vector.c's noise runs. On x86-64 a session whose
// value holds CH_CPU_AVX2 runs mld_vector_eta_entries_avx2 in their place,
// the same steps on 256-bit lanes, and every other session runs SSE2
// (docs/decisions.md 336).
#if MLD_VECTOR
#define MLD_VECTOR_ETA 1
#else
#define MLD_VECTOR_ETA 0
#endif

#if MLD_VECTOR_ETA

// mlds_eta_entries's entries for the first `bytes` bytes of stream, a
// multiple of 8, from a count of 0: entries[2i] and entries[2i + 1] for
// the low and the high half-byte of stream[i]. Returns the count of
// half-bytes of 15 among them.
uint32_t mld_vector_eta_entries(uint16_t *entries, const uint8_t *stream, size_t bytes);

#ifdef __x86_64__
// mld_vector_eta_entries on AVX2, 16 bytes a step, for bytes a multiple of 16
// (docs/decisions.md 336). It writes the same entries and returns the same count, and it writes
// zero to ymm0 to ymm15 before it returns.
//
// Requires: a CPU with AVX2. The caller tests mld_vector_eta_passes_run first; on a CPU without
// AVX2 the first instruction faults.
uint32_t mld_vector_eta_entries_avx2(uint16_t *entries, const uint8_t *stream, size_t bytes);
#endif

#endif // MLD_VECTOR_ETA

// MLD_VECTOR_ETA_PASSES is 1 in a host object, which holds
// mld_vector_eta_coefficients: the passes of RejBoundedPoly that
// mldsa_sign_pack.c's eta_compact runs, and its read-out, on AVX2 for a
// session whose ch_cfg.cpu holds CH_CPU_AVX2 (docs/decisions.md 319), and
// on NEON for every session (docs/decisions.md 321).
#if MLD_VECTOR_ETA
#define MLD_VECTOR_ETA_PASSES 1
#else
#define MLD_VECTOR_ETA_PASSES 0
#endif

#if MLD_VECTOR_ETA_PASSES

// The form of the array mld_vector_eta_coefficients takes, which is
// mldsa_sign_pack.c's padded form: MLD_VECTOR_ETA_ROOM 16-bit entries, of
// which the first MLD_VECTOR_ETA_HALVES are mlds_eta_entries's entries and
// the rest are 0. An entry holds a code in its 3 low bits and its move
// from bit MLD_VECTOR_ETA_MOVE_AT up. The passes run over the first
// MLD_VECTOR_ETA_SPAN positions, and the first MLD_VECTOR_ETA_WIDE_PASSES
// of them on 16-bit entries. mldsa_sign_pack.c asserts each value.
#define MLD_VECTOR_ETA_HALVES 962U
#define MLD_VECTOR_ETA_SPAN 976U
#define MLD_VECTOR_ETA_ROOM 992U
#define MLD_VECTOR_ETA_MOVE_AT 3U
#define MLD_VECTOR_ETA_WIDE_PASSES 5U

// Whether a session runs mld_vector_eta_coefficients: on x86-64 a session
// whose value holds CH_CPU_AVX2, and on arm64 every session, whose value
// holds CH_CPU_PROBED. A call without the _cpu suffix passes 0 and runs
// eta_compact, the reference. The NEON lanes multiply nothing, so no bit
// states a timing for them.
static inline int mld_vector_eta_passes_run(uint32_t cpu) {
#ifdef __x86_64__
    return (cpu & CH_CPU_AVX2) != 0;
#else
    return (cpu & CH_CPU_PROBED) != 0;
#endif
}

// mlds_eta_entries's entries for a session whose ch_cfg.cpu is cpu, for bytes a multiple of 16:
// on x86-64 mld_vector_eta_entries_avx2 where mld_vector_eta_passes_run takes cpu, and
// mld_vector_eta_entries otherwise. One branch, on cpu, which is not secret.
static inline uint32_t mld_lanes_eta_entries(uint32_t cpu, uint16_t *entries, const uint8_t *stream,
                                             size_t bytes) {
#ifdef __x86_64__
    if (mld_vector_eta_passes_run(cpu)) {
        return mld_vector_eta_entries_avx2(entries, stream, bytes);
    }
#endif
    (void)cpu;
    return mld_vector_eta_entries(entries, stream, bytes);
}

// The coefficients mlds_eta_from_stream writes for the entries of that
// form, into p. The call overwrites the entries, and the caller wipes
// them. On x86-64 it writes zero to ymm0 to ymm15 before it returns.
//
// Requires: on x86-64, a CPU with AVX2. The caller tests
// mld_vector_eta_passes_run first; on a CPU without AVX2 the first
// instruction faults.
void mld_vector_eta_coefficients(mld_poly *p, uint16_t entries[MLD_VECTOR_ETA_ROOM]);

#endif // MLD_VECTOR_ETA_PASSES

#endif
