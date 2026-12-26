// Z_q arithmetic and the ring R_q = Z_q[X]/(X^256 + 1) for ML-DSA-87, at
// q = 8380417 (FIPS 204 sections 7.4 to 7.6). Private to mldsa.c and
// mldsa_poly.c.
//
// A polynomial is 256 int32_t coefficients. Every function below takes
// every int32_t value in every coefficient: each one reduces its inputs
// before it adds or multiplies them, so no input makes it overflow. The
// CBMC harnesses prove that on all of int32_t (docs/verification.md). The
// three sums of a row of A are the exception: they take an entry of A and
// a transform's output under the bounds of mld_mul_bounded, and reduce
// nothing first (docs/decisions.md 154 as amended). The inverse NTT is the
// other: it takes a sum's output, under MLD_INVERSE_MAX (docs/decisions.md
// 353). The harnesses prove them under those bounds, and the callers'
// harnesses prove the callers pass them.
//
// The arithmetic is a multiply and a shift, never a divide, and it runs
// on public values alone. The coefficient functions sit in this header,
// so that a harness can replace each one with its contract
// (proof/mldsa_stubs.h).
#ifndef CH_MLDSA_POLY_H
#define CH_MLDSA_POLY_H

#include <stddef.h>
#include <stdint.h>

#include "sha3.h"

#define MLD_N 256
#define MLD_Q 8380417
#define MLD_QINV 58728449U                 // q^-1 mod 2^32
#define MLD_D 13                           // the bits t0 drops from t (FIPS 204 Table 1)
#define MLD_K 8                            // rows of A
#define MLD_L 7                            // columns of A
#define MLD_ENTRIES (MLD_K * MLD_L)        // entries of A
#define MLD_TAU 60                         // the nonzero coefficients of c
#define MLD_BETA 120                       // tau * eta
#define MLD_GAMMA1 (1 << 19)               // the range of z
#define MLD_GAMMA2 ((MLD_Q - 1) / 32)      // the low-order rounding range, 261888
#define MLD_OMEGA 75                       // the most hints a signature carries
#define MLD_RHO_BYTES 32                   // the seed of A at the head of pk
#define MLD_T1_BYTES 320                   // one t1 polynomial at 10 bits a coefficient
#define MLD_Z_BYTES 640                    // one z polynomial at 20 bits a coefficient
#define MLD_W1_BYTES 128                   // one w1 polynomial at 4 bits a coefficient
#define MLD_HINT_BYTES (MLD_OMEGA + MLD_K) // the hint encoding at the end of sig
// The SHAKE128 blocks RejNTTPoly reads for one entry of A: 336 three-byte
// groups. Fewer than 256 of them fall under q with a probability below
// 2^-546. At that bound the sampler stops and verification fails
// (docs/decisions.md 154).
#define MLD_SAMPLE_BLOCKS 6
#define MLD_SAMPLE_BLOCK_GROUPS 56 // 168 bytes a block, three to a group
// The SHAKE256 bytes SampleInBall reads: the 8 sign bytes and 264 index
// bytes, two blocks. The 60 positions need more than 264 index bytes with a
// probability below 2^-347. At that bound the sampler stops and
// verification fails.
#define MLD_BALL_BYTES 272

typedef struct {
    int32_t coeffs[MLD_N];
} mld_poly;

// A value congruent to a mod q, with |result| <= 6291200, for every int32_t
// a: a minus round(a / 2^23) times q.
static inline int32_t mld_reduce32(int32_t a) {
    int32_t t = (int32_t)(((int64_t)a + (1 << 22)) >> 23);
    return (int32_t)((int64_t)a - (int64_t)t * MLD_Q);
}

// a * 2^-32 mod q, for |a| below 2^62 (FIPS 204 Appendix A). t is the low
// 32 bits of a * q^-1, so a - t * q is a multiple of 2^32. For |a| at most
// 2^31 * q the result is under q in absolute value.
static inline int32_t mld_montgomery_reduce(int64_t a) {
    int32_t t = (int32_t)(uint32_t)((uint64_t)a * MLD_QINV);
    return (int32_t)((a - (int64_t)t * MLD_Q) >> 32);
}

// a * zeta mod q by Barrett's method, for a twiddle factor zeta and its twisted value
// zeta_twisted, the even integer nearest zeta * 2^32 / q: a * zeta - t * q, with t =
// round(a * zeta_twisted / 2^32), rounded half up as NEON's SQRDMULH rounds. For |zeta| <=
// (q - 1) / 2, the bound every entry of MLD_ZETAS and the inverse transform's factors meet, and
// every int32_t a, the result is congruent to a * zeta and under q in absolute value:
// zeta_twisted * q is within q of zeta * 2^32, so a * zeta_twisted / 2^32 is within 1/2 of
// a * zeta / q, and t within 1 of it. spec/lean/Spec/MlDsaBarrett.lean proves both. So a * zeta
// and t * q need their low 32 bits alone, and t is the high half of a sum, which a 32-bit core
// takes with no shift (docs/decisions.md 360).
static inline int32_t mld_barrett_mul(int32_t a, int32_t zeta, int32_t zeta_twisted) {
    int32_t t = (int32_t)(((int64_t)a * zeta_twisted + ((int64_t)1 << 31)) >> 32);
    return (int32_t)((uint32_t)a * (uint32_t)zeta - (uint32_t)t * (uint32_t)MLD_Q);
}

// a * b * 2^-32 mod q, under q in absolute value, for every int32_t a and
// b: each operand is reduced first, so the product is under 6291200^2.
static inline int32_t mld_mul_reduced(int32_t a, int32_t b) {
    return mld_montgomery_reduce((int64_t)mld_reduce32(a) * mld_reduce32(b));
}

// The bound on b of the functions below with bounds, in absolute value: 2^27 - 1. mld_poly_ntt
// writes under 6291200 + 8q, and the bound leaves space above that, so that
// proof/mldsa_stubs.h's power-of-two contracts prove the transform meets it. Those functions
// take a transform's output for b, and an entry of A, or another value under q, for a
// (docs/decisions.md 154 as amended).
#define MLD_NTT_MAX ((1 << 27) - 1)

// a * b * 2^-32 mod q, under q in absolute value, for a in (-q, q) and |b| at most
// MLD_NTT_MAX: the product is under q * 2^27, below 2^50 and so below 2^31 * q, and no operand
// is reduced.
static inline int32_t mld_mul_bounded(int32_t a, int32_t b) {
    return mld_montgomery_reduce((int64_t)a * b);
}

// One product of a row's sum, a * b, for the operands mld_mul_bounded takes: under
// q * MLD_NTT_MAX, below 2^50, in absolute value.
static inline int64_t mld_row_product(int32_t a, int32_t b) {
    return (int64_t)a * b;
}

// The products of one row's sum at most: the verifier's row of w, A[i] o NTT(z) - NTT(c) o
// NTT(t1[i] * 2^d), adds MLD_L products of A and one of -NTT(c), which mld_poly_negate
// reduces under q (docs/decisions.md 349 as amended). The signer's rows hold MLD_L.
#define MLD_ROW_PRODUCTS (MLD_L + 1)
_Static_assert(((int64_t)MLD_ROW_PRODUCTS << 50) <= ((int64_t)1 << 31) * MLD_Q,
               "a row's sum of products under 2^50 each is under 2^31 * q");

// The one reduction of a row's sum: sum * 2^-32 mod q. A row holds at most MLD_ROW_PRODUCTS
// products of mld_row_product, so |sum| is under MLD_ROW_PRODUCTS * 2^50, below 2^31 * q, and
// the result is under q in absolute value.
static inline int32_t mld_row_reduce(int64_t sum) {
    return mld_montgomery_reduce(sum);
}

// A row's sums of products before their reduction, one for each coefficient.
typedef struct {
    int64_t coeffs[MLD_N];
} mld_row_sums;

// The flags of mld_poly_row, which say where a row's sum starts and ends.
#define MLD_ROW_FIRST 1U // the sum starts at 0, and the call does not read sum
#define MLD_ROW_LAST 2U  // the call reduces the sum into r, and does not write sum

// FIPS 204 Algorithm 40, UseHint, at gamma2 = (q - 1) / 32: the high bits
// r1 of w mod q, moved one step around 0..15 when hint is 1. r1 comes from
// Algorithm 36, Decompose, as a multiply and a shift: (r + 127) >> 7 is
// ceil(r / 128), and times 1025 / 2^22 it rounds to r / (2 * gamma2). At
// r1 = 16, the case r - r0 = q - 1, the mask gives 0, and r0 goes below 0.
// Returns a value in 0..15 for every int32_t w.
static inline uint32_t mld_use_hint_coefficient(int32_t w, uint32_t hint) {
    int32_t r = mld_reduce32(w);
    r += (r >> 31) & MLD_Q;
    int32_t r1 = (r + 127) >> 7;
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
    int32_t r0 = r - r1 * 2 * MLD_GAMMA2;
    r0 -= (((MLD_Q - 1) / 2 - r0) >> 31) & MLD_Q;
    if (hint == 0) {
        return (uint32_t)r1;
    }
    if (r0 > 0) {
        return (uint32_t)(r1 + 1) & 15U;
    }
    return (uint32_t)(r1 - 1) & 15U;
}

// FIPS 204 Algorithm 41, NTT. The coefficients are reduced first, and the
// output stays under 2^27 in absolute value.
void mld_poly_ntt(mld_poly *p);

// The bound on each input coefficient of the inverse NTT: each lies in [-MLD_INVERSE_MAX - 1,
// MLD_INVERSE_MAX], the 24-bit signed values. Each caller passes the output of a product, of a
// row's sums or of mld_poly_reduce, each under q, which lies below 2^23 (docs/decisions.md 154 as
// amended). A sum of the inverse NTT doubles its bound each layer, so after eight it holds 256
// inputs and lies in [-2^31, 2^31 - 256]. At 2^23 one more sum passes 2^31 - 1. The bound is a
// power of two, as proof/mldsa_stubs.h writes each bound, so the stubs' outputs meet it.
#define MLD_INVERSE_MAX ((1 << 23) - 1)
_Static_assert(256LL * MLD_INVERSE_MAX <= INT32_MAX && 256LL * (-MLD_INVERSE_MAX - 1) >= INT32_MIN,
               "eight layers of sums of the inverse NTT fit int32_t");
_Static_assert(256LL * (MLD_INVERSE_MAX + 1) > INT32_MAX,
               "MLD_INVERSE_MAX is the last input whose eight layers of sums fit int32_t");
_Static_assert(MLD_Q - 1 <= MLD_INVERSE_MAX, "every value under q meets the inverse NTT's bound");

// FIPS 204 Algorithm 42, NTT^-1, times 2^32: the factor that cancels the
// 2^-32 each product below leaves. Requires each coefficient within
// MLD_INVERSE_MAX's bound, and reduces none first. The output is under q
// in absolute value.
void mld_poly_invntt_tomont(mld_poly *p);

// r = a o b * 2^-32, the product in the NTT domain (FIPS 204 Algorithm 45,
// MultiplyNTT). r may be a or b.
void mld_poly_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b);

// acc = acc + a o b * 2^-32 on mld_mul_bounded, with no reduction: a device object's sum over
// a row of w (docs/decisions.md 154 and 349 as amended). Requires every coefficient of a in
// (-q, q), of b at most MLD_NTT_MAX and of acc under (MLD_ROW_PRODUCTS - 1) q in absolute value.
// Each sum is then under MLD_ROW_PRODUCTS q, 8q. acc may be a or b where its coefficients meet
// both bounds.
void mld_poly_pointwise_acc(mld_poly *acc, const mld_poly *a, const mld_poly *b);

// The sum of a row of A times a vector in the NTT domain, with one reduction for each
// coefficient (docs/decisions.md 349 as amended). For each n, s is 0 under MLD_ROW_FIRST and
// sum[n] otherwise, plus a[k][n] * b[k][n] for each k below count, on mld_row_product. Under
// MLD_ROW_LAST, r[n] = mld_row_reduce(s), and otherwise sum[n] = s. Requires count from 1 to
// MLD_ROW_PRODUCTS, the bounds of mld_mul_bounded on every coefficient of a[k] and of b[k], and
// at most MLD_ROW_PRODUCTS products of a row across its calls. A call with MLD_ROW_FIRST and
// MLD_ROW_LAST reads and writes no sum, and sum may be NULL. r may be any a[k] or b[k].
void mld_poly_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                  unsigned count, unsigned flags);

// p = p mod q, each coefficient at most 6291200 in absolute value for every int32_t input, within
// MLD_INVERSE_MAX's bound: a device object's row of w, before its inverse NTT.
void mld_poly_reduce(mld_poly *p);

// p = -p mod q, each coefficient at most 6291200 in absolute value, under q, for every int32_t
// input: -NTT(c), the operand a of the verifier's product with NTT(t1 * 2^d), which a row's sum
// adds (docs/decisions.md 349 as amended).
void mld_poly_negate(mld_poly *p);

// One polynomial of pkDecode's t1 (FIPS 204 Algorithm 23, SimpleBitUnpack
// at 10 bits), times 2^d: each coefficient is in 0..2^23 - 2^13.
void mld_poly_unpack_t1_shifted(mld_poly *p, const uint8_t in[MLD_T1_BYTES]);

// One polynomial of sigDecode's z (FIPS 204 Algorithm 27, BitUnpack with
// a = gamma1 - 1 and b = gamma1). Returns 1 when every coefficient is under
// gamma1 - beta in absolute value, and 0 otherwise.
int mld_poly_unpack_z(mld_poly *p, const uint8_t in[MLD_Z_BYTES]);

// w1Encode of one row (FIPS 204 Algorithm 28): UseHint on each coefficient
// of w, packed at 4 bits. The hints are hint_count coefficient positions at
// hints, in increasing order, as HintBitUnpack reads them.
void mld_poly_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                       size_t hint_count);

// shake_absorb and shake_squeeze for a session whose ch_cfg.cpu is cpu. In
// a host object they take the session's value, so that
// CH_CPU_CONSTANT_TIME_SHA3 runs the permutation on sha3_hw.c (sha3.h).
// Every other object holds sha3.c alone, and cpu picks nothing. A call
// that holds no cpu passes 0, which names no instruction.
static inline void mld_absorb(uint32_t cpu, shake *s, const uint8_t *in, size_t n) {
#ifdef CH_CPU_RUNTIME
    shake_absorb_cpu(cpu, s, in, n);
#else
    (void)cpu;
    shake_absorb(s, in, n);
#endif
}

static inline void mld_squeeze(uint32_t cpu, shake *s, uint8_t *out, size_t n) {
#ifdef CH_CPU_RUNTIME
    shake_squeeze_cpu(cpu, s, out, n);
#else
    (void)cpu;
    shake_squeeze(s, out, n);
#endif
}

// FIPS 204 Algorithm 30, RejNTTPoly, for entry A[r][s]: SHAKE128(rho || s ||
// r). Returns 1 when MLD_SAMPLE_BLOCKS blocks give all 256 coefficients,
// and 0 otherwise. mld_sample_ntt_cpu is the same, with the hash on the
// session's cpu value; mld_sample_ntt passes 0. In an arm64 host object
// each block goes through mld_sample_groups_neon.
int mld_sample_ntt(mld_poly *p, const uint8_t rho[MLD_RHO_BYTES], uint8_t s, uint8_t r);
int mld_sample_ntt_cpu(uint32_t cpu, mld_poly *p, const uint8_t rho[MLD_RHO_BYTES], uint8_t s,
                       uint8_t r);

// The row and the column of the entry of A after A[*i][*j] in row order (MLD_ENTRIES): the next
// column, or the first column of the next row after the last. A sampler of several entries steps
// its streams' indices with it, so that a group may cross from one row into the next
// (docs/decisions.md 354). The indices are public.
static inline void mld_next_entry(unsigned *i, unsigned *j) {
    *j += 1;
    if (*j == MLD_L) {
        *j = 0;
        *i += 1;
    }
}

// The entries of the group of width entries that starts at entry at of A in row order, a
// multiple of width: width, or the entries left where A's last group is short
// (docs/decisions.md 354). The callers pass a constant width, MLD_WIDE_ENTRIES, and the call
// folds: on x86-64 a group is a row, so every group is whole and the count is the constant 7. On
// arm64 a group holds three entries, and A's last group two.
static inline unsigned mld_group_count(unsigned at, unsigned width) {
    unsigned left = MLD_ENTRIES - at;
    return MLD_ENTRIES % width == 0 || left >= width ? width : left;
}

// The entries of a group, count of them, that a row takes from column first on: count, or the
// entries left in the row where fewer are left. Where width divides MLD_L no group leaves its
// row, so the call gives count, which folds to width. A loop over a row's groups then steps by
// a constant on x86-64, as it did before groups crossed rows on arm64 (docs/decisions.md 354).
static inline unsigned mld_group_take(unsigned first, unsigned count, unsigned width) {
    if (MLD_L % width == 0) {
        return count;
    }
    return MLD_L - first < count ? MLD_L - first : count;
}

// Moves A[*row][*column] into the next row when *column has passed the row's last column, for
// an entry of a group of width entries whose column is the group's first column plus an offset
// under width. Where width divides MLD_L no group leaves its row, so the call does nothing and
// folds away (docs/decisions.md 354).
static inline void mld_group_place(unsigned *row, unsigned *column, unsigned width) {
    if (MLD_L % width != 0 && *column >= MLD_L) {
        *column -= MLD_L;
        *row += 1;
    }
}

// RejNTTPoly's step over groups three-byte groups at buf (FIPS 204
// Algorithm 14, CoeffFromThreeBytes): each group whose 23-bit value is
// under q becomes coefficient j of p, then j + 1, until p holds 256.
// Returns how many p then holds, for a j from 0 to 256 on entry.
unsigned mld_sample_groups(mld_poly *p, unsigned j, const uint8_t *buf, size_t groups);

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
// mld_sample_groups's step on NEON, with the same result and the same coefficients, in every
// session of an arm64 host object (docs/decisions.md 346). Eight groups a step go through two
// TBLs, and a step whose eight candidates are all below q writes them with two stores. A step
// that holds a candidate at q or above, or that would pass coefficient MLD_N, and the groups
// after the last whole step, run mld_sample_groups. mld_sample_ntt_cpu and mldsa_neon.c's block
// sampler run each block through it. The groups come from public streams, so the branch on a
// step reads nothing secret. mld_sample_groups stays the reference, and
// bin/keccak_neon_equiv_test holds the step to it.
unsigned mld_sample_groups_neon(mld_poly *p, unsigned j, const uint8_t *buf, size_t groups);
#endif

// FIPS 204 Algorithm 29, SampleInBall: tau coefficients of +1 or -1 from
// SHAKE256(c_tilde). Returns 1 when MLD_BALL_BYTES bytes place all 60, and
// 0 otherwise. mld_sample_in_ball_cpu is the same, with the hash on the
// session's cpu value; mld_sample_in_ball passes 0.
int mld_sample_in_ball(mld_poly *c, const uint8_t c_tilde[64]);
int mld_sample_in_ball_cpu(uint32_t cpu, mld_poly *c, const uint8_t c_tilde[64]);

#endif
