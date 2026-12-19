// Z_q arithmetic and the Ring R_q = Z_q[X]/(X^256+1) for ML-KEM, at the
// ranks mlkem.h's mlkem_rank_held names.
// Private to the mlkem_*.c files; nothing below tls.h includes it.
//
// A polynomial is 256 signed coefficients. Coefficients stay in the
// signed range roughly (-q, q) between operations; every routine that
// serializes first freezes to the canonical [0, q). All reduction is
// multiply-shift (Barrett) or Montgomery multiply, never a divide
// instruction (INV-23).
#ifndef CH_MLKEM_POLY_H
#define CH_MLKEM_POLY_H

#include <stddef.h>
#include <stdint.h>

#include "mlkem.h"

// eta1 and eta2 are 2 in both parameter sets (FIPS 203 Table 2).
#define MLK_ETA 2 // CBD parameter: noise is centered binomial with eta=2

// Which compression widths the object compiles: du=10 and dv=4 for
// ML-KEM-768, du=11 and dv=5 for ML-KEM-1024 (FIPS 203 Table 2).
#if !defined(CH_MLKEM_1024) || defined(CH_MLKEM_TWO_RANKS)
#define MLK_HOLDS_768 1
#else
#define MLK_HOLDS_768 0
#endif
#if defined(CH_MLKEM_1024) || defined(CH_MLKEM_TWO_RANKS)
#define MLK_HOLDS_1024 1
#else
#define MLK_HOLDS_1024 0
#endif

// The rank a call runs: MLKEM_K in an object that holds one rank, and
// under CH_MLKEM_TWO_RANKS 4 for 4 and 3 for any other value. Every loop
// and length below takes its rank from here, so no rank value reads or
// writes past a vector of MLKEM_K_MAX polys.
static inline unsigned mlk_rank(unsigned rank) {
#ifdef CH_MLKEM_TWO_RANKS
    return rank == MLKEM_RANK_1024 ? MLKEM_RANK_1024 : MLKEM_RANK_768;
#else
    (void)rank;
    return MLKEM_K;
#endif
}

// du and dv at a rank mlk_rank returned.
static inline unsigned mlk_du(unsigned rank) {
    return rank == MLKEM_RANK_1024 ? 11U : 10U;
}

static inline unsigned mlk_dv(unsigned rank) {
    return rank == MLKEM_RANK_1024 ? 5U : 4U;
}

#define MLK_POLY_BYTES 384 // 256 coefficients at 12 bits each
// One poly at dv bits, 256*dv/8 bytes; one poly of u at du bits; and the
// rank polys of u, which a ciphertext holds ahead of v.
static inline size_t mlk_poly_comp_bytes(unsigned rank) {
    return (size_t)32 * mlk_dv(rank);
}

static inline size_t mlk_poly_comp_du_bytes(unsigned rank) {
    return (size_t)32 * mlk_du(rank);
}

static inline size_t mlk_polyvec_comp_bytes(unsigned rank) {
    return mlk_poly_comp_du_bytes(rank) * rank;
}

// MLK_HOLD(x) makes x the output of an empty statement that reads it in a register. The
// statement emits no instruction, and CBMC reads it as no step. A product held so is summed with
// a plain add: gcc for mips32r2 otherwise adds a product to a sum in the multiplier's
// accumulator with madd, a widening multiply that lint-wide-multiply refuses in a device object
// (https://github.com/c4milo/chapulin/issues/53, docs/decisions.md 344). clang forms no madd
// there, so it compiles no such statement, as P256_WIDE_HOLD's forms do.
#if defined(__GNUC__) && !defined(__clang__)
#define MLK_HOLD(x) __asm__("" : "+r"(x))
#else
#define MLK_HOLD(x) ((void)0)
#endif

// The byte offset of entry i of a vector whose entries take len bytes each, held (MLK_HOLD), so
// that gcc for mips32r2 adds it to an address with no madd.
static inline size_t mlk_entry_at(size_t len, unsigned i) {
    size_t at = len * i;
    MLK_HOLD(at);
    return at;
}
// Rejection-sampling read cap, in three-byte groups: 1536 XOF bytes.
// 704 already put the probability of needing more below 2^-128, and
// the cap is what makes the sampling loop CBMC-unwindable.
#define MLK_SAMPLE_GROUPS 512
// The sampler squeezes eight groups, 24 bytes, a call: MLK_SAMPLE_CHUNKS
// calls at most. 24 divides SHAKE128's 168-byte block, so a group never
// spans two blocks.
#define MLK_SAMPLE_CHUNK_GROUPS 8
#define MLK_SAMPLE_CHUNKS 64
// A host object's samplers read a stream a SHAKE128 block at a time. A block holds 56 three-byte
// groups, so a stream's tenth block carries the last 8 of the MLK_SAMPLE_GROUPS groups.
#define MLK_BLOCK_GROUPS 56

// The groups a host object's sampler reads from the block that starts read groups into a
// stream: a whole block, or the groups left below the cap. read is below MLK_SAMPLE_GROUPS.
static inline size_t mlk_block_groups(size_t read) {
    size_t left = MLK_SAMPLE_GROUPS - read;
    return left < MLK_BLOCK_GROUPS ? left : MLK_BLOCK_GROUPS;
}
#define MLK_CBD_BYTES 128 // PRF output feeding CBD: 64*eta

typedef struct {
    int16_t coeffs[MLKEM_N];
} mlk_poly;

typedef struct {
    mlk_poly vec[MLKEM_K_MAX];
} mlk_polyvec;

// Number-theoretic transform and its inverse, matched to the coefficient
// order SampleNTT and ByteEncode_12 use, so an NTT-domain polynomial
// serializes directly. mlk_poly_ntt takes coefficients within
// MLK_NTT_INPUT_MAX, the most that Decompress_d writes, and Barrett-reduces
// the result. mlk_poly_invntt takes coefficients within MLK_SUMS_R_MAX, as
// mlk_poly_sums_reduce writes them, and writes each in
// [MLK_INVNTT_OUT_MIN, MLK_INVNTT_OUT_MAX] (docs/decisions.md 345).
#define MLK_NTT_INPUT_MAX 3327
#define MLK_INVNTT_OUT_MIN (-472)
#define MLK_INVNTT_OUT_MAX 3799
// The inverse NTT Barrett-reduces lo + hi in its layers of span 8 and 32 alone. From
// MLK_SUMS_R_MAX no sum then passes 23432, inside int16 (mlkem_invntt_layers_harness.c).
// mlkem_poly.c's layers and mlkem_vector.c's passes read this one schedule.
#define MLK_INVNTT_REDUCED(span) ((span) == 8U || (span) == 32U)
void mlk_poly_ntt(mlk_poly *p);
void mlk_poly_invntt(mlk_poly *p);

// The int32 sums of a row of FIPS 203 MultiplyNTTs products, sum over j of a_j o b_j, before
// their one Montgomery reduction (docs/decisions.md 344). Block k of 16 coefficients holds the
// even sums of its eight pairs in coeffs[16k] to coeffs[16k + 7] and their odd sums in
// coeffs[16k + 8] to coeffs[16k + 15]: eight lanes compute them in that order.
typedef struct {
    int32_t coeffs[MLKEM_N];
} mlk_poly_sums;

// The bounds of the sums. a holds coefficients in [0, MLK_SUMS_A_MAX]: an entry SampleNTT
// samples, or a polynomial ByteDecode_12 reads. b holds coefficients in [-MLK_SUMS_B_MAX,
// MLK_SUMS_B_MAX], as mlk_poly_ntt's Barrett reduction writes them. b's cache then holds each
// b1·zeta at most MLK_SUMS_B_ZETA_MAX in magnitude over the 64 twiddle factors of the products
// and their negations, so each term adds at most MLK_SUMS_TERM_MAX = 4095 · (1664 + 3398) to a
// sum's magnitude. MLKEM_K_MAX terms stay inside int32 and inside mlk_montgomery_reduce's bound
// of 2^15·q, and the reduction then writes at most MLK_SUMS_R_MAX in magnitude:
// (4 · MLK_SUMS_TERM_MAX + 2^15·q) / 2^16.
#define MLK_SUMS_A_MAX 4095
#define MLK_SUMS_B_MAX 1664
#define MLK_SUMS_B_ZETA_MAX 3398
#define MLK_SUMS_TERM_MAX 20728890
#define MLK_SUMS_R_MAX 2929
// The arithmetic of these bounds, for the largest rank: four terms of a sum stay inside
// mlk_montgomery_reduce's input bound of 2^15·q, which is below 2^31, and the reduction of such
// a sum writes at most MLK_SUMS_R_MAX in magnitude.
_Static_assert(MLK_SUMS_TERM_MAX == MLK_SUMS_A_MAX * (MLK_SUMS_B_MAX + MLK_SUMS_B_ZETA_MAX),
               "a term's bound is the product of its operands' bounds");
_Static_assert(MLKEM_K_MAX <= MLKEM_RANK_1024, "no object holds a rank above ML-KEM-1024's");
_Static_assert(MLKEM_RANK_1024 *MLK_SUMS_TERM_MAX <= 32768 * MLKEM_Q,
               "four terms stay inside the Montgomery reduction's input bound");
_Static_assert(MLK_SUMS_R_MAX == (MLKEM_RANK_1024 * MLK_SUMS_TERM_MAX + 32768 * MLKEM_Q) >> 16,
               "the reduction of four terms writes at most MLK_SUMS_R_MAX");

// The b1·zeta of each pair of an NTT-domain polynomial b, the product MultiplyNTTs takes of b's
// odd coefficient and the pair's twiddle factor (docs/decisions.md 344, amended). Entry p is
// pair p's: Barrett's product of b->coeffs[2p + 1] by MLK_ZETAS[64 + p / 2], negated for an odd
// p. A vector's cache is computed once after its NTT and read by every row it takes part in.
typedef struct {
    int16_t coeffs[128]; // one for each pair of coefficients
} mlk_poly_mulcache;
typedef struct {
    mlk_poly_mulcache vec[MLKEM_K_MAX];
} mlk_polyvec_mulcache;

// cache = the cache of b, for b within [-MLK_SUMS_B_MAX, MLK_SUMS_B_MAX]. Each entry is then
// within MLK_SUMS_B_ZETA_MAX in magnitude.
void mlk_poly_mulcache_compute(mlk_poly_mulcache *cache, const mlk_poly *b);

// sums = a o b for the first term of a row, j == 0, and sums += a o b for each later j below
// MLKEM_K_MAX, each product of MultiplyNTTs an int32 sum, with b1·zeta read from cache, b's
// cache. a, b and cache hold values within the bounds above, and before term j each sum's
// magnitude is at most j · MLK_SUMS_TERM_MAX.
void mlk_poly_basemul_sums(mlk_poly_sums *sums, const mlk_poly *a, const mlk_poly *b,
                           const mlk_poly_mulcache *cache, unsigned j);

// r = the Montgomery reduction of each sum, for sums of at most MLKEM_K_MAX terms: the row's sum
// of products with a factor of R^-1. Callers correct it with mlk_poly_tomont or absorb it in a
// later inverse NTT. Each coefficient's magnitude is at most MLK_SUMS_R_MAX.
void mlk_poly_sums_reduce(mlk_poly *r, const mlk_poly_sums *sums);

void mlk_poly_add(mlk_poly *r, const mlk_poly *a, const mlk_poly *b);
void mlk_poly_sub(mlk_poly *r, const mlk_poly *a, const mlk_poly *b);
void mlk_poly_reduce(mlk_poly *p); // Barrett-reduce every coefficient
void mlk_poly_tomont(mlk_poly *p); // multiply every coefficient by R mod q

// ByteEncode_12 / ByteDecode_12: canonical 12-bit packing of one poly.
void mlk_poly_tobytes(uint8_t out[MLK_POLY_BYTES], const mlk_poly *p);
void mlk_poly_frombytes(mlk_poly *p, const uint8_t in[MLK_POLY_BYTES]);

// Compress_du / Decompress_du over one poly of the u vector, at du=10
// bits for rank 3 or 11 for rank 4, over mlk_poly_comp_du_bytes bytes.
// rank is a value mlk_rank returned. A ciphertext's u is the rank polys
// side by side, so K-PKE codes one poly at a time and keeps no u vector.
void mlk_poly_compress_du(uint8_t *out, const mlk_poly *p, unsigned rank);
void mlk_poly_decompress_du(mlk_poly *p, const uint8_t *in, unsigned rank);

// Compress_dv / Decompress_dv over the v poly, at dv=4 bits for rank 3 or
// 5 for rank 4, over mlk_poly_comp_bytes bytes.
void mlk_poly_compress(uint8_t *out, const mlk_poly *p, unsigned rank);
void mlk_poly_decompress(mlk_poly *p, const uint8_t *in, unsigned rank);

// One message bit per coefficient: Decompress_1 on encode, Compress_1 on
// decode (FIPS 203 ByteDecode_1 / ByteEncode_1 with compression).
void mlk_poly_frommsg(mlk_poly *p, const uint8_t msg[32]);
void mlk_poly_tomsg(uint8_t msg[32], const mlk_poly *p);

// SampleNTT: rejection-sample one NTT-domain poly from SHAKE128(seed ||
// x0 || x1). seed is the 32-byte public rho. cpu is the session's
// ch_cfg.cpu, which picks the path of each SHAKE call in a host object
// (mlkem_sample.c, docs/decisions.md 339).
void mlk_sample_ntt(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t x0, uint8_t x1);

// SampleNTT's rejection step (FIPS 203 Algorithm 7) over groups three-byte
// groups at buf: each group gives two 12-bit candidates, and each one
// below q becomes coefficient j of p, then j + 1, until p holds 256.
// Returns how many p then holds, for a j from 0 to 256 on entry.
// mlk_sample_ntt runs it on each chunk it squeezes, and a host object's
// mlkem_avx2.c on each block of the streams it squeezes side by side, so
// both read a stream by the one rule CBMC proves. The candidates come from
// the public seed, so the branches read nothing secret.
static inline unsigned mlk_sample_groups(mlk_poly *p, unsigned j, const uint8_t *buf,
                                         size_t groups) {
    for (size_t group = 0; group < groups && j < 256; group++) {
        const uint8_t *b = buf + 3 * group;
        uint16_t d1 = (uint16_t)(b[0] | ((uint16_t)(b[1] & 0x0f) << 8));
        uint16_t d2 = (uint16_t)((b[1] >> 4) | ((uint16_t)b[2] << 4));
        if (d1 < MLKEM_Q) {
            p->coeffs[j] = (int16_t)d1;
            j++;
        }
        if (d2 < MLKEM_Q && j < 256) {
            p->coeffs[j] = (int16_t)d2;
            j++;
        }
    }
    return j;
}

// An entry whose stream reached the cap, MLK_SAMPLE_GROUPS groups, with count coefficients
// below 256: every sampler writes zero to the whole entry. So each coefficient of a sampled entry
// lies in [0, q), the bound mlk_poly_basemul_sums rests on, and the samplers agree at the cap
// too (docs/decisions.md 344). No stream reaches the cap in practice, and the proofs cover it.
// Each store has a fixed index, so a proof reads the entry at a free index in a small formula:
// stores from count on, an index the stream picks, took it past 7 GB. count comes from the
// public stream.
static inline void mlk_sample_clear_short(mlk_poly *p, unsigned count) {
    if (count < 256) {
        for (unsigned j = 0; j < 256; j++) {
            p->coeffs[j] = 0;
        }
    }
}

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
// mlk_sample_groups on NEON, eight groups a step, which an arm64 host object's mlk_sample_ntt and
// mlkem_neon.c run on each block of their streams (docs/decisions.md 342). It keeps the
// candidates mlk_sample_groups keeps, in the same order, and returns the same count. Where that
// count is below 256, the coefficients from it on are not the ones p held: a step writes zeros
// past the ones it keeps.
unsigned mlk_sample_groups_neon(mlk_poly *p, unsigned j, const uint8_t *buf, size_t groups);
#endif

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
// mlk_sample_groups on AVX2, eight groups a step, which an x86-64 host
// object's mlkem_avx2.c runs on each block of its streams
// (docs/decisions.md 225). It keeps the candidates mlk_sample_groups keeps,
// in the same order, and returns the same count. Where that count is below
// 256, the coefficients from it on are not the ones p held: a step writes
// zeros past the ones it keeps. Requires: a CPU with AVX2.
unsigned mlk_sample_groups_avx2(mlk_poly *p, unsigned j, const uint8_t *buf, size_t groups);

// mlk_poly_frombytes on AVX2: the same 256 coefficients from the same 384 bytes. Requires: a
// CPU with AVX2.
void mlk_poly_frombytes_avx2(mlk_poly *p, const uint8_t in[MLK_POLY_BYTES]);

// 1 when a 12-bit field of the bytes bytes at in is at or above q, and 0 when none is: the
// fields ByteDecode12 reads, two from each three bytes, as mlkem.c's modulus check reads them.
// bytes is a multiple of 24. Requires: a CPU with AVX2.
int mlk_field_at_or_above_q_avx2(const uint8_t *in, size_t bytes);

#if MLK_HOLDS_768
// mlk_poly_compress_du and mlk_poly_compress at rank 3, Compress_10 into 320 bytes and Compress_4
// into 128, on AVX2's 32x32 products: a caller runs them under the multiply answer
// WIDEMUL_CONSTANT_TIME alone (widemul.h). The same bytes as the native copy's. Requires: a CPU
// with AVX2.
void mlk_poly_compress_10_avx2(uint8_t out[320], const mlk_poly *p);
void mlk_poly_compress_4_avx2(uint8_t out[128], const mlk_poly *p);
#endif
#endif

// SamplePolyCBD_eta: centered binomial noise from PRF(seed, nonce) =
// SHAKE256(seed || nonce). cpu is as in mlk_sample_ntt.
void mlk_sample_cbd(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t nonce);

#ifdef CH_CPU_RUNTIME
// The native copies of the entries above that are built on the widening multiply,
// which a host object holds beside them (mlkem_poly_native.c, widemul_native.h) and
// widemul.h's dispatchers call for WIDEMUL_CONSTANT_TIME.
void mlk_poly_compress_du_native(uint8_t *out, const mlk_poly *p, unsigned rank);
void mlk_poly_compress_native(uint8_t *out, const mlk_poly *p, unsigned rank);
void mlk_poly_tomsg_native(uint8_t msg[32], const mlk_poly *p);
#endif

#endif
