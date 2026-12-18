// mlkem.c compiled once more for an x86-64 host object, with each row of
// ML-KEM's matrix sampled on four Keccak states side by side
// (keccak_avx2.h): the copy a host object runs for a session whose
// ch_cfg.cpu holds CH_CPU_AVX2 (mlkem.h, docs/decisions.md 107). On any
// other target this file holds nothing: <stdint.h> is here so that it is a
// translation unit still.
//
// The copy is mlkem.c's text but for mlk_matvec_row and the noise source,
// which mlkem.c leaves to it, and for mlkem.h's calls, which it defines
// below with the session's value first. Its hashes and its arithmetic run
// the code mlkem.c runs. The matrix moves to the four-way Keccak's
// keccak_avx2_shake128_start and keccak_avx2_permute_cpu, because the
// matrix comes from public input. The noise moves to keccak_avx2_shake256,
// the one entry that takes a secret, which wipes what the secret leaves
// (keccak_avx2.h, docs/decisions.md 312).
#include <stdint.h>

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
#include "mlkem_avx2.h"

#include <immintrin.h>

#include "keccak_avx2.h"
#include "mlkem_poly.h"
#include "mlkem_rejection_table.h"

#define CH_MLKEM_AVX2_COPY
static void mlk_matvec_row(uint32_t cpu, mlk_poly *out, const uint8_t seed[32], unsigned i,
                           int transposed, const mlk_polyvec *s, unsigned rank);

// The noise source of one K-PKE call on the four-way Keccak
// (docs/decisions.md 312). stream holds the PRF streams of the nonces first
// to first + held - 1, one SHAKE256 block each, of which SamplePolyCBD_2
// reads the first MLK_CBD_BYTES, and input the four inputs of the last
// refill, each the 32-byte seed and a nonce. seed is the secret seed, count
// the nonces the call draws, 0 to count - 1, and cpu the session's
// ch_cfg.cpu, which picks the form of the permutation. The streams and the
// inputs are secret, so mlk_noise_end wipes the source. The source lies in
// the frame of the K-PKE call, so no frame below it keeps an input.
typedef struct {
    uint8_t stream[4][SHAKE256_RATE];
    uint8_t input[4][33];
    const uint8_t *seed;
    uint32_t cpu;
    unsigned count;
    unsigned first;
    unsigned held;
} mlk_noise_source;

static void mlk_noise_start(mlk_noise_source *source, uint32_t cpu, const uint8_t seed[32],
                            unsigned count);
static void mlk_noise_draw(mlk_noise_source *source, mlk_poly *p, uint8_t nonce);
static void mlk_noise_end(mlk_noise_source *source);

#include "mlkem.c"

// mlkem.h's three calls for a session whose ch_cfg.cpu holds CH_CPU_AVX2. Each passes the
// value to the bodies mlkem.c gives, so the four-way Keccak runs in the form the value picks
// (keccak_avx2.h). mlkem.h declares them, so a definition here that differs from that
// declaration stops the compile.
void mlkem_keygen_dk_rank_avx2(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32],
                               const uint8_t z[32]) {
    mlk_keygen_dk(cpu, rank, dk, d, z);
}

int mlkem_encaps_derand_rank_avx2(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct,
                                  uint8_t ss[MLKEM_SS_LEN], const uint8_t *ek,
                                  const uint8_t m[32]) {
    return mlk_encaps(cpu, widemul, rank, ct, ss, ek, m);
}

void mlkem_decaps_rank_avx2(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t ss[MLKEM_SS_LEN],
                            const uint8_t *ct, const uint8_t *dk) {
    mlk_decaps(cpu, widemul, rank, ss, ct, dk);
}

_Static_assert(MLK_CBD_BYTES <= SHAKE256_RATE, "one SHAKE256 block holds a PRF stream");

static void mlk_noise_start(mlk_noise_source *source, uint32_t cpu, const uint8_t seed[32],
                            unsigned count) {
    source->seed = seed;
    source->cpu = cpu;
    source->count = count;
    source->first = 0;
    source->held = 0;
}

// The PRF streams of the nonces from nonce on into source->stream, up to
// four on the four-way Keccak, where two or more of the call's nonces are
// left. The states past the last nonce run the last nonce's stream again,
// and nothing reads them. Where one nonce is left, the source holds no
// stream. The nonces and the count are public.
static void mlk_noise_refill(mlk_noise_source *source, unsigned nonce) {
    unsigned left = source->count - nonce;
    source->first = nonce;
    source->held = 0;
    if (left < 2) {
        return;
    }
    unsigned streams = left < 4 ? left : 4;
    for (unsigned k = 0; k < 4; k++) {
        unsigned of = k < streams ? k : streams - 1;
        memcpy(source->input[k], source->seed, 32);
        source->input[k][32] = (uint8_t)(nonce + of);
    }
    uint8_t *const out[4] = {source->stream[0], source->stream[1], source->stream[2],
                             source->stream[3]};
    const uint8_t *const in[4] = {source->input[0], source->input[1], source->input[2],
                                  source->input[3]};
    keccak_avx2_shake256(out, 1, in, sizeof source->input[0], source->cpu);
    source->held = streams;
}

// The noise of nonce into p: SamplePolyCBD_2 of the stream the source holds
// for it, after a refill where it holds none. The one nonce a refill
// leaves on its own runs mlk_noise on one state. A refill holds at most
// four streams, so the index is below 4 and the mask by 3 changes no index:
// it states the bound to clang-tidy's analyzer, which cannot follow held.
static void mlk_noise_draw(mlk_noise_source *source, mlk_poly *p, uint8_t nonce) {
    unsigned at = nonce;
    if (at < source->first || at >= source->first + source->held) {
        mlk_noise_refill(source, at);
    }
    if (source->held == 0) {
        mlk_noise(source->cpu, p, source->seed, nonce);
        return;
    }
    mlk_vector_noise(p, source->stream[(at - source->first) & 3]);
}

static void mlk_noise_end(mlk_noise_source *source) {
    ct_wipe(source, sizeof *source);
}

_Static_assert(3 * MLK_BLOCK_GROUPS == SHAKE128_RATE, "a SHAKE128 block holds whole groups");

_Static_assert(MLKEM_K_MAX <= 4, "a row's entries fit the four Keccak states");

// Whether each of the row's rank entries holds its 256 coefficients.
static int mlk_row_sampled(const unsigned count[MLKEM_K_MAX], unsigned rank) {
    int sampled = 1;
    for (unsigned j = 0; j < rank; j++) {
        sampled = sampled && count[j] == 256;
    }
    return sampled;
}

// Every function from here to the pop below carries the target attribute
// that turns AVX2 on, as in keccak_avx2.c: clang applies it through one
// attribute push, and gcc's target pragma sets it for each function defined
// after it, until the pop.
#ifdef __clang__
#pragma clang attribute push(__attribute__((target("avx2"))), apply_to = function)
#else
#pragma GCC push_options
#pragma GCC target("avx2")
#endif

// The 16 candidates of the eight groups at buf, candidate i in 16-bit lane
// i, in the order mlk_sample_groups reads them: d1 and then d2 of each
// group. The two loads read the 24 bytes of the groups and no other: bytes
// 0 to 15, and bytes 8 to 23, whose bytes 4 to 15 hold groups 4 to 7. In
// each 128-bit half, VPSHUFB writes bytes 3g and 3g + 1 of group g into the
// lane of d1 and bytes 3g + 1 and 3g + 2 into the lane of d2, the first
// byte low. The low 12 bits of the first lane are d1 = b0 | (b1 & 0x0f) << 8,
// and the high 12 bits of the second are d2 = b1 >> 4 | b2 << 4.
static inline __m256i mlk_candidates(const uint8_t *buf) {
    const __m256i order = _mm256_setr_epi8(0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11, 4, 5,
                                           5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15);
    __m128i first = _mm_loadu_si128((const __m128i *)(const void *)buf);
    __m128i second = _mm_loadu_si128((const __m128i *)(const void *)(buf + 8));
    __m256i pairs = _mm256_shuffle_epi8(
        _mm256_inserti128_si256(_mm256_castsi128_si256(first), second, 1), order);
    __m256i low = _mm256_and_si256(pairs, _mm256_set1_epi16(0x0fff));
    __m256i high = _mm256_srli_epi16(pairs, 4);
    // Immediate 0xaa takes the odd lanes of each half from high.
    return _mm256_blend_epi16(low, high, 0xaa);
}

// The candidates of one half of mlk_candidates whose bits are set in kept
// stored from coefficient j of p on, in their order, and j moved past them.
// The store writes eight lanes, zeros after the kept ones, so j is at most
// MLKEM_N - 8.
static inline unsigned mlk_keep(mlk_poly *p, unsigned j, __m128i candidates, unsigned kept) {
    __m128i order = _mm_loadu_si128((const __m128i *)(const void *)MLK_REJECTION_ORDER[kept]);
    _mm_storeu_si128((__m128i *)(void *)&p->coeffs[j], _mm_shuffle_epi8(candidates, order));
    return j + MLK_REJECTION_COUNT[kept];
}

// mlk_sample_groups on AVX2: it keeps the candidates mlk_sample_groups keeps,
// in its order, and returns the same count (docs/decisions.md 225). Eight
// groups a step, while 16 coefficients more fit in p: the 16 candidates go
// in two halves of eight, and VPCMPGTW marks each below q. VPACKSSWB writes
// each half's eight marks as bytes, and VPMOVMSKB takes one bit of each, so
// bits 0 to 7 hold the first half's marks and bits 16 to 23 the second's.
// mlk_sample_groups reads the groups that are left, one at a time. A step
// writes zeros past the coefficients it keeps, so where fewer than 256 are
// kept, the coefficients from the count on are not the ones p held before
// the call. Every branch and every table index here reads candidates of
// the public seed rho, and nothing here holds a secret.
unsigned mlk_sample_groups_avx2(mlk_poly *p, unsigned j, const uint8_t *buf, size_t groups) {
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);
    size_t group = 0;
    for (; group + 8 <= groups && j <= MLKEM_N - 16; group += 8) {
        __m256i candidates = mlk_candidates(buf + 3 * group);
        __m256i below = _mm256_cmpgt_epi16(q, candidates);
        unsigned marks = (unsigned)_mm256_movemask_epi8(_mm256_packs_epi16(below, below));
        j = mlk_keep(p, j, _mm256_castsi256_si128(candidates), marks & 0xffU);
        j = mlk_keep(p, j, _mm256_extracti128_si256(candidates, 1), (marks >> 16) & 0xffU);
    }
    return mlk_sample_groups(p, j, buf + 3 * group, groups - group);
}

// ByteDecode12 of 24 bytes a step: mlk_candidates reads the 16 fields of eight groups, the
// fields mlk_poly_frombytes reads, in its order, each in a 16-bit lane. gcc 13.3 ran
// mlk_poly_frombytes as 128 steps of byte loads and shifts (docs/decisions.md 232). The fields
// of a dk's s-hat are secret, and each step reads every byte with the same shuffle, mask and
// shift.
void mlk_poly_frombytes_avx2(mlk_poly *p, const uint8_t in[MLK_POLY_BYTES]) {
    const uint8_t *bytes = in;
    for (size_t at = 0; at < MLKEM_N; at += 16) {
        _mm256_storeu_si256((__m256i *)(void *)&p->coeffs[at], mlk_candidates(bytes));
        bytes += 24;
    }
}

// mlkem.c's modulus check on 16 fields a step: VPCMPGTW marks each field below q, the marks of
// every step go into one AND, and VPMOVMSKB reads them once at the end. The fields are those of
// a public ek, and the call reads all of them.
int mlk_field_at_or_above_q_avx2(const uint8_t *in, size_t bytes) {
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);
    __m256i below = _mm256_set1_epi16(-1);
    for (size_t at = 0; at < bytes; at += 24) {
        below = _mm256_and_si256(below, _mm256_cmpgt_epi16(q, mlk_candidates(in + at)));
    }
    return _mm256_movemask_epi8(below) != -1;
}

#if MLK_HOLDS_768
// Compress_d of eight coefficients below q in 32-bit lanes, as mlkem_poly.c's mlk_compress
// computes each: ((x << d) + 1664) * 1290168, its high 32 bits, below 2^d. VPMULUDQ multiplies
// the even lanes, and the odd lanes after a shift of 32, each into 64 bits, so the high words
// of the even products shift down and those of the odd ones stay where they are. The products
// are 32x32, which the multiply answer states (widemul.h).
static inline __m256i mlk_compress_lanes(__m256i x, int d) {
    const __m256i factor = _mm256_set1_epi64x(1290168);
    __m256i y = _mm256_add_epi32(_mm256_slli_epi32(x, d), _mm256_set1_epi32(1664));
    __m256i even = _mm256_srli_epi64(_mm256_mul_epu32(y, factor), 32);
    __m256i odd = _mm256_mul_epu32(_mm256_srli_epi64(y, 32), factor);
    // Immediate 0xaa takes the odd 32-bit lanes from odd.
    __m256i high = _mm256_blend_epi32(even, odd, 0xaa);
    return _mm256_and_si256(high, _mm256_set1_epi32((1 << d) - 1));
}

// Compress_d of the 256 coefficients of p into t, 16 a step: mlk_freeze's mask of q under each
// negative coefficient, the coefficients in two halves of eight 32-bit lanes, and the two
// halves' values back in 16-bit lanes in their order. VPACKUSDW interleaves the halves by 128
// bits, and VPERMQ under the immediate 0xd8 puts them back in order. The values are the
// ciphertext's, which a caller publishes.
static inline void mlk_compress_poly(uint16_t t[MLKEM_N], const mlk_poly *p, int d) {
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);
    for (size_t at = 0; at < MLKEM_N; at += 16) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(const void *)&p->coeffs[at]);
        __m256i frozen = _mm256_add_epi16(a, _mm256_and_si256(_mm256_srai_epi16(a, 15), q));
        __m256i low = mlk_compress_lanes(_mm256_cvtepu16_epi32(_mm256_castsi256_si128(frozen)), d);
        __m256i high =
            mlk_compress_lanes(_mm256_cvtepu16_epi32(_mm256_extracti128_si256(frozen, 1)), d);
        __m256i values = _mm256_permute4x64_epi64(_mm256_packus_epi32(low, high), 0xd8);
        _mm256_storeu_si256((__m256i *)(void *)&t[at], values);
    }
}

// mlkem_poly.c's ByteEncode_10 of Compress_10 under the multiply answer WIDEMUL_CONSTANT_TIME,
// with each value on AVX2 and the bytes written as mlk_poly_compress_10 writes them.
void mlk_poly_compress_10_avx2(uint8_t out[320], const mlk_poly *p) {
    uint16_t t[MLKEM_N];
    mlk_compress_poly(t, p, 10);
    for (size_t j = 0; j < 64; j++) {
        const uint16_t *v = &t[4 * j];
        out[5 * j + 0] = (uint8_t)v[0];
        out[5 * j + 1] = (uint8_t)((v[0] >> 8) | (v[1] << 2));
        out[5 * j + 2] = (uint8_t)((v[1] >> 6) | (v[2] << 4));
        out[5 * j + 3] = (uint8_t)((v[2] >> 4) | (v[3] << 6));
        out[5 * j + 4] = (uint8_t)(v[3] >> 2);
    }
}

// The same for ByteEncode_4 of Compress_4, two values in a byte.
void mlk_poly_compress_4_avx2(uint8_t out[128], const mlk_poly *p) {
    uint16_t t[MLKEM_N];
    mlk_compress_poly(t, p, 4);
    for (size_t i = 0; i < 128; i++) {
        out[i] = (uint8_t)(t[2 * i] | (t[2 * i + 1] << 4));
    }
}
#endif

#ifdef __clang__
#pragma clang attribute pop
#else
#pragma GCC pop_options
#endif

// The first groups groups of the block each of the first rank states
// holds, run through mlk_sample_groups_avx2 into the entry whose stream
// the state runs, for each entry that does not yet hold 256 coefficients.
static void mlk_sample_block(mlk_polyvec *a, unsigned count[MLKEM_K_MAX], const keccak_x4 *state,
                             size_t groups, unsigned rank) {
    uint8_t block[SHAKE128_RATE];
    for (unsigned j = 0; j < rank; j++) {
        if (count[j] < 256) {
            keccak_avx2_block(block, state, j);
            count[j] = mlk_sample_groups_avx2(&a->vec[j], count[j], block, groups);
        }
    }
}

// The rank entries of row i of A, or of A^T where transposed is 1, into
// a->vec. Each entry's SHAKE128 stream runs on one of four Keccak states
// side by side. Under ML-KEM-768 the fourth state runs the third entry's
// stream again, and nothing reads it. Each block of each stream goes through
// mlk_sample_groups, as each chunk of mlk_sample_ntt's stream does, until
// every entry holds 256 coefficients or its stream has given
// MLK_SAMPLE_GROUPS groups, the cap mlk_sample_ntt reads under. So each
// entry is the one mlk_sample_ntt samples. The streams come from the public
// seed, so the loop's branches read nothing secret, and nothing here is
// wiped. cpu, the session's ch_cfg.cpu, picks the form of the permutation.
static void mlk_sample_row(uint32_t cpu, mlk_polyvec *a, const uint8_t seed[32], unsigned i,
                           int transposed, unsigned rank) {
    keccak_x4 state;
    uint8_t x0[4];
    uint8_t x1[4];
    unsigned count[MLKEM_K_MAX] = {0};
    for (unsigned j = 0; j < 4; j++) {
        unsigned entry = j < rank ? j : rank - 1;
        x0[j] = transposed ? (uint8_t)i : (uint8_t)entry;
        x1[j] = transposed ? (uint8_t)entry : (uint8_t)i;
    }
    keccak_avx2_shake128_start(&state, seed, x0, x1, cpu);
    for (size_t read = 0; read < MLK_SAMPLE_GROUPS && !mlk_row_sampled(count, rank);
         read += MLK_BLOCK_GROUPS) {
        if (read > 0) {
            keccak_avx2_permute_cpu(&state, cpu);
        }
        // The groups of this block. mlkem_poly.h's mlk_block_groups gives the same count, but with
        // the call gcc for x86-64 wrote more instructions for each block: the instruction gate
        // counted 12 to 30 more a call under gcc 16.2 (docs/decisions.md 342).
        size_t groups = MLK_SAMPLE_GROUPS - read;
        if (groups > MLK_BLOCK_GROUPS) {
            groups = MLK_BLOCK_GROUPS;
        }
        mlk_sample_block(a, count, &state, groups, rank);
    }
    for (unsigned j = 0; j < rank; j++) {
        mlk_sample_clear_short(&a->vec[j], count[j]);
    }
}

// mlkem.c's mlk_matvec_row with the row's rank entries sampled first,
// side by side: out = row i of A o s, or of A^T o s where transposed is 1. The
// entries are public. The sums hold products of a public matrix entry with
// the secret vector, so they are wiped. The row keeps its frame apart from
// its callers': inlined, its entries and its sums put mlk_pke_encrypt's and
// mlk_pke_keygen's frames past STACK_BUDGET_KEX_HYBRID_AVX2 (docs/decisions.md
// 344).
static __attribute__((noinline)) void mlk_matvec_row(uint32_t cpu, mlk_poly *out,
                                                     const uint8_t seed[32], unsigned i,
                                                     int transposed, const mlk_polyvec *s,
                                                     unsigned rank) {
    mlk_polyvec a;
    mlk_poly_sums sums;
    mlk_sample_row(cpu, &a, seed, i, transposed, rank);
    for (unsigned j = 0; j < rank; j++) {
        mlk_basemul_sums(&sums, &a.vec[j], &s->vec[j], j);
    }
    mlk_sums_reduce(out, &sums);
    ct_wipe(&sums, sizeof sums);
}

#endif // CH_CPU_RUNTIME && __x86_64__
