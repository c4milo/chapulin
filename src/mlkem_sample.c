// ML-KEM's two samplers, the two calls of its polynomial layer that hash: SampleNTT, an entry of
// the matrix from SHAKE128 of the public seed rho, and SamplePolyCBD_2, a noise polynomial from
// SHAKE256 of a secret seed (FIPS 203 Algorithms 7 and 8). Each takes cpu, the session's
// ch_cfg.cpu, first and hands it to sha3.h's SHAKE_ABSORB_CPU and SHAKE_SQUEEZE_CPU, so in a host
// object each SHAKE call runs where the value puts the session's SHA-3 (docs/decisions.md 339). A
// device object never evaluates cpu, and its code is the code these functions had in
// mlkem_poly.c. mlkem_poly.c compiles to the same object with -DCH_CPU_RUNTIME as without it
// (test/widemul-builds.sh), and these two do not, so they have a file of their own.
#include "mlkem_poly.h"

#include "ct.h"
#include "sha3.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
#include <arm_neon.h>

#include "mlkem_rejection_table.h"
#endif

// Rejection sampling reads three XOF bytes per two candidate coefficients
// and keeps each only if it is below q. The XOF stream derives from the
// public seed rho, so this data-dependent control flow leaks nothing
// secret; matrix A is public by construction.
//
// It squeezes MLK_SAMPLE_CHUNK_GROUPS groups at a time and reads them in
// order, so it reads the same groups a squeeze of three bytes at a time
// would. A squeeze of 24 bytes costs about what one of three bytes does,
// and the sampler needs about 170 groups for each polynomial
// (docs/decisions.md 100).
//
// The stream's input is public, so the context comes from
// shake128_init_public, and an object that wipes the stack below each
// SHA-3 call runs no wipe after these squeezes (docs/decisions.md 236,
// INV-71).
//
// The read is capped at MLK_SAMPLE_GROUPS three-byte groups (1536
// bytes). FIPS 203 reads an unbounded stream; 704 bytes already puts
// the probability of needing more below 2^-128 (C2SP/CCTV's bound), so
// no reachable seed hits the cap — the unluckysample vector, built to
// need over 575 bytes, passes. The cap is what lets the CBMC harness
// unwind this loop with unwinding assertions on. If the cap is ever
// hit, mlk_sample_clear_short writes zero to the whole entry, in every
// sampler (docs/decisions.md 344).
_Static_assert(MLK_SAMPLE_CHUNKS *MLK_SAMPLE_CHUNK_GROUPS == MLK_SAMPLE_GROUPS,
               "the chunks read MLK_SAMPLE_GROUPS groups, the cap");

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
// The 16-bit lanes that hold the candidates of four groups, from the 16 bytes at a load: lane 2g
// takes bytes 3g and 3g + 1 of group g, and lane 2g + 1 bytes 3g + 1 and 3g + 2, the first byte
// low. The first load reads bytes 0 to 15 of a step's 24, whose bytes 0 to 11 hold groups 0 to 3.
// The second reads bytes 8 to 23, whose bytes 4 to 15 hold groups 4 to 7. So the two read the
// step's bytes and no other.
static const uint8_t MLK_CANDIDATE_BYTES[2][16] = {
    {0, 1, 1, 2, 3, 4, 4, 5, 6,  7,  7,  8,  9,  10, 10, 11},
    {4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15},
};

// USHL's count for each lane: 0 keeps d1 = b0 | (b1 & 0x0f) << 8 in the low 12 bits of an even
// lane, and -4 moves d2 = b1 >> 4 | b2 << 4 into the low 12 bits of an odd one.
static const int16_t MLK_CANDIDATE_SHIFT[8] = {0, -4, 0, -4, 0, -4, 0, -4};

// The bit of each lane's mark: bits 0 to 7 for the first four groups, and 8 to 15 for the last
// four, so that one ADDV gives both indices of mlkem_rejection_table.h.
static const uint16_t MLK_MARK_BITS[2][8] = {
    {0x1,   0x2,   0x4,   0x8,   0x10,   0x20,   0x40,   0x80  },
    {0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000},
};

// The eight candidates of four groups, candidate i in lane i, in the order mlk_sample_groups
// reads them: d1 and then d2 of each group.
static inline uint16x8_t mlk_candidates_neon(const uint8_t *at, uint8x16_t bytes) {
    uint16x8_t pairs = vreinterpretq_u16_u8(vqtbl1q_u8(vld1q_u8(at), bytes));
    return vandq_u16(vshlq_u16(pairs, vld1q_s16(MLK_CANDIDATE_SHIFT)), vdupq_n_u16(0x0fff));
}

// The candidates whose bits are set in kept stored from coefficient j of p on, in their order,
// and j moved past them. TBL writes zero for the index 0x80 of each lane that is left, and the
// store writes eight lanes, so j is at most MLKEM_N - 8.
static inline unsigned mlk_keep_neon(mlk_poly *p, unsigned j, uint16x8_t candidates,
                                     unsigned kept) {
    uint8x16_t order = vld1q_u8(MLK_REJECTION_ORDER[kept]);
    vst1q_u8((uint8_t *)(void *)&p->coeffs[j], vqtbl1q_u8(vreinterpretq_u8_u16(candidates), order));
    return j + MLK_REJECTION_COUNT[kept];
}

// mlk_sample_groups on NEON (docs/decisions.md 342). Eight groups a step, while 16 coefficients
// more fit in p: CMHI marks each candidate below q, and ADDV sums each mark's bit, so the low
// byte of the sum indexes the first four groups' order and the high byte the last four's.
// mlk_sample_groups reads the groups that are left, one at a time. Every branch and every table
// index here reads candidates of the public seed rho, and nothing here holds a secret.
unsigned mlk_sample_groups_neon(mlk_poly *p, unsigned j, const uint8_t *buf, size_t groups) {
    const uint8x16_t first = vld1q_u8(MLK_CANDIDATE_BYTES[0]);
    const uint8x16_t second = vld1q_u8(MLK_CANDIDATE_BYTES[1]);
    const uint16x8_t first_bits = vld1q_u16(MLK_MARK_BITS[0]);
    const uint16x8_t second_bits = vld1q_u16(MLK_MARK_BITS[1]);
    const uint16x8_t q = vdupq_n_u16(MLKEM_Q);
    size_t group = 0;
    for (; group + 8 <= groups && j <= MLKEM_N - 16; group += 8) {
        const uint8_t *step = buf + 3 * group;
        uint16x8_t low = mlk_candidates_neon(step, first);
        uint16x8_t high = mlk_candidates_neon(step + 8, second);
        uint16x8_t marks = vorrq_u16(vandq_u16(vcltq_u16(low, q), first_bits),
                                     vandq_u16(vcltq_u16(high, q), second_bits));
        unsigned kept = vaddvq_u16(marks);
        j = mlk_keep_neon(p, j, low, kept & 0xffU);
        j = mlk_keep_neon(p, j, high, kept >> 8);
    }
    return mlk_sample_groups(p, j, buf + 3 * group, groups - group);
}

// An arm64 host object squeezes a SHAKE128 block a call, MLK_BLOCK_GROUPS groups, and keeps the
// candidates on NEON: the groups the chunks below read, in their order, to the same cap. A block
// costs one squeeze call in place of seven, and the permutation runs as often.
static void mlk_sample_stream(uint32_t cpu, mlk_poly *p, shake *s) {
    uint8_t block[SHAKE128_RATE];
    unsigned j = 0;
    for (size_t read = 0; read < MLK_SAMPLE_GROUPS && j < 256; read += MLK_BLOCK_GROUPS) {
        size_t groups = mlk_block_groups(read);
        SHAKE_SQUEEZE_CPU(cpu, s, block, 3 * groups);
        j = mlk_sample_groups_neon(p, j, block, groups);
    }
    mlk_sample_clear_short(p, j);
}
#else
// The chunks of the stream, each through mlk_sample_groups, until p holds 256 coefficients, and
// zeros from the count on where the stream reached the cap.
static void mlk_sample_stream(uint32_t cpu, mlk_poly *p, shake *s) {
    (void)cpu; // a device object's Keccak takes no description of the CPU (sha3.h)
    uint8_t buf[3 * MLK_SAMPLE_CHUNK_GROUPS];
    unsigned j = 0;
    for (unsigned chunk = 0; chunk < MLK_SAMPLE_CHUNKS && j < 256; chunk++) {
        SHAKE_SQUEEZE_CPU(cpu, s, buf, sizeof buf);
        j = mlk_sample_groups(p, j, buf, MLK_SAMPLE_CHUNK_GROUPS);
    }
    mlk_sample_clear_short(p, j);
}
#endif

void mlk_sample_ntt(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t x0, uint8_t x1) {
    (void)cpu; // a device object's Keccak takes no description of the CPU (sha3.h)
    shake s;
    const uint8_t idx[2] = {x0, x1};
    shake128_init_public(&s);
    SHAKE_ABSORB_CPU(cpu, &s, seed, 32);
    SHAKE_ABSORB_CPU(cpu, &s, idx, 2);
    mlk_sample_stream(cpu, p, &s);
}

// Centered binomial noise, eta=2: each coefficient is (popcount of two
// secret bits) minus (popcount of two more). Reads the PRF stream at
// fixed indices, so it is constant time; the buffer and sponge are wiped.
void mlk_sample_cbd(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t nonce) {
    (void)cpu; // as in mlk_sample_ntt
    shake s;
    uint8_t buf[MLK_CBD_BYTES];
    shake256_init(&s);
    SHAKE_ABSORB_CPU(cpu, &s, seed, 32);
    SHAKE_ABSORB_CPU(cpu, &s, &nonce, 1);
    SHAKE_SQUEEZE_CPU(cpu, &s, buf, MLK_CBD_BYTES);
    for (size_t i = 0; i < 32; i++) {
        uint32_t t = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = (t & 0x55555555U) + ((t >> 1) & 0x55555555U);
        for (size_t j = 0; j < 8; j++) {
            int16_t a = (int16_t)((d >> (4 * j)) & 0x3);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3);
            p->coeffs[8 * i + j] = (int16_t)(a - b);
        }
    }
    ct_wipe(buf, sizeof buf);
    ct_wipe(&s, sizeof s);
}
