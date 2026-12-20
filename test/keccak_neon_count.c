// keccak_neon.h's entries as counts over keccak_neon.c's own code (test/keccak_neon_count.h).
// bin/mldsa_runtime_test and bin/mlkem_hw_equiv_test link this file in place of keccak_neon.c.
#include "keccak_neon_count.h"

#include <stdint.h>

keccak_neon_calls keccak_neon_counted;

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

// keccak_neon.h first, under the library's names, so its inline entries call the library's
// names and reach the counts from every file that includes the header, keccak_neon.c's body of
// keccak_neon_shake256 among them. Then keccak_neon.c under this file's names for its entries,
// whose prototypes come first, so the definitions below take the library's names.
#include "keccak_neon.h"

void count_permute_plain(keccak_x2 *s);
void count_permute_x3(keccak_x3 *s);
void count_permute_x3_eor3(keccak_x3 *s);
void count_shake128_absorb(keccak_x2 *s, const uint8_t seed[32], const uint8_t x0[2],
                           const uint8_t x1[2]);
void count_shake128_absorb_x3(keccak_x3 *s, const uint8_t seed[32], const uint8_t x0[3],
                              const uint8_t x1[3]);
void count_shake256(uint32_t cpu, uint8_t *const out[KECCAK_NEON_STREAMS], size_t blocks,
                    const uint8_t *const in[KECCAK_NEON_STREAMS], size_t n);
void count_permute_x4(keccak_neon_x4 *s);
void count_permute_x4_eor3(keccak_neon_x4 *s);
void count_shake128_absorb_x4(keccak_neon_x4 *s, const uint8_t seed[32], const uint8_t x0[4],
                              const uint8_t x1[4]);
void count_shake256_x4(uint32_t cpu, uint8_t *const out[KECCAK_NEON_STREAMS_X4], size_t blocks,
                       const uint8_t *const in[KECCAK_NEON_STREAMS_X4], size_t n);
#ifdef CH_KECCAK_INSTRUCTIONS
void count_permute_sha3(keccak_x2 *s);
#endif

#define keccak_neon_permute count_permute_plain
#define keccak_neon_permute_sha3 count_permute_sha3
#define keccak_neon_permute_x3 count_permute_x3
#define keccak_neon_permute_x3_eor3 count_permute_x3_eor3
#define keccak_neon_shake128_absorb count_shake128_absorb
#define keccak_neon_shake128_absorb_x3 count_shake128_absorb_x3
#define keccak_neon_shake256 count_shake256
#define keccak_neon_permute_x4 count_permute_x4
#define keccak_neon_permute_x4_eor3 count_permute_x4_eor3
#define keccak_neon_shake128_absorb_x4 count_shake128_absorb_x4
#define keccak_neon_shake256_x4 count_shake256_x4
#include "keccak_neon.c"
#undef keccak_neon_permute_x4
#undef keccak_neon_permute_x4_eor3
#undef keccak_neon_shake128_absorb_x4
#undef keccak_neon_shake256_x4
#undef keccak_neon_permute
#undef keccak_neon_permute_sha3
#undef keccak_neon_permute_x3
#undef keccak_neon_permute_x3_eor3
#undef keccak_neon_shake128_absorb
#undef keccak_neon_shake128_absorb_x3
#undef keccak_neon_shake256

void keccak_neon_permute(keccak_x2 *s) {
    keccak_neon_counted.plain++;
    count_permute_plain(s);
}

#ifdef CH_KECCAK_INSTRUCTIONS
void keccak_neon_permute_sha3(keccak_x2 *s) {
    keccak_neon_counted.sha3++;
    count_permute_plain(s);
}
#endif

void keccak_neon_shake128_absorb(keccak_x2 *s, const uint8_t seed[32], const uint8_t x0[2],
                                 const uint8_t x1[2]) {
    keccak_neon_counted.starts++;
    count_shake128_absorb(s, seed, x0, x1);
}

// The pair on the plain form, and the third state as both states of a second pair on it.
static void permute_x3_plain(keccak_x3 *s) {
    count_permute_plain(&s->pair);
    keccak_x2 third;
    for (size_t i = 0; i < 25; i++) {
        third.lane[i][0] = s->lane[i];
        third.lane[i][1] = s->lane[i];
    }
    count_permute_plain(&third);
    for (size_t i = 0; i < 25; i++) {
        s->lane[i] = third.lane[i][0];
    }
}

void keccak_neon_permute_x3(keccak_x3 *s) {
    keccak_neon_counted.x3++;
    permute_x3_plain(s);
}

void keccak_neon_permute_x3_eor3(keccak_x3 *s) {
    keccak_neon_counted.x3_eor3++;
    permute_x3_plain(s);
}

void keccak_neon_shake128_absorb_x3(keccak_x3 *s, const uint8_t seed[32], const uint8_t x0[3],
                                    const uint8_t x1[3]) {
    keccak_neon_counted.starts_x3++;
    count_shake128_absorb_x3(s, seed, x0, x1);
}

void keccak_neon_shake256(uint32_t cpu, uint8_t *const out[KECCAK_NEON_STREAMS], size_t blocks,
                          const uint8_t *const in[KECCAK_NEON_STREAMS], size_t n) {
    keccak_neon_counted.shake256++;
    count_shake256(cpu, out, blocks, in, n);
}

// The pair on the plain form, and states 2 and 3 as the two states of a second pair on it.
static void permute_x4_plain(keccak_neon_x4 *s) {
    count_permute_plain(&s->pair);
    keccak_x2 rest;
    for (size_t i = 0; i < 25; i++) {
        rest.lane[i][0] = s->lane[0][i];
        rest.lane[i][1] = s->lane[1][i];
    }
    count_permute_plain(&rest);
    for (size_t i = 0; i < 25; i++) {
        s->lane[0][i] = rest.lane[i][0];
        s->lane[1][i] = rest.lane[i][1];
    }
}

void keccak_neon_permute_x4(keccak_neon_x4 *s) {
    keccak_neon_counted.x4++;
    permute_x4_plain(s);
}

void keccak_neon_permute_x4_eor3(keccak_neon_x4 *s) {
    keccak_neon_counted.x4_eor3++;
    permute_x4_plain(s);
}

void keccak_neon_shake128_absorb_x4(keccak_neon_x4 *s, const uint8_t seed[32], const uint8_t x0[4],
                                    const uint8_t x1[4]) {
    keccak_neon_counted.starts_x4++;
    count_shake128_absorb_x4(s, seed, x0, x1);
}

void keccak_neon_shake256_x4(uint32_t cpu, uint8_t *const out[KECCAK_NEON_STREAMS_X4],
                             size_t blocks, const uint8_t *const in[KECCAK_NEON_STREAMS_X4],
                             size_t n) {
    keccak_neon_counted.shake256_x4++;
    count_shake256_x4(cpu, out, blocks, in, n);
}

#endif
