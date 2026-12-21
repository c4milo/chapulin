// The calls bin/mldsa_runtime_test and bin/mlkem_hw_equiv_test count into keccak_neon.c, the
// multi-state Keccak of an arm64 host object (docs/decisions.md 198 and 343).
// test/keccak_neon_count.c compiles keccak_neon.c with its entries renamed, and defines
// keccak_neon_permute, keccak_neon_permute_sha3, keccak_neon_permute_x3,
// keccak_neon_permute_x3_eor3, keccak_neon_permute_x3_sve2 where the object holds it,
// keccak_neon_shake128_absorb, keccak_neon_shake128_absorb_x3 and keccak_neon_shake256 as a count
// and a call. Each counted permutation runs the plain form, so
// no SHA-3 instruction runs, and the binaries that link the file in keccak_neon.c's place read
// which form each caller picked under each ch_cfg.cpu value. keccak_neon_shake256's body picks
// its form through keccak_neon.h's keccak_neon_permute_x3_cpu, which reaches the counts too.
//
// The names are this test's alone, as test/mldsa_avx2_count.h's are.
#ifndef CH_TEST_KECCAK_NEON_COUNT_H
#define CH_TEST_KECCAK_NEON_COUNT_H

#include <stdint.h>

#include "cpu_cfg.h"

// How many pairs of streams the library started, how many permutations of each form of the pair
// it ran, how many calls of keccak_neon_shake256 it made for the signer's secret streams, how
// many threes of streams it started, and how many permutations of three it ran on the SHA-3
// instructions, on EOR3 and plain NEON, and on SVE2's XAR and BCAX (docs/decisions.md 359).
typedef struct {
    unsigned long starts;
    unsigned long plain;
    unsigned long sha3;
    unsigned long shake256;
    unsigned long starts_x3;
    unsigned long x3;
    unsigned long x3_eor3;
    unsigned long x3_sve2;
} keccak_neon_calls;

extern keccak_neon_calls keccak_neon_counted;

// Whether the object holds keccak_neon_permute_x3_sve2: one that clang, or gcc 14 and later,
// built. It is written apart from keccak_neon.h's CH_KECCAK_SVE2, so a change to that test fails
// a count.
#if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 14)
#define KECCAK_NEON_COUNT_SVE2 1
#else
#define KECCAK_NEON_COUNT_SVE2 0
#endif

// Whether a value's secret streams run on keccak_neon_permute_x3_sve2, written apart from
// keccak_neon.h's keccak_neon_permute_x3_cpu: CH_CPU_SVE2 without the SHA-3 bit, in an object that
// holds the form. The SHA-3 bit runs them on the four SHA-3 instructions, and every other value on
// EOR3 and plain NEON (docs/decisions.md 347 and 359).
static inline int keccak_neon_count_on_sve2(uint32_t cpu) {
    return KECCAK_NEON_COUNT_SVE2 && (cpu & CH_CPU_CONSTANT_TIME_SHA3) == 0 &&
           (cpu & CH_CPU_SVE2) != 0;
}

#endif
