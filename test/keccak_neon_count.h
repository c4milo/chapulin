// The calls bin/mldsa_runtime_test and bin/mlkem_hw_equiv_test count into keccak_neon.c, the
// multi-state Keccak of an arm64 host object (docs/decisions.md 198 and 343).
// test/keccak_neon_count.c compiles keccak_neon.c with its entries renamed, and defines
// keccak_neon_permute, keccak_neon_permute_sha3, keccak_neon_permute_x3,
// keccak_neon_shake128_absorb and keccak_neon_shake128_absorb_x3 as a count and a call. Each
// counted permutation runs the plain form, so no SHA-3 instruction runs, and the binaries that
// link the file in keccak_neon.c's place read which form each caller picked under each
// ch_cfg.cpu value.
//
// The names are this test's alone, as test/mldsa_avx2_count.h's are.
#ifndef CH_TEST_KECCAK_NEON_COUNT_H
#define CH_TEST_KECCAK_NEON_COUNT_H

// How many pairs of streams the library started, how many permutations of each form of the pair
// it ran, how many calls of keccak_neon_shake256 it made for the signer's secret streams, and how
// many threes of streams it started and permuted on the three states.
typedef struct {
    unsigned long starts;
    unsigned long plain;
    unsigned long sha3;
    unsigned long shake256;
    unsigned long starts_x3;
    unsigned long x3;
} keccak_neon_calls;

extern keccak_neon_calls keccak_neon_counted;

#endif
