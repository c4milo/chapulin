// The calls bin/mldsa_runtime_test and bin/mlkem_hw_equiv_test count into keccak_neon.c, the
// multi-state Keccak of an arm64 host object (docs/decisions.md 198 and 343).
// test/keccak_neon_count.c compiles keccak_neon.c with its entries renamed, and defines
// keccak_neon_permute, keccak_neon_permute_sha3, keccak_neon_permute_x3,
// keccak_neon_permute_x3_eor3, keccak_neon_permute_x4, keccak_neon_permute_x4_eor3,
// keccak_neon_shake128_absorb, keccak_neon_shake128_absorb_x3, keccak_neon_shake128_absorb_x4,
// keccak_neon_shake256 and keccak_neon_shake256_x4 as a count and a call. Each counted permutation
// runs the plain form, so no SHA-3 instruction runs, and the binaries that link the file in
// keccak_neon.c's place read which form each caller picked under each ch_cfg.cpu value. The bodies
// of keccak_neon_shake256 and keccak_neon_shake256_x4 pick their form through keccak_neon.h's
// keccak_neon_permute_x3_cpu and keccak_neon_permute_x4_cpu, which reach the counts too
// (docs/decisions.md 352).
//
// The names are this test's alone, as test/mldsa_avx2_count.h's are.
#ifndef CH_TEST_KECCAK_NEON_COUNT_H
#define CH_TEST_KECCAK_NEON_COUNT_H

// How many pairs of streams the library started, how many permutations of each form of the pair
// it ran, how many calls of keccak_neon_shake256 it made for the signer's secret streams, how
// many threes of streams it started, how many permutations of three it ran on the SHA-3
// instructions and on EOR3 and plain NEON, and the same four counts for the four states.
typedef struct {
    unsigned long starts;
    unsigned long plain;
    unsigned long sha3;
    unsigned long shake256;
    unsigned long starts_x3;
    unsigned long x3;
    unsigned long x3_eor3;
    unsigned long shake256_x4;
    unsigned long starts_x4;
    unsigned long x4;
    unsigned long x4_eor3;
} keccak_neon_calls;

extern keccak_neon_calls keccak_neon_counted;

#endif
