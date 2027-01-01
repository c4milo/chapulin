// What test/residue_mlkem_keygen.c and test/residue_mlkem_keygen_avx2.c put in place of mlkem.c's
// G and its encoder, and the second names of what the two sources define
// (test/residue_mlkem_keygen.h). Each includes this file before the source it compiles.
#ifndef CH_TEST_RESIDUE_MLKEM_KEYGEN_NAMES_H
#define CH_TEST_RESIDUE_MLKEM_KEYGEN_NAMES_H

// The second names come before mlkem.h and mlkem_poly.h, so those headers declare them too.
#define mlkem_keygen_dk_rank residue_mlkem_keygen_dk_rank
#define mlkem_keygen_derand_rank residue_mlkem_keygen_derand_rank
#define mlkem_encaps_derand_rank residue_mlkem_encaps_derand_rank
#define mlkem_decaps_rank residue_mlkem_decaps_rank
#define mlkem_keygen_dk_rank_avx2 residue_mlkem_keygen_dk_rank_avx2
#define mlkem_encaps_derand_rank_avx2 residue_mlkem_encaps_derand_rank_avx2
#define mlkem_decaps_rank_avx2 residue_mlkem_decaps_rank_avx2
#define mlk_sample_groups_avx2 residue_mlk_sample_groups_avx2
#define mlk_poly_frombytes_avx2 residue_mlk_poly_frombytes_avx2
#define mlk_field_at_or_above_q_avx2 residue_mlk_field_at_or_above_q_avx2
#define mlk_poly_compress_10_avx2 residue_mlk_poly_compress_10_avx2
#define mlk_poly_compress_4_avx2 residue_mlk_poly_compress_4_avx2

#include "mlkem_poly.h"
#include "residue_diff.h"
#include "residue_mlkem_keygen.h"
#include "sha3.h"

// The copies of s the encoder keeps: 1,024 bytes, half the shortest wipe.
#define RESIDUE_MLKEM_COPIES 2

// G, with the same rho for each input.
static inline void residue_mlkem_g(uint32_t cpu, const uint8_t *in, size_t len, uint8_t out[64]) {
    (void)cpu; // a device object's Keccak takes no description of the CPU (sha3.h)
    SHA3_512_CPU(cpu, in, len, out);
    for (size_t i = 0; i < 32; i++) {
        out[i] = (uint8_t)(0x1d * i + 7);
    }
}

static __attribute__((noinline)) void residue_mlkem_keep(const mlk_poly *p) {
    mlk_poly copy[RESIDUE_MLKEM_COPIES];
    for (size_t i = 0; i < RESIDUE_MLKEM_COPIES; i++) {
        copy[i] = *p;
    }
    residue_diff_escape((const uint8_t *)copy);
}

// ByteEncode12, which mlk_pke_keygen calls last for an entry of s.
static inline void residue_mlkem_tobytes(uint8_t out[MLK_POLY_BYTES], const mlk_poly *p) {
    mlk_poly_tobytes(out, p);
    if (residue_mlkem_kept) {
        residue_mlkem_keep(p);
    }
}

#undef SHA3_512_CPU
#define SHA3_512_CPU(cpu, ...) residue_mlkem_g((cpu), __VA_ARGS__)
#define mlk_poly_tobytes residue_mlkem_tobytes

#endif
