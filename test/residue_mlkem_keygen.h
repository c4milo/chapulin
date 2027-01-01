// ML-KEM's key generation with a fixed rho, for the rows of test/residue_diff_rows_kex.c
// (docs/decisions.md 374).
//
// FIPS 203 derives the public seed rho and the secret seed sigma from one hash G of the secret d.
// So two secrets give two matrices A, and the check cannot tell a byte of A, which is public, from
// residue. test/residue_mlkem_keygen.c and test/residue_mlkem_keygen_avx2.c compile mlkem.c and
// mlkem_avx2.c once more, under names of their own, with two changes:
//
//   - G gives the sigma it computes and a rho that is the same for each d, so A is the same in
//     both runs and s and e are not;
//   - where residue_mlkem_kept is 1, the last function that mlk_pke_keygen calls in its loop keeps
//     a copy of s in its frame. A compiler decides which callee keeps a coefficient, and some keep
//     none. This copy is there under each compiler, and only the wipe below mlk_pke_keygen's frame
//     removes it.
#ifndef CH_TEST_RESIDUE_MLKEM_KEYGEN_H
#define CH_TEST_RESIDUE_MLKEM_KEYGEN_H

#include <stdint.h>

// 1 where the encoder of s keeps its copy.
extern int residue_mlkem_kept;

// mlkem.h's two key generations, with the fixed rho.
void residue_mlkem_keygen_dk_rank(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32],
                                  const uint8_t z[32]);
void residue_mlkem_keygen_derand_rank(uint32_t cpu, unsigned rank, uint8_t *ek, uint8_t *dk,
                                      const uint8_t d[32], const uint8_t z[32]);
// mlk_pke_keygen alone, with its ek at dk's place for it: mlkem.h's calls hash ek after it, and the
// hash writes over the stack the row reads.
void residue_mlkem_pke_keygen(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32]);
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
void residue_mlkem_pke_keygen_avx2(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32]);
#endif

#endif
